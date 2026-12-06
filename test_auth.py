"""统一认证验证码流程的离线回归测试。"""

import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import Mock, patch

import requests

import auth
import cli


def login_page(salt="abcdefghijklmnop", execution="e1s1", error="", settings=""):
    return (
        f"<script>var captchaSwitch = '1';{settings}</script>"
        f"<input value='{salt}' id='pwdEncryptSalt'>"
        f"<input value='{execution}' name='execution'>"
        "<input name='lt' value='login-ticket'>"
        f"<span id='showErrorTip'><strong>{error}</strong></span>"
    )


def response(text="", status=200, headers=None, content=b""):
    result = Mock(status_code=status, text=text, headers=headers or {}, content=content)
    result.raise_for_status.return_value = None
    return result


class CaptchaLoginTests(unittest.TestCase):
    def setUp(self):
        self.session = Mock()
        self.check = response()
        self.check.json.return_value = {"isNeed": False}
        self.image = response(headers={"Content-Type": "image/png"}, content=b"image-bytes")
        self.success = response(status=302, headers={"Location": auth.CAS_H5_SERVICE + "?ticket=ST-test"})
        self.session.get.side_effect = [self.check, self.image, self.image, self.image]
        self.session.post.return_value = self.success
        self.encrypt = patch("auth.encrypt_cas_password", side_effect=lambda password, salt: "encrypted:" + salt)
        self.encrypt.start()
        self.addCleanup(self.encrypt.stop)
        self.print_patch = patch("builtins.print")
        self.print_patch.start()
        self.addCleanup(self.print_patch.stop)

    def submit(self, handler=None, html=None):
        return auth._submit_cas_login(
            self.session, auth.CAS_LOGIN_URL, "student", "secret", html or login_page(), handler,
        )

    def test_no_captcha_preserves_automatic_login(self):
        handler = Mock()
        self.assertEqual(self.submit(handler), "ST-test")
        handler.assert_not_called()
        self.session.get.assert_called_once_with(
            auth.CAS_CAPTCHA_CHECK_URL, params={"username": "student"}, timeout=20,
        )
        body = self.session.post.call_args.kwargs["data"]
        self.assertEqual(body["captcha"], "")
        self.assertEqual(body["lt"], "login-ticket")

    def test_required_captcha_is_fetched_and_submitted_in_same_session(self):
        self.check.json.return_value = {"isNeed": True}
        handler = Mock(return_value=" Ab12 ")
        self.assertEqual(self.submit(handler), "ST-test")
        handler.assert_called_once_with(b"image-bytes")
        self.assertEqual(self.session.get.call_args.args[0], auth.CAS_CAPTCHA_URL)
        self.assertEqual(self.session.post.call_args.kwargs["data"]["captcha"], "Ab12")

    def test_page_can_require_captcha_without_extra_probe(self):
        for settings in ("var needCaptcha='true';", "var needCaptcha=true;", "var _badCredentialsCount='0';"):
            with self.subTest(settings=settings):
                self.session.get.reset_mock(side_effect=True)
                self.session.get.return_value = self.image
                self.assertEqual(self.submit(Mock(return_value="1234"), login_page(settings=settings)), "ST-test")
                self.session.get.assert_called_once()
                self.assertEqual(self.session.get.call_args.args[0], auth.CAS_CAPTCHA_URL)

    def test_captcha_error_retries_with_new_form_state_and_image(self):
        self.check.json.return_value = {"isNeed": True}
        self.session.post.side_effect = [
            response(login_page(salt="ponmlkjihgfedcba", execution="e2s2", error="验证码错误")),
            self.success,
        ]
        handler = Mock(side_effect=["wrong", "right"])
        self.assertEqual(self.submit(handler), "ST-test")
        self.assertEqual(handler.call_count, 2)
        body = self.session.post.call_args.kwargs["data"]
        self.assertEqual(body["execution"], "e2s2")
        self.assertEqual(body["password"], "encrypted:ponmlkjihgfedcba")
        self.assertEqual(body["captcha"], "right")

    def test_server_can_require_captcha_after_initial_submission(self):
        self.session.post.side_effect = [
            response(login_page(error="请输入验证码", settings="var needCaptcha='true';")),
            self.success,
        ]
        handler = Mock(return_value="1234")
        self.assertEqual(self.submit(handler), "ST-test")
        handler.assert_called_once()
        self.assertEqual(self.session.post.call_count, 2)

    def test_refresh_does_not_submit_blank_captcha(self):
        self.check.json.return_value = {"isNeed": True}
        self.assertEqual(self.submit(Mock(side_effect=["", "1234"])), "ST-test")
        self.session.post.assert_called_once()
        self.assertEqual(self.session.get.call_count, 3)

    def test_noninteractive_captcha_stops_before_image_or_password_submission(self):
        self.check.json.return_value = {"isNeed": True}
        with self.assertRaisesRegex(auth.LoginError, "非交互模式"):
            self.submit()
        self.session.post.assert_not_called()
        self.session.get.assert_called_once()

    def test_password_error_is_not_automatically_retried(self):
        self.session.post.return_value = response(login_page(error="用户名或密码错误"))
        with self.assertRaisesRegex(auth.LoginError, "账号密码"):
            self.submit(Mock(return_value="1234"))
        self.session.post.assert_called_once()

    def test_incorrect_captcha_retries_are_bounded(self):
        self.check.json.return_value = {"isNeed": True}
        self.session.post.return_value = response(login_page(error="验证码错误"))
        with self.assertRaisesRegex(auth.LoginError, "3 次"):
            self.submit(Mock(return_value="wrong"))
        self.assertEqual(self.session.post.call_count, 3)

    def test_check_failure_or_malformed_response_does_not_submit(self):
        for bad_result in ({}, [], {"unexpected": True}):
            with self.subTest(result=bad_result):
                self.session.get.side_effect = None
                self.session.get.return_value = self.check
                self.check.json.return_value = bad_result
                with self.assertRaisesRegex(auth.LoginError, "格式异常"):
                    self.submit()
                self.session.post.assert_not_called()
        self.session.get.side_effect = requests.Timeout()
        with self.assertRaisesRegex(auth.LoginError, "无法检查"):
            self.submit()

    def test_invalid_image_or_download_failure_does_not_submit(self):
        self.check.json.return_value = {"isNeed": True}
        self.image.headers = {"Content-Type": "text/html"}
        with self.assertRaisesRegex(auth.LoginError, "有效.*图片"):
            self.submit(Mock())
        self.session.post.assert_not_called()
        self.session.get.side_effect = [self.check, requests.Timeout()]
        with self.assertRaisesRegex(auth.LoginError, "获取.*图片失败"):
            self.submit(Mock())
        self.session.post.assert_not_called()

    def test_slider_is_reported_without_attempting_to_solve_it(self):
        self.check.json.return_value = {"isNeed": True}
        with self.assertRaisesRegex(auth.LoginError, "滑块"):
            self.submit(Mock(), login_page().replace("captchaSwitch = '1'", "captchaSwitch = '2'"))
        self.session.post.assert_not_called()
        self.session.get.assert_called_once()

    def test_cancelled_input_is_reported_as_login_error(self):
        self.check.json.return_value = {"isNeed": True}
        for error in (EOFError, KeyboardInterrupt):
            with self.subTest(error=error):
                self.session.get.side_effect = [self.check, self.image]
                with self.assertRaisesRegex(auth.LoginError, "已取消"):
                    self.submit(Mock(side_effect=error))
                self.session.post.assert_not_called()


class CaptchaPromptTests(unittest.TestCase):
    def test_prompt_saves_under_project_agent_and_opens_image(self):
        with tempfile.TemporaryDirectory() as directory:
            image = b"\xff\xd8test-image"
            with patch("cli.__file__", str(Path(directory) / "cli.py")), \
                    patch("cli.sys.platform", "win32"), \
                    patch("cli.os.startfile", create=True) as open_image, \
                    patch("builtins.input", return_value=" 1234 "), patch("builtins.print"):
                self.assertEqual(cli._prompt_captcha(image), "1234")
            path = Path(open_image.call_args.args[0])
            self.assertEqual(path.parent, Path(directory) / "Agent" / "captcha")
            self.assertEqual(path.suffix, ".jpg")
            self.assertEqual(path.read_bytes(), image)

    def test_only_interactive_login_installs_captcha_handler(self):
        args = Namespace(token=None, casual=None, username="student")
        for noninteractive in (True, False):
            with self.subTest(noninteractive=noninteractive), \
                    patch.dict("os.environ", {"CHECKIN_PASSWORD": "secret"}, clear=True), \
                    patch("cli._running_non_interactively", return_value=noninteractive), \
                    patch("cli.cas_login", return_value=("token", "casual", "name", "id")) as login, \
                    patch("builtins.print"):
                self.assertEqual(cli._load_auth(args, {}), ("token", "casual"))
                self.assertIs(login.call_args.kwargs["captcha_handler"],
                              None if noninteractive else cli._prompt_captcha)


if __name__ == "__main__":
    unittest.main()
