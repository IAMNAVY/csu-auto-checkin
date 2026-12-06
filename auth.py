"""中南大学 CAS 统一认证。"""

import base64
import json
import re
import string
import time
from html.parser import HTMLParser
from urllib.parse import quote

import requests
import urllib3

from crypto_utils import _AES_CHARS, _random_string, encrypt_cas_password
from geocoding import MOBILE_UA

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASE_URL = "https://zhxg.csu.edu.cn/znzhxgpt"
CAS_LOGIN_URL = "https://ca.csu.edu.cn/authserver/login"
CAS_H5_SERVICE = "https://zhxg.csu.edu.cn/fdcwonsun/caslogin_h5.jsp"
CAS_CAPTCHA_CHECK_URL = "https://ca.csu.edu.cn/authserver/checkNeedCaptcha.htl"
CAS_CAPTCHA_URL = "https://ca.csu.edu.cn/authserver/getCaptcha.htl"


class LoginError(Exception):
    """登录过程中出现的错误。"""


def _re_group(pattern, text, group=1):
    match = re.search(pattern, text)
    return match.group(group) if match else None


class _LoginPage(HTMLParser):
    """读取登录表单及错误信息，兼容属性顺序和引号变化。"""

    def __init__(self, html):
        super().__init__()
        self.fields = {}
        self.error_parts = []
        self._error_depth = 0
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input":
            key = attrs.get("name") or attrs.get("id")
            if key:
                self.fields.setdefault(key, attrs.get("value") or "")
        if self._error_depth:
            if tag not in ("br", "img", "input", "hr"):
                self._error_depth += 1
        elif attrs.get("id") == "showErrorTip":
            self._error_depth = 1

    def handle_endtag(self, tag):
        if self._error_depth:
            self._error_depth -= 1

    def handle_data(self, data):
        if self._error_depth:
            self.error_parts.append(data)

    @property
    def error(self):
        return " ".join(part.strip() for part in self.error_parts if part.strip())


def _js_setting(html, name):
    return _re_group(r"\b" + re.escape(name) + r"\s*=\s*['\"]([^'\"]*)['\"]", html)


def _page_needs_captcha(html):
    return (_js_setting(html, "needCaptcha") in ("true", "1")
            or bool(re.search(r"\bneedCaptcha\s*=\s*true\b", html))
            or _js_setting(html, "_badCredentialsCount") == "0")


def _check_need_captcha(session, username, html):
    if _page_needs_captcha(html):
        return True
    try:
        response = session.get(CAS_CAPTCHA_CHECK_URL, params={"username": username}, timeout=20)
        response.raise_for_status()
        result = response.json()
    except (requests.RequestException, ValueError) as exc:
        raise LoginError("无法检查统一认证验证码状态，请稍后重试") from exc
    if not isinstance(result, dict) or "isNeed" not in result:
        raise LoginError("统一认证验证码检查接口返回格式异常")
    return result["isNeed"] in (True, 1, "1", "true")


def _read_captcha(session, html, captcha_handler):
    if captcha_handler is None:
        raise LoginError(
            "统一认证需要验证码；非交互模式无法人工输入。"
            "请在本地终端交互登录后更新 CHECKIN_TOKEN / CHECKIN_CASUAL"
        )
    if _js_setting(html, "captchaSwitch") == "2":
        raise LoginError("统一认证要求滑块验证，请在浏览器中人工登录后提供 token / casual")
    try:
        response = session.get(CAS_CAPTCHA_URL, params={"_": int(time.time() * 1000)}, timeout=20)
        response.raise_for_status()
    except requests.RequestException as exc:
        raise LoginError("获取统一认证验证码图片失败，请稍后重试") from exc
    if not response.content or not response.headers.get("Content-Type", "").lower().startswith("image/"):
        raise LoginError("统一认证未返回有效的验证码图片")
    try:
        return captcha_handler(response.content).strip()
    except (EOFError, KeyboardInterrupt) as exc:
        raise LoginError("已取消验证码输入") from exc


def _submit_cas_login(session, login_url, username, password, html, captcha_handler):
    needs_captcha = _check_need_captcha(session, username, html)
    for attempt in range(3):
        page = _LoginPage(html)
        salt = page.fields.get("pwdEncryptSalt")
        execution = page.fields.get("execution")
        if not salt or not execution:
            raise LoginError("未在登录页解析到 pwdEncryptSalt / execution")
        captcha = _read_captcha(session, html, captcha_handler) if needs_captcha else ""
        if needs_captcha and not captcha:
            # 空输入刷新图片，不提交一次必然失败的登录请求。
            continue
        data = {
            "username": username,
            "password": encrypt_cas_password(password, salt),
            "captcha": captcha,
            "_eventId": "submit",
            "lt": page.fields.get("lt", ""),
            "cllt": "userNameLogin",
            "dllt": "generalLogin",
            "execution": execution,
        }
        try:
            response = session.post(login_url, data=data, allow_redirects=False, timeout=20)
        except requests.RequestException as exc:
            raise LoginError("提交 CAS 登录失败，请检查网络后重试") from exc
        match = re.search(r"[?&]ticket=([^&]+)", response.headers.get("Location", ""))
        if response.status_code in (302, 303) and match:
            return match.group(1)
        html = response.text
        error = _LoginPage(html).error
        captcha_error = "验证码" in error or "captcha" in error.lower()
        if (response.status_code == 200
                and (captcha_error or (not captcha and _page_needs_captcha(html)))):
            if attempt < 2:
                print("统一认证要求重新输入验证码，将刷新图片。")
                needs_captcha = True
                continue
            break
        # 密码错误等情况不自动重试，避免增加账号失败次数。
        raise LoginError("CAS 登录失败，未获取到 ticket（请检查账号密码或统一认证页面提示）")
    raise LoginError("验证码输入或刷新已达 3 次，请重新运行后重试")


def cas_login(username, password, *, captcha_handler=None):
    """完成 CAS 认证、换票和 login-other，返回 token、casual、姓名、学号。"""
    session = requests.Session()
    session.headers.update({"User-Agent": MOBILE_UA})
    session.verify = False
    login_url = CAS_LOGIN_URL + "?service=" + quote(CAS_H5_SERVICE, safe="")

    print("[登录 1/4] 访问 CAS 登录页 ...")
    try:
        html = session.get(login_url, timeout=20).text
    except requests.RequestException as exc:
        raise LoginError(f"无法访问 CAS 登录页：{exc}")
    print("[登录 2/4] 提交账号密码 ...")
    ticket = _submit_cas_login(session, login_url, username, password, html, captcha_handler)

    print("[登录 3/4] 换取 uid / lzc ...")
    try:
        response = session.get(CAS_H5_SERVICE + "?ticket=" + quote(ticket, safe=""), allow_redirects=True, timeout=20)
    except requests.RequestException as exc:
        raise LoginError(f"访问 caslogin_h5.jsp 失败：{exc}")
    uid = _re_group(r"var uid = '([^']+)'", response.text)
    lzc = _re_group(r"var lzc = '([^']+)'", response.text)
    if not uid or not lzc:
        raise LoginError("caslogin_h5.jsp 未返回 uid/lzc")

    print("[登录 4/4] 调用 login-other 获取 token ...")
    casual = _random_string(16, string.ascii_letters + string.digits)
    body = {
        "tyrzpt": "1", "channeld": "1",
        "yhzh": quote(quote(uid, safe=""), safe=""),
        "lzc": quote(quote(lzc, safe=""), safe=""),
        "caasual": casual,
    }
    headers = {
        "Content-Type": "application/json; charset=UTF-8", "AppCode": "znzhxgpt",
        "Origin": "https://zhxg.csu.edu.cn", "Referer": "https://zhxg.csu.edu.cn/znzhxgpt_h5/",
        "Accept": "*/*", "deviceType": "4",
    }
    try:
        response = session.post(BASE_URL + "/basesys/rbac-yh/login-other", data=json.dumps(body, ensure_ascii=False), headers=headers, timeout=20)
    except requests.RequestException as exc:
        raise LoginError(f"login-other 请求失败：{exc}")
    result = response.json()
    if str(result.get("code")) != "200":
        raise LoginError(f"login-other 返回错误：{result.get('message')}")
    details = result.get("data") or {}
    token = details.get("token")
    if not token:
        raise LoginError("login-other 未返回 token")
    return token, _jwt_user_token(token) or casual, details.get("yhxm") or "", details.get("yhzh") or ""


def _jwt_user_token(token):
    """从 JWT payload 解析 user_info.userToken。"""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        obj = json.loads(base64.urlsafe_b64decode(payload).decode("utf-8"))
        user_info = obj.get("user_info")
        if isinstance(user_info, str):
            user_info = json.loads(user_info)
        return (user_info or {}).get("userToken")
    except Exception:
        return None


def _token_expired(token):
    """判断 JWT token 是否已过期。"""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        exp = json.loads(base64.urlsafe_b64decode(payload).decode("utf-8")).get("exp")
        return bool(exp) and exp < time.time()
    except Exception:
        return False
