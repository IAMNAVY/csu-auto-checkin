"""离线验证请求格式和打卡状态分支，不访问真实接口。"""

import io
import json
import os
import time
import unittest
from contextlib import ExitStack, redirect_stdout
from unittest.mock import ANY, call, patch

import requests
from Crypto.Cipher import DES
from Crypto.Util.Padding import unpad

import cli
from api import CheckinClient


class RequestFormatTests(unittest.TestCase):
    def test_encrypted_requests_are_json_strings_with_original_payload(self):
        casual = "abcdefgh12345678"
        client = CheckinClient("offline-token", casual)
        response = requests.Response()
        response.status_code = 200
        response._content = b'{"code":"200","data":null}'
        calls = [
            (lambda: client.query_dkbc(), {"paramsData": {"dklb": "PA"}}),
            (lambda: client.check_range(112.9, 28.1),
             {"paramsData": {"jd": 112.9, "wd": 28.1, "dklb": "PA"}}),
            (lambda: client.submit(
                112.9, 28.1, "校内住宿打卡", "测试地点",
                dk_nonce="nonce-123", dwsj=1700000000123,
                accuracy=12.5, dksf="湖南省", dkcs="长沙市",
            ),
             {"jd": 112.9, "wd": 28.1, "dkbc": "校内住宿打卡", "dkdz": "测试地点",
              "dksf": "湖南省", "dkcs": "长沙市", "dkNonce": "nonce-123",
              "accuracy": 12.5, "dwsj": 1700000000123,
              "dwly": "navigator", "wxCode": ""}),
        ]
        with patch.object(client.session, "send", return_value=response) as send:
            for invoke, expected in calls:
                with self.subTest(payload=expected):
                    self.assertEqual(invoke()["code"], "200")
                    prepared = send.call_args.args[0]
                    self.assertIn("application/json", prepared.headers["Content-Type"])
                    encrypted = json.loads(prepared.body)
                    self.assertIsInstance(encrypted, str)
                    cipher = DES.new(casual[:8].encode(), DES.MODE_ECB)
                    plain = unpad(cipher.decrypt(bytes.fromhex(encrypted)), 8)
                    self.assertEqual(json.loads(plain), expected)


class CheckinFlowTests(unittest.TestCase):
    def run_flow(self, data, args=(), coordinates=True, refresh_data=None):
        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {}, clear=True))
            argv = ["checkin.py"]
            if coordinates:
                argv += ["--lng", "112.9", "--lat", "28.1"]
            stack.enter_context(patch("sys.argv", argv + list(args)))
            stack.enter_context(patch("cli.load_config", return_value={}))
            stack.enter_context(patch("cli._load_auth", return_value=("token", "casual")))
            stack.enter_context(patch("cli._running_non_interactively", return_value=True))
            client = stack.enter_context(patch("cli.CheckinClient")).return_value
            initial = dict(data)
            initial.setdefault("dkNonce", "offline-nonce")
            initial.setdefault("fwqsj", int(time.time() * 1000))
            refreshed = dict(initial if refresh_data is None else refresh_data)
            refreshed.setdefault("dkNonce", "offline-nonce")
            refreshed.setdefault("fwqsj", int(time.time() * 1000))
            client.query_dkbc.side_effect = [
                {"code": "200", "data": initial},
                {"code": "200", "data": refreshed},
            ]
            client.check_range.return_value = {"code": "200", "data": {"canDk": True}}
            client.submit.return_value = {"code": "200"}
            mocks = {}
            for name, result in (
                ("load_center", (112.8, 28.2)), ("save_center", None),
                ("estimate_center", (112.8, 28.2)),
                ("random_point_within_radius", (112.8001, 28.2001)),
                ("reverse_geocode", "测试地点"),
            ):
                mocks[name] = stack.enter_context(patch("cli." + name, return_value=result))
            output = io.StringIO()
            with redirect_stdout(output):
                status = cli.main()
            return status, client, mocks, output.getvalue()

    def test_exempt_or_already_punched_needs_no_coordinates_or_submission(self):
        for flag in ("sfmdk", "sfydk"):
            for value in (1, "1", True):
                with self.subTest(flag=flag, value=value):
                    status, client, mocks, _ = self.run_flow(
                        {flag: value, "kdk": False}, coordinates=False,
                    )
                    self.assertEqual(status, 0)
                    client.check_range.assert_not_called()
                    client.submit.assert_not_called()
                    for mock in mocks.values():
                        mock.assert_not_called()

    def test_unlimited_location_uses_input_without_center_or_range_queries(self):
        for value in (1, "1", True):
            with self.subTest(value=value):
                status, client, mocks, _ = self.run_flow(
                    {"dkbc": "班次", "kdk": True, "bxwz": value}, args=("--dklb", "LX"),
                )
                self.assertEqual(status, 0)
                self.assertEqual(
                    client.query_dkbc.call_args_list, [call("LX"), call("LX")],
                )
                client.check_range.assert_not_called()
                client.submit.assert_called_once_with(
                    112.9, 28.1, "班次", dkdz="",
                    dk_nonce="offline-nonce", dwsj=ANY,
                )
                for name in ("load_center", "save_center", "estimate_center", "random_point_within_radius"):
                    mocks[name].assert_not_called()

    def test_false_flags_preserve_regular_flow(self):
        for value in (0, "0", False, None):
            with self.subTest(value=value):
                status, client, mocks, _ = self.run_flow({
                    "dkbc": "班次", "kdk": True,
                    "sfmdk": value, "sfydk": value, "bxwz": value,
                })
                self.assertEqual(status, 0)
                mocks["load_center"].assert_called_once()
                mocks["random_point_within_radius"].assert_called_once()
                client.check_range.assert_called_once_with(112.8001, 28.2001, "PA")
                client.submit.assert_called_once_with(
                    112.8001, 28.2001, "班次", dkdz="",
                    dk_nonce="offline-nonce", dwsj=ANY,
                )

    def test_unlimited_location_still_requires_coordinates(self):
        status, client, _, _ = self.run_flow(
            {"dkbc": "班次", "kdk": True, "bxwz": 1}, coordinates=False,
        )
        self.assertEqual(status, 1)
        client.submit.assert_not_called()

    def test_unavailable_status_prevents_submission_and_displays_reason(self):
        status, client, _, output = self.run_flow({
            "dkbc": "班次", "kdk": False, "bxwz": 1, "bkyy": "测试不可用原因",
        }, coordinates=False)
        self.assertEqual(status, 1)
        self.assertIn("测试不可用原因", output)
        client.check_range.assert_not_called()
        client.submit.assert_not_called()

    def test_dry_run_never_submits_with_or_without_location_restriction(self):
        for value in (0, 1):
            with self.subTest(bxwz=value):
                status, client, _, _ = self.run_flow(
                    {"dkbc": "班次", "kdk": True, "bxwz": value}, args=("--dry-run",),
                )
                self.assertEqual(status, 0)
                client.query_dkbc.assert_called_once_with("PA")
                client.submit.assert_not_called()

    def test_submission_refreshes_nonce_and_uses_server_aligned_timestamp(self):
        status, client, _, _ = self.run_flow({"dkbc": "班次", "kdk": True})
        self.assertEqual(status, 0)
        self.assertEqual(client.query_dkbc.call_args_list, [call("PA"), call("PA")])
        self.assertEqual(client.submit.call_count, 1)
        args, kwargs = client.submit.call_args
        self.assertEqual(args, (112.8001, 28.2001, "班次"))
        self.assertEqual(kwargs["dkdz"], "")
        self.assertEqual(kwargs["dk_nonce"], "offline-nonce")
        self.assertIsInstance(kwargs["dwsj"], int)
        self.assertLess(abs(kwargs["dwsj"] - int(time.time() * 1000)), 5000)

    def test_missing_nonce_or_server_time_prevents_submission(self):
        for field, expected in (("dkNonce", "dkNonce"), ("fwqsj", "fwqsj")):
            with self.subTest(field=field):
                status, client, _, output = self.run_flow({
                    "dkbc": "班次", "kdk": True, field: None,
                })
                self.assertEqual(status, 1)
                self.assertIn(expected, output)
                client.submit.assert_not_called()

    def test_refresh_detects_punch_completed_by_another_run(self):
        for flag in ("sfmdk", "sfydk"):
            with self.subTest(flag=flag):
                status, client, _, _ = self.run_flow(
                    {"dkbc": "班次", "kdk": True},
                    refresh_data={"kdk": False, flag: 1},
                )
                self.assertEqual(status, 0)
                client.submit.assert_not_called()

if __name__ == "__main__":
    unittest.main()
