"""Offline tests for Garmin auth: token reuse, 429 handling, CI password-login guard.

Run:  PYTHONPATH=src python -m unittest discover -s tests -v
No network and no real credentials are used; garminconnect's network calls are patched.
"""

from __future__ import annotations

import base64
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from garminconnect import Garmin
from garminconnect.exceptions import (
    GarminConnectAuthenticationError,
    GarminConnectTooManyRequestsError,
)

from garmin_to_notion import clients


def _jwt(expires_in: float) -> str:
    def b64(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return f"{b64({'alg': 'HS256'})}.{b64({'exp': int(time.time() + expires_in), 'client_id': 'FAKE'})}.sig"


def _bundle(expires_in: float) -> dict:
    return {
        "di_token": _jwt(expires_in),
        "di_refresh_token": "fake-refresh-token",
        "di_client_id": "FAKE",
    }


def _b64(bundle: dict) -> str:
    return base64.b64encode(json.dumps(bundle).encode()).decode()


def _write_disk(directory: Path, bundle: dict) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / clients.TOKEN_FILENAME).write_text(json.dumps(bundle))


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Path(self.tmp.name) / "garmin_tokens"
        self.summary = Path(self.tmp.name) / "summary.md"

        env = mock.patch.dict(
            os.environ,
            {"GITHUB_ACTIONS": "true", "GITHUB_STEP_SUMMARY": str(self.summary), "GARMIN_TOKENS": ""},
            clear=False,
        )
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("GARMIN_ALLOW_PASSWORD_LOGIN", None)

        self.login = mock.patch.object(Garmin, "login", autospec=True)
        self.login_mock = self.login.start()
        self.addCleanup(self.login.stop)
        for patcher in (
            mock.patch.object(clients, "TOKENSTORE_DIR", self.store),
            mock.patch.object(clients, "NotionClient"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        sleeper = mock.patch.object(clients.time, "sleep")
        self.sleep = sleeper.start()
        self.addCleanup(sleeper.stop)

    def settings(self):
        return mock.Mock(notion_token="fake-notion", garmin_email="", garmin_password="")

    def refresher(self, new_expires_in: float = 6 * 3600):
        """Patch the DI refresh so it installs a new access token."""
        def fake(client_self):
            client_self.di_token = _jwt(new_expires_in)

        return mock.patch("garminconnect.client.Client._refresh_di_token", autospec=True, side_effect=fake)


class TokenReuse(_Base):
    def test_valid_cached_token_skips_refresh(self):
        _write_disk(self.store, _bundle(6 * 3600))
        with self.refresher() as refresh:
            clients.init_clients(self.settings())
        refresh.assert_not_called()
        self.login_mock.assert_called_once()

    def test_cache_newer_than_secret_is_preferred(self):
        _write_disk(self.store, _bundle(6 * 3600))
        with mock.patch.dict(os.environ, {"GARMIN_TOKENS": _b64(_bundle(-3600))}):
            with self.refresher() as refresh:
                clients.init_clients(self.settings())
        refresh.assert_not_called()

    def test_fresh_secret_beats_older_cache(self):
        _write_disk(self.store, _bundle(600))
        secret = _bundle(6 * 3600)
        with mock.patch.dict(os.environ, {"GARMIN_TOKENS": _b64(secret)}):
            picked, source = clients._pick_tokens()
        self.assertEqual(source, "GARMIN_TOKENS secret")
        self.assertEqual(picked["di_token"], secret["di_token"])

    def test_secret_accepts_raw_json_and_base64(self):
        bundle = _bundle(3600)
        for raw in (json.dumps(bundle), _b64(bundle)):
            with mock.patch.dict(os.environ, {"GARMIN_TOKENS": raw}):
                self.assertEqual(clients._load_tokens_from_env(), bundle)

    def test_token_about_to_expire_is_refreshed_up_front(self):
        _write_disk(self.store, _bundle(60))  # inside the 15 minute margin
        with self.refresher() as refresh:
            clients.init_clients(self.settings())
        refresh.assert_called_once()

    def test_refreshed_token_is_saved_for_next_run(self):
        _write_disk(self.store, _bundle(-7200))
        with self.refresher(6 * 3600):
            clients.init_clients(self.settings())
        saved = json.loads((self.store / clients.TOKEN_FILENAME).read_text())
        self.assertGreater(clients._jwt_exp(saved["di_token"]), time.time() + 5 * 3600)

    def test_expiry_is_logged_and_tokens_are_not(self):
        bundle = _bundle(6 * 3600)
        _write_disk(self.store, bundle)
        with self.assertLogs("garmin_to_notion.clients", level="INFO") as logs:
            clients.init_clients(self.settings())
        text = "\n".join(logs.output)
        self.assertIn("Access-token expiry", text)
        self.assertIn("Reusing still-valid access token", text)
        self.assertNotIn(bundle["di_token"], text)
        self.assertNotIn(bundle["di_refresh_token"], text)


class FailureHandling(_Base):
    def _run_expecting_exit(self):
        with self.assertLogs("garmin_to_notion.clients", level="INFO") as logs:
            with self.assertRaises(SystemExit) as cm:
                clients.init_clients(self.settings())
        return cm.exception.code, "\n".join(logs.output)

    def test_429_in_ci_retries_once_then_exits_without_password_login(self):
        _write_disk(self.store, _bundle(-7200))
        err = GarminConnectAuthenticationError("DI token refresh failed: 429")
        with mock.patch("garminconnect.client.Client._refresh_di_token", side_effect=err) as refresh:
            code, text = self._run_expecting_exit()
        self.assertEqual(code, 1)
        self.assertEqual(refresh.call_count, 2)  # first try + one retry
        self.sleep.assert_called_once_with(90)
        self.login_mock.assert_not_called()  # no profile load and no password login
        self.assertIn("reason=rate_limited_429", text)
        self.assertIn("rate_limited_429", self.summary.read_text())

    def test_rejected_refresh_token_is_classified_and_not_retried(self):
        _write_disk(self.store, _bundle(-7200))
        err = GarminConnectAuthenticationError("DI token refresh failed: 401")
        with mock.patch("garminconnect.client.Client._refresh_di_token", side_effect=err) as refresh:
            code, text = self._run_expecting_exit()
        self.assertEqual(code, 1)
        self.assertEqual(refresh.call_count, 1)
        self.sleep.assert_not_called()
        self.login_mock.assert_not_called()
        self.assertIn("reason=token_rejected_400_401_403", text)

    def test_429_on_profile_load_is_classified_as_rate_limit(self):
        _write_disk(self.store, _bundle(6 * 3600))
        self.login_mock.side_effect = GarminConnectTooManyRequestsError("Too many requests")
        code, text = self._run_expecting_exit()
        self.assertEqual(code, 1)
        self.assertIn("reason=rate_limited_429", text)

    def test_no_tokens_at_all_in_ci_refuses_password_login(self):
        code, _ = self._run_expecting_exit()
        self.assertEqual(code, 1)
        self.login_mock.assert_not_called()

    def test_old_garth_secret_is_rejected_with_instructions(self):
        legacy = {"oauth1": {"oauth_token": "x"}, "oauth2": {"access_token": "y"}}
        with mock.patch.dict(os.environ, {"GARMIN_TOKENS": _b64(legacy)}):
            with self.assertLogs("garmin_to_notion.clients", level="INFO") as logs:
                with self.assertRaises(SystemExit):
                    clients.init_clients(self.settings())
        self.assertIn("old garth-format tokens", "\n".join(logs.output))
        self.login_mock.assert_not_called()

    def test_classifier(self):
        c = clients._classify_auth_error
        self.assertEqual(c("429 Client Error"), clients.REASON_RATE_LIMITED)
        self.assertEqual(c(GarminConnectTooManyRequestsError("x")), clients.REASON_RATE_LIMITED)
        self.assertEqual(c("DI token refresh failed: 401"), clients.REASON_TOKEN_REJECTED)
        self.assertEqual(c(GarminConnectAuthenticationError("bad")), clients.REASON_TOKEN_REJECTED)
        self.assertEqual(c("boom"), clients.REASON_OTHER)
        self.assertEqual(c("took 14290 ms"), clients.REASON_OTHER)  # 429 inside a longer number


class Helpers(unittest.TestCase):
    def test_describe_expiry(self):
        now = 1_000_000.0
        self.assertIn("valid for 1h30m", clients._describe_expiry(now + 5400, now))
        self.assertIn("expired 2h00m ago", clients._describe_expiry(now - 7200, now))
        self.assertEqual(clients._describe_expiry(0), "unknown")

    def test_needs_refresh_margin(self):
        now = 1_000_000.0
        self.assertTrue(clients._needs_refresh(now + 899, now))
        self.assertFalse(clients._needs_refresh(now + 901, now))
        self.assertTrue(clients._needs_refresh(0, now))  # unknown expiry -> refresh

    def test_jwt_exp_handles_garbage(self):
        self.assertEqual(clients._jwt_exp("not-a-jwt"), 0.0)
        self.assertEqual(clients._jwt_exp(None), 0.0)
        self.assertGreater(clients._jwt_exp(_jwt(100)), time.time())


if __name__ == "__main__":
    unittest.main()
