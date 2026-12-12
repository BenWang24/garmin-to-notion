"""Offline tests for Garmin auth: token reuse, 429 handling, CI password-login guard.

Run:  PYTHONPATH=src python -m unittest discover -s tests -v
No network and no real credentials are used; garth is patched.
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

import garth

from garmin_to_notion import clients


def _bundle(expires_in: float) -> dict:
    """A fake token bundle shaped like scripts/browser_login.py output."""
    now = time.time()
    return {
        "oauth1": {
            "oauth_token": "fake-o1",
            "oauth_token_secret": "fake-o1-secret",
            "domain": "garmin.com",
        },
        "oauth2": {
            "scope": "CONNECT_READ",
            "jti": "fake",
            "token_type": "Bearer",
            "access_token": "fake-access",
            "refresh_token": "fake-refresh",
            "expires_in": int(expires_in),
            "expires_at": int(now + expires_in),
            "refresh_token_expires_in": 2592000,
            "refresh_token_expires_at": int(now + 2592000),
        },
    }


def _b64(bundle: dict) -> str:
    return base64.b64encode(json.dumps(bundle).encode()).decode()


def _write_disk(directory: Path, bundle: dict) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "oauth1_token.json").write_text(json.dumps(bundle["oauth1"]))
    (directory / "oauth2_token.json").write_text(json.dumps(bundle["oauth2"]))


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Path(self.tmp.name) / "garmin_tokens"
        self.summary = Path(self.tmp.name) / "summary.md"

        self.env = mock.patch.dict(
            os.environ,
            {
                "GITHUB_ACTIONS": "true",
                "GITHUB_STEP_SUMMARY": str(self.summary),
                "GARMIN_TOKENS": "",
                "GARMIN_EMAIL": "",
                "GARMIN_PASSWORD": "",
            },
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop("GARMIN_ALLOW_PASSWORD_LOGIN", None)

        patches = [
            mock.patch.object(clients, "TOKENSTORE_DIR", self.store),
            # Profile/settings lookups would hit the network; make them no-ops.
            mock.patch.object(garth.Client, "connectapi", return_value={}),
            mock.patch.object(clients.time, "sleep"),
            mock.patch.object(clients, "NotionClient"),
        ]
        self.mocks = [p.start() for p in patches]
        for p in patches:
            self.addCleanup(p.stop)
        self.sleep = self.mocks[2]

    def settings(self):
        return mock.Mock(notion_token="fake-notion", garmin_email="", garmin_password="")

    def refreshed_token(self) -> garth.sso.OAuth2Token:
        return garth.sso.OAuth2Token(**_bundle(3600)["oauth2"])


class TokenReuse(_Base):
    def test_valid_cached_token_skips_exchange(self):
        _write_disk(self.store, _bundle(6 * 3600))
        with mock.patch.object(garth.Client, "refresh_oauth2") as refresh:
            clients.init_clients(self.settings())
        refresh.assert_not_called()

    def test_cache_newer_than_secret_is_preferred(self):
        old_secret = _bundle(-3600)  # expired secret
        _write_disk(self.store, _bundle(6 * 3600))  # valid cache from a previous run
        with mock.patch.dict(os.environ, {"GARMIN_TOKENS": _b64(old_secret)}):
            with mock.patch.object(garth.Client, "refresh_oauth2") as refresh:
                clients.init_clients(self.settings())
        refresh.assert_not_called()

    def test_fresh_secret_beats_older_cache(self):
        _write_disk(self.store, _bundle(600))
        fresh_secret = _bundle(6 * 3600)
        with mock.patch.dict(os.environ, {"GARMIN_TOKENS": _b64(fresh_secret)}):
            picked, source = clients._pick_tokens()
        self.assertEqual(source, "GARMIN_TOKENS secret")
        self.assertEqual(picked["oauth2"]["expires_at"], fresh_secret["oauth2"]["expires_at"])

    def test_token_about_to_expire_is_refreshed_up_front(self):
        _write_disk(self.store, _bundle(60))  # inside the 5 minute margin
        with mock.patch.object(garth.Client, "refresh_oauth2", autospec=True) as refresh:
            refresh.side_effect = lambda self_: setattr(self_, "oauth2_token", self.refreshed_token())
            clients.init_clients(self.settings())
        refresh.assert_called_once()

    def test_expired_token_refreshed_and_saved_for_next_run(self):
        _write_disk(self.store, _bundle(-7200))
        with mock.patch.object(garth.Client, "refresh_oauth2", autospec=True) as refresh:
            refresh.side_effect = lambda self_: setattr(self_, "oauth2_token", self.refreshed_token())
            clients.init_clients(self.settings())
        saved = json.loads((self.store / "oauth2_token.json").read_text())
        self.assertGreater(saved["expires_at"], time.time() + 3000)

    def test_expiry_is_logged(self):
        _write_disk(self.store, _bundle(6 * 3600))
        with self.assertLogs("garmin_to_notion.clients", level="INFO") as logs:
            with mock.patch.object(garth.Client, "refresh_oauth2"):
                clients.init_clients(self.settings())
        text = "\n".join(logs.output)
        self.assertIn("OAuth2 expiry", text)
        self.assertIn("Reusing still-valid OAuth2 token", text)
        self.assertNotIn("fake-access", text)
        self.assertNotIn("fake-o1-secret", text)


class FailureHandling(_Base):
    def _run_expecting_exit(self):
        with self.assertLogs("garmin_to_notion.clients", level="INFO") as logs:
            with self.assertRaises(SystemExit) as cm:
                clients.init_clients(self.settings())
        return cm.exception.code, "\n".join(logs.output)

    def test_429_in_ci_exits_without_password_login(self):
        _write_disk(self.store, _bundle(-7200))
        err = Exception("429 Client Error: Too Many Requests for url: https://connectapi.garmin.com/oauth-service/oauth/exchange/user/2.0")
        with mock.patch.object(garth.Client, "refresh_oauth2", side_effect=err) as refresh, \
             mock.patch("garminconnect.Garmin.login") as login:
            code, text = self._run_expecting_exit()
        self.assertEqual(code, 1)
        self.assertEqual(refresh.call_count, 2)  # first try + one retry
        self.sleep.assert_called_once_with(90)
        login.assert_not_called()
        self.assertIn("reason=rate_limited_429", text)
        self.assertIn("rate_limited_429", self.summary.read_text())

    def test_rejected_token_is_classified_separately(self):
        _write_disk(self.store, _bundle(-7200))
        err = Exception("401 Client Error: Unauthorized for url: https://connectapi.garmin.com/oauth-service/oauth/exchange/user/2.0")
        with mock.patch.object(garth.Client, "refresh_oauth2", side_effect=err) as refresh, \
             mock.patch("garminconnect.Garmin.login") as login:
            code, text = self._run_expecting_exit()
        self.assertEqual(code, 1)
        self.assertEqual(refresh.call_count, 1)  # no point retrying a 401
        self.sleep.assert_not_called()
        login.assert_not_called()
        self.assertIn("reason=token_rejected_401_403", text)

    def test_no_tokens_at_all_in_ci_still_refuses_password_login(self):
        with mock.patch("garminconnect.Garmin.login") as login:
            code, _ = self._run_expecting_exit()
        self.assertEqual(code, 1)
        login.assert_not_called()

    def test_classifier(self):
        self.assertEqual(clients._classify_auth_error("429 Client Error"), clients.REASON_RATE_LIMITED)
        self.assertEqual(clients._classify_auth_error("403 Forbidden"), clients.REASON_TOKEN_REJECTED)
        self.assertEqual(clients._classify_auth_error("boom"), clients.REASON_OTHER)
        # 429 must not match digits inside a longer number.
        self.assertEqual(clients._classify_auth_error("took 14290 ms"), clients.REASON_OTHER)


class Helpers(unittest.TestCase):
    def test_describe_expiry(self):
        now = 1_000_000.0
        self.assertIn("valid for 1h30m", clients._describe_expiry(now + 5400, now))
        self.assertIn("expired 2h00m ago", clients._describe_expiry(now - 7200, now))
        self.assertEqual(clients._describe_expiry(0), "unknown")

    def test_needs_refresh_margin(self):
        now = 1_000_000.0
        self.assertTrue(clients._needs_refresh(now + 299, now))
        self.assertFalse(clients._needs_refresh(now + 301, now))
        self.assertTrue(clients._needs_refresh(now - 1, now))


if __name__ == "__main__":
    unittest.main()
