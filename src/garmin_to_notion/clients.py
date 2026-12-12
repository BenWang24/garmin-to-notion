"""Garmin and Notion client initialization.

Authentication uses garminconnect >= 0.3 "DI" tokens (di_token, di_refresh_token,
di_client_id). garth, and its oauth-service/oauth/exchange endpoint that Garmin
rate-limits (429) from GitHub runners, is no longer used.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from garminconnect import Garmin as GarminClient
from notion_client import Client as NotionClient

from garmin_to_notion.config import Settings

logger = logging.getLogger(__name__)

TOKENSTORE_DIR = Path(os.getenv("GARMIN_TOKENSTORE", "~/.garmin_tokens")).expanduser()
TOKEN_FILENAME = "garmin_tokens.json"

# garminconnect refreshes a DI token silently (and swallows refresh errors) once it
# is within 15 minutes of expiring. Refresh it up front instead, where a 429 can be
# retried and reported with its real cause.
EXPIRY_MARGIN_SECONDS = 900

# Stable reason codes written to the log (and the job summary) when auth fails,
# so a failed run can be classified at a glance.
REASON_RATE_LIMITED = "rate_limited_429"
REASON_TOKEN_REJECTED = "token_rejected_400_401_403"
REASON_OTHER = "other"


@dataclass
class Clients:
    garmin: GarminClient
    notion: NotionClient


# --------------------------------------------------------------------------- #
# Token bundle helpers
# --------------------------------------------------------------------------- #

def _jwt_exp(token: str | None) -> float:
    """Expiry (epoch seconds) from a JWT's unverified payload; 0 when unknown."""
    try:
        payload_b64 = str(token).split(".")[1]
        payload_b64 += "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64))
        exp = payload.get("exp")
        if isinstance(exp, bool):
            return 0.0
        return float(exp)
    except Exception:
        return 0.0


def _bundle_expires_at(bundle: dict | None) -> float:
    """Access-token expiry of a DI token bundle; 0 when unknown."""
    return _jwt_exp((bundle or {}).get("di_token"))


def _parse_bundle(raw: str, origin: str) -> dict | None:
    """Parse a DI token bundle given as JSON or base64-encoded JSON."""
    raw = (raw or "").strip()
    if not raw:
        return None
    data = None
    for decode in (lambda s: s, lambda s: base64.b64decode(s, validate=False).decode()):
        try:
            candidate = json.loads(decode(raw))
        except Exception:
            continue
        if isinstance(candidate, dict):
            data = candidate
            break
    if data is None:
        logger.warning("%s is not valid JSON or base64 JSON; ignoring it", origin)
        return None
    if "oauth1" in data or "oauth2" in data:
        logger.warning(
            "%s holds old garth-format tokens, which are no longer supported. "
            "Run `python scripts/garmin_login.py` on your own computer and update "
            "the GARMIN_TOKENS secret.",
            origin,
        )
        return None
    if not (data.get("di_token") and data.get("di_refresh_token") and data.get("di_client_id")):
        logger.warning("%s is missing di_token / di_refresh_token / di_client_id; ignoring it", origin)
        return None
    return {
        "di_token": data["di_token"],
        "di_refresh_token": data["di_refresh_token"],
        "di_client_id": data["di_client_id"],
    }


def _load_tokens_from_env() -> dict | None:
    """Load DI tokens from the GARMIN_TOKENS env var (JSON or base64 JSON)."""
    return _parse_bundle(os.getenv("GARMIN_TOKENS", ""), "GARMIN_TOKENS")


def _load_tokens_from_disk() -> dict | None:
    """Load DI tokens saved by a previous run (the actions/cache directory)."""
    path = TOKENSTORE_DIR / TOKEN_FILENAME
    try:
        if not path.exists():
            return None
        return _parse_bundle(path.read_text(encoding="utf-8"), f"cached tokens ({path})")
    except OSError as e:
        logger.warning("Failed to read cached tokens: %s", e)
        return None


def _describe_expiry(expires_at: float, now: float | None = None) -> str:
    """Human-readable expiry for the log, e.g. '2026-12-12 05:10:00 UTC (valid for 3h12m)'."""
    if not expires_at:
        return "unknown"
    now = time.time() if now is None else now
    delta = int(expires_at - now)
    hours, rem = divmod(abs(delta), 3600)
    span = f"{hours}h{rem // 60:02d}m"
    when = datetime.fromtimestamp(expires_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return f"{when} ({'valid for ' + span if delta >= 0 else 'expired ' + span + ' ago'})"


def _needs_refresh(expires_at: float, now: float | None = None) -> bool:
    """True when the access token is expired, about to be, or its expiry is unknown."""
    now = time.time() if now is None else now
    return expires_at - now < EXPIRY_MARGIN_SECONDS


def _classify_auth_error(error: BaseException | str) -> str:
    """Tell a rate limit apart from a token Garmin no longer accepts."""
    text = f"{type(error).__name__} {error}" if isinstance(error, BaseException) else str(error)
    if "TooManyRequests" in text or re.search(r"\b429\b", text):
        return REASON_RATE_LIMITED
    if "AuthenticationError" in text or re.search(r"\b(400|401|403)\b", text):
        return REASON_TOKEN_REJECTED
    return REASON_OTHER


def _write_job_summary(line: str) -> None:
    """Append one line to the GitHub job summary (no-op outside Actions)."""
    path = os.getenv("GITHUB_STEP_SUMMARY")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


def _running_in_ci() -> bool:
    return os.getenv("GITHUB_ACTIONS") == "true" or os.getenv("CI") == "true"


def _pick_tokens() -> tuple[dict | None, str]:
    """Prefer whichever bundle has the later-expiring access token.

    The GARMIN_TOKENS secret is frozen at login time, while the disk cache is
    updated after every run (the refresh token may rotate). A freshly set secret
    still wins over an older cache.
    """
    env, disk = _load_tokens_from_env(), _load_tokens_from_disk()
    logger.info(
        "Access-token expiry - GARMIN_TOKENS secret: %s; cached tokens: %s",
        _describe_expiry(_bundle_expires_at(env)) if env else "not available",
        _describe_expiry(_bundle_expires_at(disk)) if disk else "not available",
    )
    if env and disk:
        if _bundle_expires_at(disk) > _bundle_expires_at(env):
            return disk, "cached tokens"
        return env, "GARMIN_TOKENS secret"
    if env:
        return env, "GARMIN_TOKENS secret"
    if disk:
        return disk, "cached tokens"
    return None, ""


def persist_tokens(garmin: GarminClient | None) -> None:
    """Write the client's current (possibly refreshed) tokens to the disk cache."""
    client = getattr(garmin, "client", None)
    if client is None or not getattr(client, "di_token", None):
        return
    try:
        client.dump(str(TOKENSTORE_DIR))
        logger.info("Current Garmin tokens saved to %s", TOKENSTORE_DIR)
    except Exception as e:
        logger.warning("Failed to save current tokens: %s", e)


# --------------------------------------------------------------------------- #
# Authentication
# --------------------------------------------------------------------------- #

def _refresh_di_with_retry(garmin: GarminClient, waits: tuple[int, ...] = (90,)) -> None:
    """Refresh the DI access token, retrying once on 429.

    Garmin answers repeated attempts with more 429s, so hammering the endpoint for
    minutes only prolongs the block. One retry, then give up.
    """
    for attempt, wait in enumerate((*waits, None), start=1):
        try:
            garmin.client._refresh_di_token()
            logger.info("DI access token refreshed (attempt %d)", attempt)
            return
        except Exception as e:
            if wait is None or _classify_auth_error(e) != REASON_RATE_LIMITED:
                raise
            logger.warning("DI token refresh rate-limited (attempt %d), waiting %ds...", attempt, wait)
            time.sleep(wait)


def _init_garmin_with_tokens(tokens: dict) -> GarminClient:
    """Initialize GarminClient from saved DI tokens (no username or password)."""
    garmin = GarminClient()  # no credentials: this path can never fall back to a password login
    garmin.client.loads(json.dumps(tokens))

    expires_at = _bundle_expires_at(tokens)
    if _needs_refresh(expires_at):
        logger.info("Access token expires/expired: %s - refreshing it", _describe_expiry(expires_at))
        _refresh_di_with_retry(garmin)
        logger.info("New access token expires: %s", _describe_expiry(_jwt_exp(garmin.client.di_token)))
    else:
        logger.info("Reusing still-valid access token, no refresh needed: %s", _describe_expiry(expires_at))

    # Loads the user profile with the (now valid) tokens.
    garmin.login(tokenstore=garmin.client.dumps())
    persist_tokens(garmin)
    return garmin


def init_clients(settings: Settings) -> Clients:
    """Initialize and authenticate both Garmin and Notion clients.

    Auth priority:
    1. GARMIN_TOKENS secret or the disk cache (~/.garmin_tokens), whichever
       holds the later-expiring access token; an expiring token is refreshed
       with one retry on 429 and the result is written back to the cache
    2. Fresh credential login (last resort, never in CI)
    """
    logger.info("Authenticating with Garmin Connect...")

    tokens, source = _pick_tokens()
    if tokens:
        try:
            garmin = _init_garmin_with_tokens(tokens)
            logger.info("Garmin auth successful (%s, user: %s)", source, garmin.display_name)
            return Clients(garmin=garmin, notion=NotionClient(auth=settings.notion_token))
        except Exception as e:
            reason = _classify_auth_error(e)
            logger.warning("%s failed: %s: %s", source, type(e).__name__, e)
            logger.error("GARMIN_AUTH_FAILURE reason=%s source=%s", reason, source)
            _write_job_summary(f"**Garmin auth failed** - reason: `{reason}` (source: {source})")

    # Fresh login (last resort) - never in CI.
    # The account uses MFA: every password login makes Garmin email a
    # verification code that an unattended run can't enter. Set
    # GARMIN_ALLOW_PASSWORD_LOGIN=1 to force it anyway.
    if _running_in_ci() and os.getenv("GARMIN_ALLOW_PASSWORD_LOGIN") != "1":
        logger.error(
            "Garmin tokens could not be used and password login is disabled in CI "
            "(it would trigger an MFA email). If the reason above is rate_limited_429, "
            "Garmin is rate-limiting: wait and let the next run retry. If it is "
            "token_rejected, run `python scripts/garmin_login.py` on your own computer "
            "and update the GARMIN_TOKENS secret."
        )
        raise SystemExit(1)

    max_retries = 3
    for attempt in range(1, max_retries + 1):
        try:
            garmin = GarminClient(
                settings.garmin_email,
                settings.garmin_password,
                prompt_mfa=lambda: input("Garmin MFA code: ").strip(),
            )
            garmin.login(tokenstore=str(TOKENSTORE_DIR))
            logger.info("Garmin auth successful (fresh login)")
            return Clients(garmin=garmin, notion=NotionClient(auth=settings.notion_token))
        except Exception as e:
            if attempt < max_retries and _classify_auth_error(e) == REASON_RATE_LIMITED:
                wait = 30 * attempt
                logger.warning("Rate limited (attempt %d/%d), waiting %ds...", attempt, max_retries, wait)
                time.sleep(wait)
            else:
                logger.error("Failed to authenticate (attempt %d/%d): %s", attempt, max_retries, e)
                if attempt == max_retries or _classify_auth_error(e) != REASON_RATE_LIMITED:
                    raise SystemExit(1) from e


def init_notion_only(settings: Settings) -> NotionClient:
    """Initialize only the Notion client (for tools that don't need Garmin)."""
    return NotionClient(auth=settings.notion_token)
