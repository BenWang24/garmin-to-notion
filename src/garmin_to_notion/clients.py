"""Garmin and Notion client initialization."""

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

# An OAuth2 token that expires within this many seconds is refreshed up front,
# where the 429 retry logic lives, instead of mid-sync where garth would refresh
# it silently with no retry at all.
EXPIRY_MARGIN_SECONDS = 300

# Stable reason codes written to the log (and the job summary) when auth fails,
# so a failed run can be classified at a glance.
REASON_RATE_LIMITED = "rate_limited_429"
REASON_TOKEN_REJECTED = "token_rejected_401_403"
REASON_OTHER = "other"


@dataclass
class Clients:
    garmin: GarminClient
    notion: NotionClient


def _load_tokens_from_env() -> dict | None:
    """Load OAuth tokens from GARMIN_TOKENS env var (base64 JSON bundle)."""
    raw = os.getenv("GARMIN_TOKENS", "").strip()
    if not raw:
        return None
    try:
        data = json.loads(base64.b64decode(raw))
        if "oauth1" in data and "oauth2" in data:
            return data
    except Exception as e:
        logger.warning("Failed to decode GARMIN_TOKENS: %s", e)
    return None


def _load_tokens_from_disk() -> dict | None:
    """Load OAuth tokens from disk (saved by browser_login.py or previous runs)."""
    oauth1_path = TOKENSTORE_DIR / "oauth1_token.json"
    oauth2_path = TOKENSTORE_DIR / "oauth2_token.json"
    if not oauth1_path.exists() or not oauth2_path.exists():
        return None
    try:
        oauth1 = json.loads(oauth1_path.read_text())
        oauth2 = json.loads(oauth2_path.read_text())
        return {"oauth1": oauth1, "oauth2": oauth2}
    except Exception as e:
        logger.warning("Failed to load tokens from disk: %s", e)
    return None


def _save_tokens_to_disk(tokens: dict) -> None:
    """Save OAuth tokens to disk for reuse across runs."""
    try:
        TOKENSTORE_DIR.mkdir(parents=True, exist_ok=True)
        (TOKENSTORE_DIR / "oauth1_token.json").write_text(json.dumps(tokens["oauth1"], indent=2))
        (TOKENSTORE_DIR / "oauth2_token.json").write_text(json.dumps(tokens["oauth2"], indent=2))
        logger.info("Tokens saved to %s", TOKENSTORE_DIR)
    except Exception as e:
        logger.warning("Failed to save tokens: %s", e)


def _expires_at(tokens: dict | None) -> float:
    """OAuth2 access-token expiry (epoch seconds); 0 when unknown."""
    try:
        return float((tokens or {}).get("oauth2", {}).get("expires_at") or 0)
    except (TypeError, ValueError):
        return 0.0


def _describe_expiry(expires_at: float, now: float | None = None) -> str:
    """Human-readable OAuth2 expiry for the log, e.g. '2026-12-12 05:10:00 UTC (valid for 3h12m)'."""
    if not expires_at:
        return "unknown"
    now = time.time() if now is None else now
    delta = int(expires_at - now)
    hours, rem = divmod(abs(delta), 3600)
    span = f"{hours}h{rem // 60:02d}m"
    when = datetime.fromtimestamp(expires_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return f"{when} ({'valid for ' + span if delta >= 0 else 'expired ' + span + ' ago'})"


def _needs_refresh(expires_at: float, now: float | None = None) -> bool:
    """True when the OAuth2 token is expired or about to be (within the margin)."""
    now = time.time() if now is None else now
    return expires_at - now < EXPIRY_MARGIN_SECONDS


def _classify_auth_error(error: BaseException | str) -> str:
    """Tell a rate limit apart from a token Garmin no longer accepts."""
    text = str(error)
    if re.search(r"\b429\b", text):
        return REASON_RATE_LIMITED
    if re.search(r"\b(401|403)\b", text):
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
    """Prefer whichever bundle has the newer OAuth2 token.

    The GARMIN_TOKENS secret is frozen at login time, while the disk cache is
    updated after every run. Always starting from the secret meant every run
    re-did the OAuth2 exchange, and Garmin rate-limits that exchange (429)
    from GitHub runners. A freshly set secret still wins over an older cache.
    """
    env, disk = _load_tokens_from_env(), _load_tokens_from_disk()
    logger.info(
        "OAuth2 expiry - GARMIN_TOKENS secret: %s; cached tokens: %s",
        _describe_expiry(_expires_at(env)) if env else "not available",
        _describe_expiry(_expires_at(disk)) if disk else "not available",
    )
    if env and disk:
        if _expires_at(disk) > _expires_at(env):
            return disk, "cached tokens"
        return env, "GARMIN_TOKENS secret"
    if env:
        return env, "GARMIN_TOKENS secret"
    if disk:
        return disk, "cached tokens"
    return None, ""


def _refresh_oauth2_with_retry(garmin: GarminClient, waits: tuple[int, ...] = (90,)) -> None:
    """Exchange OAuth1 for a new OAuth2 token, retrying once on 429.

    Garmin answers repeated exchange attempts with more 429s, so hammering the
    endpoint for minutes only prolongs the block. One retry, then give up.
    """
    for attempt, wait in enumerate((*waits, None), start=1):
        try:
            garmin.garth.refresh_oauth2()
            logger.info("OAuth2 token refreshed (attempt %d)", attempt)
            return
        except Exception as e:
            if wait is None or "429" not in str(e):
                raise
            logger.warning("OAuth2 refresh rate-limited (attempt %d), waiting %ds...", attempt, wait)
            time.sleep(wait)


def persist_tokens(garmin: GarminClient | None) -> None:
    """Write the client's current (possibly refreshed) tokens to the disk cache."""
    if garmin is None or getattr(garmin, "garth", None) is None:
        return
    try:
        garmin.garth.dump(str(TOKENSTORE_DIR))
        logger.info("Current Garmin tokens saved to %s", TOKENSTORE_DIR)
    except Exception as e:
        logger.warning("Failed to save current tokens: %s", e)


def _init_garmin_with_tokens(tokens: dict) -> GarminClient:
    """Initialize GarminClient using pre-obtained OAuth tokens (no SSO login)."""
    import garth

    # Use __init__ so all class-level URL attributes are set
    garmin = GarminClient()
    garmin.garth = garth.Client(domain=tokens["oauth1"].get("domain", "garmin.com"))

    # Load OAuth1 token
    oauth1 = tokens["oauth1"]
    garmin.garth.oauth1_token = garth.sso.OAuth1Token(
        oauth_token=oauth1["oauth_token"],
        oauth_token_secret=oauth1["oauth_token_secret"],
        mfa_token=oauth1.get("mfa_token"),
        mfa_expiration_timestamp=oauth1.get("mfa_expiration_timestamp"),
        domain=oauth1.get("domain", "garmin.com"),
    )

    # Load OAuth2 token
    oauth2 = tokens["oauth2"]
    garmin.garth.oauth2_token = garth.sso.OAuth2Token(
        **{k: v for k, v in oauth2.items() if k in garth.sso.OAuth2Token.__dataclass_fields__}
    )
    expires_at = float(getattr(garmin.garth.oauth2_token, "expires_at", 0) or 0)
    if _needs_refresh(expires_at):
        logger.info("OAuth2 token expires/expired: %s - exchanging for a new one", _describe_expiry(expires_at))
        _refresh_oauth2_with_retry(garmin)
        logger.info(
            "New OAuth2 token expires: %s",
            _describe_expiry(float(garmin.garth.oauth2_token.expires_at)),
        )
    else:
        logger.info("Reusing still-valid OAuth2 token, no exchange needed: %s", _describe_expiry(expires_at))
    persist_tokens(garmin)

    # Load profile (socialProfile works with OAuth2 bearer tokens)
    try:
        profile = garmin.garth.connectapi("/userprofile-service/socialProfile")
        if profile and isinstance(profile, dict):
            garmin.display_name = profile.get("displayName")
            garmin.full_name = profile.get("fullName", profile.get("displayName"))
    except Exception:
        garmin.display_name = None
        garmin.full_name = None

    # Load settings
    try:
        settings = garmin.garth.connectapi("/userprofile-service/usersettings")
        if settings and isinstance(settings, dict) and "userData" in settings:
            garmin.unit_system = settings["userData"].get("measurementSystem")
        else:
            garmin.unit_system = None
    except Exception:
        garmin.unit_system = None

    return garmin


def init_clients(settings: Settings) -> Clients:
    """Initialize and authenticate both Garmin and Notion clients.

    Auth priority:
    1. GARMIN_TOKENS secret or the disk cache (~/.garmin_tokens), whichever
       holds the newer OAuth2 token; an expired OAuth2 token is refreshed with
       backoff on 429 and the result is written back to the cache
    2. Fresh credential login with retry + backoff (last resort)
    """
    logger.info("Authenticating with Garmin Connect...")

    # 1–2. Use the newer of the GARMIN_TOKENS secret and the disk cache
    tokens, source = _pick_tokens()
    if tokens:
        try:
            garmin = _init_garmin_with_tokens(tokens)
            logger.info("Garmin auth successful (%s, user: %s)", source, garmin.display_name)
            return Clients(garmin=garmin, notion=NotionClient(auth=settings.notion_token))
        except Exception as e:
            reason = _classify_auth_error(e)
            logger.warning("%s failed: %s", source, e)
            logger.error("GARMIN_AUTH_FAILURE reason=%s source=%s", reason, source)
            _write_job_summary(f"**Garmin auth failed** - reason: `{reason}` (source: {source})")

    # 3. Fresh login (last resort) — never in CI.
    # The account uses MFA: every password login makes Garmin email a
    # verification code that an unattended run can't enter, so CI runs only
    # spammed the inbox and then crashed with "OAuth1 token is required for
    # OAuth2 refresh". Set GARMIN_ALLOW_PASSWORD_LOGIN=1 to force it anyway.
    if _running_in_ci() and os.getenv("GARMIN_ALLOW_PASSWORD_LOGIN") != "1":
        logger.error(
            "Garmin tokens could not be used and password login is disabled in CI "
            "(it would trigger an MFA email). If the error above is 429, Garmin is "
            "rate-limiting: wait and let the next run retry. If the tokens expired, "
            "run `python scripts/browser_login.py` locally and update the "
            "GARMIN_TOKENS secret."
        )
        raise SystemExit(1)

    max_retries = 3
    for attempt in range(1, max_retries + 1):
        try:
            garmin = GarminClient(settings.garmin_email, settings.garmin_password)
            garmin.login()
            logger.info("Garmin auth successful (fresh login)")
            # Save garth tokens for next time
            try:
                TOKENSTORE_DIR.mkdir(parents=True, exist_ok=True)
                garmin.garth.dump(str(TOKENSTORE_DIR))
            except Exception:
                pass
            return Clients(garmin=garmin, notion=NotionClient(auth=settings.notion_token))
        except Exception as e:
            if attempt < max_retries and "429" in str(e):
                wait = 30 * attempt
                logger.warning("Rate limited (attempt %d/%d), waiting %ds...", attempt, max_retries, wait)
                time.sleep(wait)
            else:
                logger.error("Failed to authenticate (attempt %d/%d): %s", attempt, max_retries, e)
                if attempt == max_retries:
                    raise SystemExit(1) from e


def init_notion_only(settings: Settings) -> NotionClient:
    """Initialize only the Notion client (for tools that don't need Garmin)."""
    return NotionClient(auth=settings.notion_token)
