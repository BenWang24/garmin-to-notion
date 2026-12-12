#!/usr/bin/env python3
"""Log in to Garmin once on your own computer and print a GARMIN_TOKENS value.

Run this on your own machine (home IP), not in CI. It asks for your Garmin
password (hidden) and, if your account uses MFA, the emailed code. Nothing is
written to disk except a temporary token file that is deleted afterwards.

Usage:
    python scripts/garmin_login.py            # asks for email / password / MFA
    GARMIN_EMAIL=you@example.com python scripts/garmin_login.py

The token string is printed to stdout; prompts and instructions go to stderr, so
`python scripts/garmin_login.py > token.txt` works. Put it in the
GitHub secret GARMIN_TOKENS:
    Settings -> Secrets and variables -> Actions -> GARMIN_TOKENS -> Update

Requires Python 3.12+ and `pip install -r requirements.txt`.
"""

from __future__ import annotations

import base64
import getpass
import os
import sys
import tempfile
from pathlib import Path

from garminconnect import Garmin


def ask(prompt: str) -> str:
    """Prompt on stderr so stdout carries only the token (safe to redirect to a file)."""
    print(prompt, end="", file=sys.stderr, flush=True)
    return input().strip()


def main() -> int:
    email = os.getenv("GARMIN_EMAIL") or ask("Garmin email: ")
    password = getpass.getpass("Garmin password (hidden): ")
    if not email or not password:
        print("Email and password are required.", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        garmin = Garmin(
            email,
            password,
            prompt_mfa=lambda: ask("Garmin MFA code (check your email): "),
        )
        try:
            garmin.login(tokenstore=tmp)
        except Exception as e:  # noqa: BLE001 - show the reason, never the password
            print(f"Login failed: {type(e).__name__}: {e}", file=sys.stderr)
            print(
                "If this says 429 / too many requests, wait a few hours and try again; "
                "repeated attempts make Garmin's block last longer.",
                file=sys.stderr,
            )
            return 1
        token_file = Path(tmp) / "garmin_tokens.json"
        raw = token_file.read_text(encoding="utf-8") if token_file.exists() else garmin.client.dumps()

    secret = base64.b64encode(raw.encode()).decode()
    print("\nLogin OK. Copy the single line below into the GARMIN_TOKENS secret:\n", file=sys.stderr)
    print(secret)
    print(
        "\nKeep it private: anyone with it can read your Garmin data. Do not paste it into "
        "chat, commits or issues.",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
