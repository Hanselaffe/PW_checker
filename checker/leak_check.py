"""Privacy-preserving password exposure checks via HIBP Pwned Passwords."""

from __future__ import annotations

import hashlib

import requests

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
_REQUEST_TIMEOUT_SECONDS = 8
_MAX_PASSWORD_LENGTH = 4096


def _sha1_parts(password: str) -> tuple[str, str]:
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if not password:
        raise ValueError("password must not be empty")
    if len(password) > _MAX_PASSWORD_LENGTH:
        raise ValueError("password is too long")
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def parse_range_response(response_text: str, suffix: str) -> int:
    """Return the breach count for a SHA-1 suffix from an HIBP range response."""
    wanted = suffix.upper()
    for raw_line in response_text.splitlines():
        if ":" not in raw_line:
            continue
        candidate, raw_count = raw_line.split(":", 1)
        if candidate.strip().upper() != wanted:
            continue
        try:
            count = int(raw_count.strip())
        except ValueError:
            continue
        return max(count, 0)
    return 0


def check_leak_count(password: str, *, session: requests.Session | None = None) -> int:
    """Check a password with HIBP k-anonymity without transmitting the plaintext."""
    prefix, suffix = _sha1_parts(password)
    client = session or requests.Session()
    response = client.get(
        HIBP_RANGE_URL.format(prefix=prefix),
        headers={
            "Add-Padding": "true",
            "User-Agent": "PW-checker/2026-maintenance",
        },
        timeout=_REQUEST_TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    return parse_range_response(response.text, suffix)


def check_leak(password: str) -> str:
    """Return a human-readable HIBP Pwned Passwords result."""
    count = check_leak_count(password)
    if count:
        return f"This password appears {count} times in the Pwned Passwords corpus."
    return "This password was not found in the Pwned Passwords corpus."
