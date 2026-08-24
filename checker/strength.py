"""Local password-quality heuristics.

The result is informational only; it is not a cryptographic strength estimate.
"""

from __future__ import annotations

import re


_MAX_PASSWORD_LENGTH = 4096


def check_strength(password: str) -> dict[str, object]:
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if len(password) > _MAX_PASSWORD_LENGTH:
        raise ValueError("password is too long")

    length = len(password)
    uppercase = bool(re.search(r"[A-Z]", password))
    lowercase = bool(re.search(r"[a-z]", password))
    digits = bool(re.search(r"\d", password))
    special_chars = bool(re.search(r"[^A-Za-z0-9]", password))

    if length < 8:
        rating = "very short"
        score = 0
    elif length < 12:
        rating = "short"
        score = 1
    elif length < 16:
        rating = "reasonable length"
        score = 2
    elif length < 20:
        rating = "long"
        score = 3
    else:
        rating = "very long"
        score = 4

    return {
        "length": length,
        "uppercase": uppercase,
        "lowercase": lowercase,
        "digits": digits,
        "special_chars": special_chars,
        "score": score,
        "rating": rating,
        "note": "Length is weighted more heavily than composition. Exposure checks are evaluated separately.",
    }
