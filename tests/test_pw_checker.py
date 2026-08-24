from __future__ import annotations

import hashlib
import unittest
from unittest.mock import Mock, patch

from app import create_app
from checker import leak_check, strength


class LeakCheckTests(unittest.TestCase):
    def test_parse_range_response_finds_suffix(self) -> None:
        password = "example-password"
        digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        suffix = digest[5:]
        response = f"AAAA:1\n{suffix}:42\nBBBB:0\n"
        self.assertEqual(leak_check.parse_range_response(response, suffix), 42)

    def test_check_leak_count_uses_only_prefix_and_padding(self) -> None:
        password = "example-password"
        digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix, suffix = digest[:5], digest[5:]

        response = Mock()
        response.text = f"{suffix}:7\n"
        response.raise_for_status.return_value = None
        session = Mock()
        session.get.return_value = response

        self.assertEqual(leak_check.check_leak_count(password, session=session), 7)

        args, kwargs = session.get.call_args
        self.assertEqual(args[0], f"https://api.pwnedpasswords.com/range/{prefix}")
        self.assertNotIn(password, args[0])
        self.assertNotIn(suffix, args[0])
        self.assertEqual(kwargs["headers"]["Add-Padding"], "true")
        self.assertGreater(kwargs["timeout"], 0)

    def test_empty_password_rejected(self) -> None:
        with self.assertRaises(ValueError):
            leak_check.check_leak_count("")


class StrengthTests(unittest.TestCase):
    def test_length_weighted_rating(self) -> None:
        result = strength.check_strength("a" * 20)
        self.assertEqual(result["score"], 4)
        self.assertEqual(result["rating"], "very long")


class FlaskTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app()
        self.app.testing = True
        self.client = self.app.test_client()

    def test_index_security_headers(self) -> None:
        response = self.client.get("/")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["Pragma"], "no-cache")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])

    def test_index_has_no_api_key_field(self) -> None:
        response = self.client.get("/")
        body = response.get_data(as_text=True).lower()
        self.assertNotIn("api_key", body)
        self.assertIn('type="password"', body)

    def test_password_is_not_reflected_in_response(self) -> None:
        password = "do-not-reflect-this-password-123!"
        with patch("app.routes.strength.check_strength") as check_strength, patch(
            "app.routes.leak_check.check_leak"
        ) as check_leak:
            check_strength.return_value = {
                "length": len(password),
                "score": 4,
                "rating": "very long",
                "uppercase": True,
                "lowercase": True,
                "digits": True,
                "special_chars": True,
                "note": "test",
            }
            check_leak.return_value = "Pwned Passwords lookup test result."

            response = self.client.post("/check", data={"password": password})

        self.assertEqual(response.status_code, 200)
        self.assertNotIn(password, response.get_data(as_text=True))

    def test_empty_password_rejected(self) -> None:
        response = self.client.post("/check", data={"password": ""})
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
