# PW_checker

A small Flask application for local password-quality feedback and privacy-preserving compromised-password checks.

## 2026 privacy refresh

The maintenance branch fixes the largest privacy and maintenance problems in the original prototype:

- removes the custom API path that transmitted the plaintext password and API key in a URL;
- uses only HIBP Pwned Passwords k-anonymity (first five SHA-1 characters);
- enables HIBP response padding;
- adds request timeouts and HTTP error handling;
- never writes the submitted password back into the rendered page;
- disables Flask debug mode and binds the development server to `127.0.0.1`;
- adds `no-store`, `nosniff`, `no-referrer` and CSP response headers;
- updates Flask and Requests dependencies;
- adds standard-library tests for parsing, privacy headers and input handling;
- ignores generated Python/cache/venv artifacts.

## Privacy model

For the Pwned Passwords check, the browser sends the password only to this local Flask process. The application hashes it locally with SHA-1 and sends only the first five hash characters to the HIBP range endpoint. The returned suffixes are compared locally.

The SHA-1 use here is part of the HIBP k-anonymity lookup protocol; it is **not** a recommendation for password storage.

## Requirements

- Python 3.10+

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

Run locally:

```bash
python run.py
```

Then open `http://127.0.0.1:5000/`.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Notes

The local quality score is intentionally only a heuristic. The compromised-password result is a separate signal and should be treated as more important than satisfying arbitrary character-composition rules.
