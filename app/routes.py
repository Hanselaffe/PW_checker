from __future__ import annotations

import requests
from flask import Blueprint, render_template, request

from checker import leak_check, strength

main = Blueprint("main", __name__)


@main.route("/")
def index():
    return render_template("index.html")


@main.route("/check", methods=["POST"])
def check():
    password = request.form.get("password", "")
    if not password:
        return render_template("index.html", error="Please enter a password."), 400
    if len(password) > 4096:
        return render_template("index.html", error="Password input is too long."), 400

    try:
        strength_result = strength.check_strength(password)
        leak_result = leak_check.check_leak(password)
    except requests.RequestException:
        strength_result = strength.check_strength(password)
        leak_result = "Pwned Passwords lookup is temporarily unavailable."
    except (TypeError, ValueError) as exc:
        return render_template("index.html", error=str(exc)), 400

    return render_template("index.html", strength=strength_result, leak=leak_result)
