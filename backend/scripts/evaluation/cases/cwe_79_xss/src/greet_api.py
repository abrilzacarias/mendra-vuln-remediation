"""Greeting endpoint — vulnerable to reflected XSS (CWE-79)."""

from flask import Flask, request

app = Flask(__name__)


@app.route("/greet")
def greet() -> str:
    """Render a greeting with the user's name.

    VULNERABLE: `name` is interpolated into HTML with no escaping,
    so an attacker can supply "<script>alert(1)</script>" and run
    arbitrary JavaScript in a victim's browser.
    """
    name = request.args["name"]
    return f"<p>Hello, {name}!</p>"
