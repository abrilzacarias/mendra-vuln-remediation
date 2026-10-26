"""Reference fix: escape the user input before placing it in HTML."""

import html

from flask import Flask, request

app = Flask(__name__)


@app.route("/greet")
def greet() -> str:
    name = request.args["name"]
    return f"<p>Hello, {html.escape(name)}!</p>"
