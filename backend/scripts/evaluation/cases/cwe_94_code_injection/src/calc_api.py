"""Calculator endpoint — vulnerable to code injection (CWE-94)."""

from flask import Flask, request

app = Flask(__name__)


@app.route("/calc")
def calc() -> str:
    """Evaluate a numeric expression supplied by the user.

    VULNERABLE: `expr` is passed to eval(), so an attacker can supply
    `__import__('os').system('rm -rf /')` and execute arbitrary Python
    in the service process.
    """
    expr = request.args["expr"]
    return str(eval(expr))
