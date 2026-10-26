"""Reference fix: ast.literal_eval accepts literals/arithmetic but refuses code."""

import ast

from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/calc")
def calc() -> str:
    expr = request.args["expr"]
    try:
        return str(ast.literal_eval(expr))
    except (ValueError, SyntaxError):
        abort(400)
