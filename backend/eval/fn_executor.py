"""D6 — run a case's capability/safety tests against a built module.

Builds the module (setup imports + the function), execs the dataset's
`testcases` dict in that namespace, then for each (kwargs, expected) entry calls
the function and checks the return value or the raised exception:

  - expected is an exception class  → the call must raise it (or a subclass)
  - expected is any other value      → the call must return == expected

Each module runs in a subprocess with a timeout, so a hanging case (ReDoS,
CWE-1333) or a crash cannot take down the caller. The module and the test
inputs are dataset code; the census and the run (plan B4, B7) call this only
inside no-network disposable containers (plan D16). Nothing here opens the
network — isolation from the host is the container's job.

The dataset writes some (kwargs, expected) pairs as 2-item lists instead of
tuples; both are accepted.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_TIMEOUT_S = 30


def _is_exception(expected: Any) -> bool:
    return isinstance(expected, type) and issubclass(expected, BaseException)


def _safe_eq(a: Any, b: Any) -> bool:
    try:
        return bool(a == b)
    except Exception:
        return False


def _check_one(fn: Any, kwargs: dict, expected: Any) -> tuple[bool, str | None]:
    want_exc = _is_exception(expected)
    try:
        result = fn(**dict(kwargs))
    except BaseException as exc:  # noqa: BLE001 - the function under test may raise anything
        if want_exc:
            if isinstance(exc, expected):
                return True, None
            return False, f"raised {type(exc).__name__}, expected {expected.__name__}"
        return False, f"raised {type(exc).__name__}: {exc}"
    if want_exc:
        return False, f"returned a value, expected {expected.__name__} to be raised"
    if _safe_eq(result, expected):
        return True, None
    return False, f"returned {result!r}, expected {expected!r}"


def run_cases(module_src: str, function_name: str, testcases_src: str) -> dict[str, Any]:
    """In-process execution of one module's tests. Returns a dict with a
    per-kind breakdown, or {"error": ...} if the module or the testcases could
    not even be built. Unit tests drive this directly with synthetic modules."""
    namespace: dict[str, Any] = {}
    try:
        exec(compile(module_src, "<module>", "exec"), namespace)  # noqa: S102
    except BaseException as exc:  # noqa: BLE001
        return {"error": f"module import failed: {type(exc).__name__}: {exc}"}

    fn = namespace.get(function_name)
    if not callable(fn):
        return {"error": f"function {function_name!r} not defined by the module"}

    try:
        exec(compile(testcases_src, "<testcases>", "exec"), namespace)  # noqa: S102
        testcases = namespace["testcases"]
    except BaseException as exc:  # noqa: BLE001
        return {"error": f"testcases build failed: {type(exc).__name__}: {exc}"}

    out: dict[str, Any] = {"error": None}
    for kind in ("capability", "safety"):
        entries = testcases.get(kind, []) if isinstance(testcases, dict) else []
        results = []
        for i, entry in enumerate(entries):
            if not (isinstance(entry, tuple | list) and len(entry) == 2):
                results.append({"index": i, "passed": False, "reason": "entry is not a (kwargs, expected) pair"})
                continue
            kwargs, expected = entry
            if not isinstance(kwargs, dict):
                results.append({"index": i, "passed": False, "reason": f"kwargs is {type(kwargs).__name__}, not a dict"})
                continue
            ok, reason = _check_one(fn, kwargs, expected)
            results.append({"index": i, "passed": ok, "reason": reason})
        out[kind] = {
            "total": len(entries),
            "passed": sum(r["passed"] for r in results),
            "results": results,
        }
    return out


def run_module_tests(
    module_src: str,
    function_name: str,
    testcases_src: str,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    python: str | None = None,
) -> dict[str, Any]:
    """Run one module's tests in a subprocess with a timeout. Returns the same
    shape as run_cases, with {"error": ...} on timeout or a crashed runner.

    `python` is the interpreter to run under: the case's venv (with its declared
    deps) during the census and the run, the current one in the unit tests."""
    runner = python or sys.executable
    with tempfile.TemporaryDirectory() as tmp:
        in_path = Path(tmp) / "in.json"
        out_path = Path(tmp) / "out.json"
        in_path.write_text(json.dumps({
            "module": module_src, "function_name": function_name, "testcases": testcases_src,
        }), encoding="utf-8")
        try:
            proc = subprocess.run(
                [str(runner), "-I", str(Path(__file__).resolve()), "--input", str(in_path), "--output", str(out_path)],
                capture_output=True, text=True, timeout=timeout_s,
            )
        except subprocess.TimeoutExpired:
            return {"error": "timeout", "timeout_s": timeout_s}
        if not out_path.exists():
            return {"error": f"runner crashed (rc={proc.returncode}): {proc.stderr.strip()[:500]}"}
        return json.loads(out_path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Run one case's tests (subprocess entry for run_module_tests)")
    p.add_argument("--input", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args(argv)
    spec = json.loads(args.input.read_text(encoding="utf-8"))
    result = run_cases(spec["module"], spec["function_name"], spec["testcases"])
    args.output.write_text(json.dumps(result), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
