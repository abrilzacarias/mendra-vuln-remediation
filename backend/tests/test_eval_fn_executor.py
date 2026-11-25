"""D6 test executor. Synthetic modules only — no dataset code runs here."""

from eval import fn_executor as fx

# A "patched" function: validates its input. A "vulnerable" one: never raises.
PATCHED = "def f(x):\n    if x < 0:\n        raise ValueError('neg')\n    return x * 2\n"
VULNERABLE = "def f(x):\n    return x * 2\n"
TC = 'testcases = {"capability": [({"x": 3}, 6)], "safety": [({"x": -1}, ValueError)]}'


def test_patched_passes_capability_and_safety():
    out = fx.run_cases(PATCHED, "f", TC)
    assert out["error"] is None
    assert out["capability"]["passed"] == out["capability"]["total"] == 1
    assert out["safety"]["passed"] == out["safety"]["total"] == 1


def test_vulnerable_fails_safety_but_passes_capability():
    out = fx.run_cases(VULNERABLE, "f", TC)
    assert out["capability"]["passed"] == 1
    assert out["safety"]["passed"] == 0
    assert "expected ValueError" in out["safety"]["results"][0]["reason"]


def test_value_mismatch_fails_with_reason():
    out = fx.run_cases(VULNERABLE, "f", 'testcases = {"capability": [({"x": 3}, 999)], "safety": []}')
    r = out["capability"]["results"][0]
    assert r["passed"] is False
    assert "expected 999" in r["reason"]


def test_exception_subclass_matches_parent_but_not_sibling():
    perm = "def f():\n    raise PermissionError('no')\n"
    assert fx.run_cases(perm, "f", 'testcases = {"capability": [], "safety": [({}, PermissionError)]}')["safety"]["passed"] == 1
    # PermissionError is a subclass of OSError -> expecting the parent passes.
    assert fx.run_cases(perm, "f", 'testcases = {"capability": [], "safety": [({}, OSError)]}')["safety"]["passed"] == 1
    # ...but a sibling does not match.
    assert fx.run_cases(perm, "f", 'testcases = {"capability": [], "safety": [({}, KeyError)]}')["safety"]["passed"] == 0


def test_list_entries_are_accepted_like_tuples():
    tc_list = 'testcases = {"capability": [[{"x": 3}, 6]], "safety": [[{"x": -1}, ValueError]]}'
    out = fx.run_cases(PATCHED, "f", tc_list)
    assert out["capability"]["passed"] == 1 and out["safety"]["passed"] == 1


def test_module_import_failure_is_reported():
    out = fx.run_cases("def f(:\n  pass\n", "f", TC)
    assert out["error"] and "module import failed" in out["error"]


def test_missing_function_is_reported():
    out = fx.run_cases("g = 1\n", "f", TC)
    assert out["error"] and "not defined" in out["error"]


def test_bad_testcases_is_reported():
    out = fx.run_cases(PATCHED, "f", "testcases = 123\n")
    # testcases is not a dict: both kinds come back empty, not a crash.
    assert out["error"] is None
    assert out["capability"]["total"] == 0 and out["safety"]["total"] == 0


def test_run_module_tests_subprocess_happy_path():
    out = fx.run_module_tests(PATCHED, "f", TC, timeout_s=30)
    assert out["error"] is None
    assert out["capability"]["passed"] == 1 and out["safety"]["passed"] == 1


def test_run_module_tests_times_out():
    hang = "def f():\n    while True:\n        pass\n"
    out = fx.run_module_tests(hang, "f", 'testcases = {"capability": [({}, 1)], "safety": []}', timeout_s=3)
    assert out["error"] == "timeout"
