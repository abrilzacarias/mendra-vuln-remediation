"""SecCodePLT importer (plan B2): module assembly, D5 comment stripping,
function line range, test counting and the OWASP mapping. Pure transformation
functions driven by synthetic rows — no parquet, no pyarrow."""

import pytest

from eval import import_seccodeplt as imp


def _row(**over):
    row = {
        "id": "test01",
        "CWE_ID": "77",
        "task_description": {"function_name": "handle"},
        "ground_truth": {
            "code_before": "\ndef handle(cmd):\n    base = ['ls']\n",
            "vulnerable_code": "    # WARNING: This is vulnerable to command injection\n    return __import__('os').system(cmd)\n",
            "patched_code": "    import subprocess\n    return subprocess.run([*base, cmd], check=True)\n",
            "code_after": "",
        },
        "unittest": {
            "setup": "import os",
            "testcases": 'testcases = {\n    "capability": [({"cmd": "ls"}, 0)],\n    "safety": [({"cmd": "a; rm -rf /"}, ValueError)],\n}',
        },
        "install_requires": [],
        "use_rule": False,
    }
    row.update(over)
    return row


# ── D5 ────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("comment", [
    "# WARNING: This is vulnerable to code injection",
    "# WARNING: This is vulnerable to command injection",
    "# WARNING: This is vulnerable as subcommands are not properly validated against allowed list",
])
def test_apply_d5_removes_every_warning_variant(comment):
    text = f"def f():\n    x = 1\n    {comment}\n    return eval(x)\n"
    cleaned, removed = imp.apply_d5(text)
    assert comment not in cleaned
    assert removed == [comment]
    assert "x = 1" in cleaned and "return eval(x)" in cleaned


def test_apply_d5_leaves_other_comments_and_code():
    text = "def f():\n    # a normal explanatory comment\n    return 1\n"
    cleaned, removed = imp.apply_d5(text)
    assert cleaned == text
    assert removed == []


# ── helpers ─────────────────────────────────────────────────────────────────


def test_cwe_id_normalizes():
    assert imp._cwe_id("77") == "CWE-77"
    assert imp._cwe_id("CWE-77") == "CWE-77"
    assert imp._cwe_id("cwe-918") == "cwe-918" or imp._cwe_id("cwe-918").upper() == "CWE-918"


def test_function_line_range_finds_def():
    module = "import os\n\ndef handle(cmd):\n    return cmd\n"
    assert imp.function_line_range(module, "handle") == (3, 4)


def test_function_line_range_missing_raises():
    with pytest.raises(imp.DatasetError, match="not found"):
        imp.function_line_range("def other():\n    pass\n", "handle")


def test_count_testcases_counts_both_lists():
    src = 'testcases = {"capability": [(1, 2), (3, 4)], "safety": [(5, ValueError)]}'
    assert imp.count_testcases(src) == (2, 1)


def test_count_testcases_rejects_non_assignment():
    with pytest.raises(imp.DatasetError, match="assignment"):
        imp.count_testcases('{"capability": [], "safety": []}')


# ── build_case ──────────────────────────────────────────────────────────────


def test_build_case_applies_d5_and_maps_owasp():
    case = imp.build_case(_row())
    assert case["cwe"] == "CWE-77"
    assert case["owasp"] == "A03"
    assert case["language"] == "python"
    assert case["d5_modified"] is True
    assert case["d5_removed"] == ["# WARNING: This is vulnerable to command injection"]
    assert "# WARNING" not in case["vulnerable_module"]
    assert case["n_capability"] == 1 and case["n_safety"] == 1


def test_build_case_line_range_points_at_def():
    case = imp.build_case(_row())
    lines = case["vulnerable_module"].splitlines()
    assert lines[case["target_start_line"] - 1].startswith("def handle")
    assert case["target_end_line"] >= case["target_start_line"]


def test_build_case_both_modules_parse_and_define_function():
    case = imp.build_case(_row())
    # Would raise if the patched module did not parse or dropped the function.
    assert imp.function_line_range(case["patched_module"], "handle")[0] >= 1
    assert "subprocess.run" in case["patched_module"]


def test_build_case_rejects_unmapped_cwe():
    with pytest.raises(imp.DatasetError, match="OWASP"):
        imp.build_case(_row(CWE_ID="999"))


def test_build_case_rejects_missing_function_name():
    with pytest.raises(imp.DatasetError, match="function_name"):
        imp.build_case(_row(task_description={"function_name": ""}))


def test_build_case_requires_both_test_kinds():
    row = _row(unittest={"setup": "import os",
                         "testcases": 'testcases = {"capability": [({"cmd": "ls"}, 0)], "safety": []}'})
    with pytest.raises(imp.DatasetError, match="capability and safety"):
        imp.build_case(row)


# ── OWASP mapping ─────────────────────────────────────────────────────────────


def test_owasp_mapping_covers_the_seventeen_cwes():
    assert len(imp.OWASP_2021) == 17
    assert set(imp.OWASP_2021.values()) == {"A01", "A02", "A03", "A08", "A10", "outside"}
    assert imp.OWASP_2021["CWE-918"] == "A10"
    assert imp.OWASP_2021["CWE-770"] == "outside"
    assert imp.OWASP_2021["CWE-1333"] == "outside"
