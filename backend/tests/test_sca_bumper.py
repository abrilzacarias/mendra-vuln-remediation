"""Tests for the deterministic SCA bumper (replaces LLM for Trivy findings)."""

from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation.context import apply_patch
from app.remediation.sca_bumper import _first_version, _rewrite_version, propose_sca_bump


def _trivy_finding(tmp_path, pkg, installed, fixed_version, start_line=1):
    (tmp_path / "requirements.txt").write_text(
        f"Django==2.2.0\n{pkg}=={installed}\nrequests==2.19.0\n"
    )
    return Finding(
        engine=FindingEngine.trivy, severity=FindingSeverity.high,
        rule_id="CVE-2018-0001", cwe_id="CWE-20", message="x",
        file_path="requirements.txt", start_line=start_line, end_line=start_line,
        language="pip",
        raw_output={
            "PkgName": pkg, "InstalledVersion": installed,
            "FixedVersion": fixed_version, "VulnerabilityID": "CVE-2018-0001",
        },
    )


# ── propose_sca_bump ────────────────────────────────────────────────────────


def test_bump_rewrites_requirements_line(tmp_path):
    f = _trivy_finding(tmp_path, pkg="Flask", installed="0.12.2", fixed_version="0.12.3", start_line=2)
    patch = propose_sca_bump(f, tmp_path)
    assert patch.can_fix is True
    assert patch.confidence == 0.95
    assert "0.12.3" in patch.fixed_code
    assert "Flask" in patch.fixed_code


def test_bump_abstains_when_no_fixed_version(tmp_path):
    f = _trivy_finding(tmp_path, pkg="Flask", installed="0.12.2", fixed_version="", start_line=2)
    patch = propose_sca_bump(f, tmp_path)
    assert patch.can_fix is False
    assert "fixedversion" in patch.residual_risk.lower() or "no known patched" in patch.residual_risk.lower()


def test_bump_handles_range_syntax(tmp_path):
    # Trivy sometimes reports FixedVersion as a range like ">=2.0.0"
    f = _trivy_finding(tmp_path, pkg="Flask", installed="0.12.2", fixed_version=">=2.0.0", start_line=2)
    patch = propose_sca_bump(f, tmp_path)
    assert patch.can_fix is True
    assert "2.0.0" in patch.fixed_code


def test_bump_abstains_when_manifest_missing(tmp_path):
    f = Finding(
        engine=FindingEngine.trivy, severity=FindingSeverity.high,
        rule_id="CVE-x", cwe_id="CWE-20", message="x",
        file_path="nope.txt", start_line=1, end_line=1, language="pip",
        raw_output={"PkgName": "Flask", "FixedVersion": "1.0.0"},
    )
    patch = propose_sca_bump(f, tmp_path)
    assert patch.can_fix is False


# ── helpers ─────────────────────────────────────────────────────────────────


def test_first_version_picks_from_range():
    assert _first_version(">=2.0.0, <3.0.0") == "2.0.0"
    assert _first_version("1.2.3") == "1.2.3"
    assert _first_version("1.2.3.post1") == "1.2.3.post1"
    assert _first_version("no version here") is None


def test_rewrite_version_handles_pins():
    assert _rewrite_version("Flask==0.12.2", "Flask", "0.12.2", "0.12.3") == "Flask==0.12.3"


def test_rewrite_version_handles_range_operator():
    # When the exact installed version string is present, replace it in place
    # — preserving whatever operator the user chose.
    assert _rewrite_version("Flask>=0.12.0", "Flask", "0.12.0", "2.0.0") == "Flask>=2.0.0"


def test_rewrite_version_falls_back_to_regex_when_installed_version_not_literal():
    # When Trivy says installed=0.12.0 but the line has it in a different form
    assert _rewrite_version("Flask ~= 1.0", "Flask", "0.12.0", "2.0.0") == "Flask == 2.0.0"


# ── apply_patch (splice helper) ─────────────────────────────────────────────


def test_apply_patch_splices_middle_lines():
    original = "a\nb\nc\nd\ne\n"
    patched = apply_patch(original, "BBB\n", start_line=2, end_line=2)
    assert patched == "a\nBBB\nc\nd\ne\n"


def test_apply_patch_handles_range_replacement():
    original = "a\nb\nc\nd\ne\n"
    patched = apply_patch(original, "BC\n", start_line=2, end_line=3)
    assert patched == "a\nBC\nd\ne\n"


def test_apply_patch_zero_range_returns_fixed_as_whole():
    original = "a\nb\nc\n"
    patched = apply_patch(original, "WHOLE\n", start_line=0, end_line=0)
    assert patched == "WHOLE\n"


def test_apply_patch_adds_trailing_newline():
    original = "a\nb\n"
    patched = apply_patch(original, "no newline", start_line=1, end_line=1)
    assert patched.endswith("\n")


# ── apply_patch stdlib-import relocation ────────────────────────────────────


def test_apply_patch_relocates_leading_stdlib_import_above_decorator():
    """Regression: when the LLM returns a decorated-function fix with a
    leading `import X` at the top of fixed_code, the import must land in
    the file's import block — NOT between the decorator and the def."""
    original = (
        '"""docstring"""\n'
        "\n"
        "from flask import Flask, request\n"
        "\n"
        "app = Flask(__name__)\n"
        "\n"
        "\n"
        "@app.route('/greet')\n"
        "def greet():\n"
        "    name = request.args['name']\n"
        "    return f'<p>Hello, {name}!</p>'\n"
    )
    fixed_unit = (
        "import html\n"
        "\n"
        "def greet():\n"
        "    name = request.args['name']\n"
        "    return f'<p>Hello, {html.escape(name)}!</p>'\n"
    )
    # target unit is lines 9-11 (the `def greet` function, excluding decorator)
    patched = apply_patch(original, fixed_unit, start_line=9, end_line=11)
    # `import html` must appear at module level, not between decorator and def
    import ast
    ast.parse(patched)  # must not SyntaxError
    assert "import html" in patched
    # The order: `from flask ...` then `import html` then everything else
    flask_idx = patched.index("from flask import")
    html_idx = patched.index("import html")
    greet_idx = patched.index("def greet")
    assert flask_idx < html_idx < greet_idx


def test_apply_patch_deduplicates_existing_stdlib_imports():
    original = (
        "import os\n"
        "\n"
        "def read():\n"
        "    return os.environ['K']\n"
    )
    fixed_unit = (
        "import os\n"
        "\n"
        "def read():\n"
        "    return os.environ.get('K', '')\n"
    )
    patched = apply_patch(original, fixed_unit, start_line=3, end_line=4)
    # `import os` appears exactly once
    assert patched.count("import os\n") == 1


def test_apply_patch_only_moves_stdlib_imports_not_third_party():
    """Non-stdlib imports in fixed_unit MUST stay where the LLM put them —
    the stdlib_whitelist is the trust boundary for relocation."""
    original = (
        "def f():\n"
        "    return 1\n"
    )
    fixed_unit = (
        "import requests\n"  # NOT stdlib
        "\n"
        "def f():\n"
        "    return requests.get('x')\n"
    )
    patched = apply_patch(original, fixed_unit, start_line=1, end_line=2)
    # requests import is NOT relocated — stays inside the body
    assert patched.startswith("import requests\n")


def test_apply_patch_handles_non_python_source():
    """For non-Python original, apply_patch falls back to the plain splice."""
    original = "line1\nline2\n{broken python}\nline4\n"
    fixed_unit = "import html\nreplacement\n"
    patched = apply_patch(original, fixed_unit, start_line=2, end_line=3)
    # No relocation attempted; naive splice behavior
    assert "import html\nreplacement\n" in patched


# ── dependency line lookup: whole names, not substrings ─────────────────────


def test_find_dep_line_skips_packages_sharing_a_prefix(tmp_path):
    from app.remediation.sca_bumper import _find_dep_line

    manifest = tmp_path / "requirements.txt"
    manifest.write_text("setuptools-rust==1.11.1\n# setuptools pinned below\nsetuptools==78.1.0\n")
    assert _find_dep_line(manifest, "setuptools", 0) == "setuptools==78.1.0"


def test_find_dep_line_normalizes_pep503_names(tmp_path):
    from app.remediation.sca_bumper import _find_dep_line

    manifest = tmp_path / "requirements.txt"
    manifest.write_text("requests-oauthlib==1.3.1\nZope.Interface==5.0\nrequests[socks]==2.31.0\n")
    assert _find_dep_line(manifest, "zope-interface", 0) == "Zope.Interface==5.0"
    assert _find_dep_line(manifest, "requests", 0) == "requests[socks]==2.31.0"


def test_find_dep_line_ignores_a_wrong_hint(tmp_path):
    from app.remediation.sca_bumper import _find_dep_line

    manifest = tmp_path / "requirements.txt"
    manifest.write_text("setuptools-rust==1.11.1\nsetuptools==78.1.0\n")
    assert _find_dep_line(manifest, "setuptools", 1) == "setuptools==78.1.0"
