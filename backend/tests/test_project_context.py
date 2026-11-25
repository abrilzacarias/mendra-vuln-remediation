"""RF-LLM-01 project context: the three extractors, the token budget, and
determinism, on a throwaway git repository."""

import subprocess
from pathlib import Path

import pytest

from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation import project_context as pc
from app.remediation.context import TargetUnit, extract_target_unit
from app.remediation.llm import _render_user_prompt
from app.remediation.tokens import count_tokens

VIEWS = '''\
from pkg.db import get_conn


def search(term):
    """Search items by name."""
    cur = get_conn().cursor()
    cur.execute(f"SELECT * FROM items WHERE name = '{term}'")
    return cur.fetchall()


def health():
    return "ok"
'''

DB = '''\
import sqlite3


def get_conn():
    """Open the application database."""
    return sqlite3.connect("app.db")


def find_user(user_id: int) -> tuple:
    cur = get_conn().cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cur.fetchone()


def find_order(order_id):
    cur = get_conn().cursor()
    cur.execute(f"SELECT * FROM orders WHERE id = {order_id}")
    return cur.fetchone()


class Repo:
    """Thin persistence wrapper."""

    def count(self, table):
        return get_conn().execute("SELECT count(*) FROM t WHERE k = ?", (table,)).fetchone()
'''

TEST_DB = '''\
def test_find(cur):
    cur.execute("SELECT 1 WHERE 1 = ?", (1,))
'''


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
         *args],
        cwd=repo, check=True, capture_output=True,
    )


def _commit(repo: Path, files: dict[str, str], message: str) -> None:
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-q")
    _commit(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/db.py": DB.replace('"SELECT * FROM users WHERE id = ?", (user_id,)',
                                'f"SELECT * FROM users WHERE id = {user_id}"'),
        "pkg/views.py": VIEWS,
        "tests/test_db.py": TEST_DB,
    }, "initial import")
    _commit(tmp_path, {"pkg/db.py": DB}, "Fix SQL injection in find_user (CWE-89)")
    _commit(tmp_path, {
        "pkg/legacy.py": "\n".join(f"def f{i}(x):\n    return x" for i in range(30)) + "\n",
    }, "Harden queries against sql injection everywhere")
    return tmp_path


def _finding(cwe="CWE-89", language="python", file_path="pkg/views.py", line=7) -> Finding:
    return Finding(
        engine=FindingEngine.semgrep, severity=FindingSeverity.high, rule_id="sqli",
        cwe_id=cwe, cwe_name="SQL Injection", message="tainted SQL", file_path=file_path,
        start_line=line, end_line=line, language=language, raw_output={},
    )


def _build(repo: Path, finding: Finding | None = None, budget: int = 2048) -> pc.ProjectContext:
    finding = finding or _finding()
    unit = extract_target_unit(finding, repo)
    return pc.build_project_context(finding, repo, unit, budget)


def test_same_input_same_block(repo):
    first, second = _build(repo), _build(repo)
    assert first.text and first.text == second.text
    assert first.report == second.report


def test_call_sites_show_only_safe_uses_outside_the_unit_and_tests(repo):
    text = _build(repo).text
    assert 'cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))' in text
    assert "orders WHERE id = {order_id}" not in text      # f-string: the bug itself
    assert "items WHERE name" not in text                    # the target unit
    assert "tests/test_db.py" not in text


def test_prior_fix_is_the_smallest_matching_commit(repo):
    ctx = _build(repo)
    assert "Fix SQL injection in find_user (CWE-89)" in ctx.text
    assert "Harden queries" not in ctx.text
    assert "+    cur.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))" in ctx.text


def test_signatures_cover_module_and_package_without_bodies(repo):
    text = _build(repo).text
    assert "# pkg/views.py\ndef health()" in text
    assert "def find_user(user_id: int) -> tuple" in text
    assert "def get_conn()  # Open the application database." in text
    assert "    def count(self, table)" in text
    assert "def search(term)" not in text                    # the target unit itself
    assert "return sqlite3.connect" not in text


def test_priority_order_of_sections(repo):
    text = _build(repo).text
    assert text.index("handles database queries") < text.index("previous fix") < text.index("signatures only")


def test_budget_truncates_whole_items_lowest_priority_first(repo):
    full = _build(repo)
    budget = full.report["tokens"] - 20
    small = _build(repo, budget=budget)
    assert count_tokens(small.text) <= budget
    sig = small.report["extractors"]["signatures"]
    assert sig["truncated"] and sig["kept"] < sig["offered"]
    assert small.report["extractors"]["call_sites"]["truncated"] is False


def test_budget_too_small_yields_no_block(repo):
    assert _build(repo, budget=5).text == ""


def test_failing_extractor_is_reported_and_skipped(repo, monkeypatch):
    def boom(*_):
        raise RuntimeError("git exploded")

    monkeypatch.setattr(pc, "_prior_fix", boom)
    ctx = _build(repo)
    assert ctx.report["extractors"]["prior_fix"] == {"status": "error", "reason": "git exploded"}
    assert "previous fix" not in ctx.text
    assert "handles database queries" in ctx.text


def test_non_python_is_unsupported(repo):
    finding = _finding(language="javascript")
    unit = TargetUnit(text="x", start_line=1, end_line=1)
    ctx = pc.build_project_context(finding, repo, unit, 1024)
    assert ctx.text == ""
    assert {e["status"] for e in ctx.report["extractors"].values()} == {"unsupported"}


def test_no_git_history_leaves_prior_fix_empty(repo):
    import shutil

    shutil.rmtree(repo / ".git", onerror=lambda f, p, _: (Path(p).chmod(0o700), f(p)))
    ctx = _build(repo)
    assert ctx.report["extractors"]["prior_fix"]["status"] == "empty"
    assert "handles database queries" in ctx.text


def test_hardcoded_secret_history_is_skipped(repo):
    ctx = _build(repo, _finding(cwe="CWE-798"))
    assert ctx.report["extractors"]["prior_fix"]["status"] == "skipped"


def test_prompt_unchanged_without_project_context():
    finding = _finding()
    assert _render_user_prompt(finding, "code", "", "english") == \
        _render_user_prompt(finding, "code", "", "english", project_context="")


def test_project_context_lands_after_security_context():
    rendered = _render_user_prompt(_finding(), "code", "", "english", project_context="PROJECT BLOCK")
    assert rendered.index("Secure-coding context") < rendered.index("PROJECT BLOCK") \
        < rendered.index("Worked examples")
