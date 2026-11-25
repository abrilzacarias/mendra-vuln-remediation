"""Deterministic remediation for SCA findings.

SCA fixes are not semantic — they're version bumps. Trivy already tells us
exactly which version fixes the CVE via the `FixedVersion` field. Routing those
through the LLM is wasteful at best and dangerous at worst (we observed the 3B
model dropping or hallucinating dependencies).

This module generates the equivalent of an RF-LLM-01 Patch deterministically
from Trivy's output. The patch then flows through the same deterministic gates
(VAL-01, GATE-02, VAL-02) as any other, so the system is uniform.
"""

from __future__ import annotations

import re
from pathlib import Path

import structlog

from app.models.finding import Finding
from app.remediation.llm import Patch

log = structlog.get_logger()


def propose_sca_bump(finding: Finding, repo_root: str | Path) -> Patch:
    """Build a Patch that bumps the vulnerable dependency to its FixedVersion.
    If Trivy didn't publish a FixedVersion, abstain (nothing to do)."""
    raw = finding.raw_output or {}
    pkg = raw.get("PkgName", "")
    installed = raw.get("InstalledVersion", "")
    fixed = (raw.get("FixedVersion") or "").strip()
    manifest = Path(repo_root) / finding.file_path

    if not fixed:
        return Patch.abstention(
            f"Trivy did not publish a FixedVersion for {raw.get('VulnerabilityID', '')}; "
            "this CVE has no known patched release yet.",
            cwe=finding.cwe_id or "",
        )
    if not pkg or not manifest.exists():
        return Patch.abstention("Missing package name or manifest file", cwe=finding.cwe_id or "")

    # If Trivy returned a range like ">=2.0.0, <3.0.0", pick the first version mentioned.
    target_version = _first_version(fixed)
    if not target_version:
        return Patch.abstention(
            f"Could not parse FixedVersion='{fixed}'", cwe=finding.cwe_id or "",
        )

    try:
        original_line = _find_dep_line(manifest, pkg, finding.start_line)
    except LookupError as exc:
        return Patch.abstention(str(exc), cwe=finding.cwe_id or "")

    bumped_line = _rewrite_version(original_line, pkg, installed, target_version)
    if bumped_line == original_line:
        return Patch.abstention(
            f"Could not rewrite '{original_line.strip()}' to pin {target_version}",
            cwe=finding.cwe_id or "",
        )

    change_summary = f"Bump {pkg} {installed} → {target_version}"
    cve = raw.get("VulnerabilityID", "")
    return Patch(
        can_fix=True,
        cwe=finding.cwe_id or "",
        explanation=(
            f"{cve} affects {pkg} at version {installed}. "
            f"The upstream project ships a fix in {target_version}; this patch bumps the "
            f"declared version in {finding.file_path} to pin the fixed release. "
            "The deterministic gates will re-run Trivy against the bumped manifest to confirm "
            "the CVE is cleared."
        ),
        fixed_code=bumped_line,
        change_summary=change_summary,
        confidence=0.95,  # deterministic → high
        residual_risk=(
            "Version bumps can introduce breaking changes. A human reviewer should check "
            "the upstream changelog between the two versions and verify the test suite still passes."
        ),
    )


def _first_version(fixed_version: str) -> str | None:
    """Trivy's FixedVersion is sometimes a single version, sometimes a range.
    Grab the first semver-ish token we can find."""
    m = re.search(r"\d+(?:\.\d+)+[A-Za-z0-9._-]*", fixed_version)
    return m.group(0) if m else None


def _find_dep_line(manifest: Path, pkg_name: str, hint_line: int) -> str:
    """Find the line declaring pkg_name. Prefer the hint_line if it matches,
    otherwise the first line that declares it."""
    lines = manifest.read_text(encoding="utf-8", errors="replace").splitlines()
    if 1 <= hint_line <= len(lines) and _declares(lines[hint_line - 1], pkg_name):
        return lines[hint_line - 1]
    for line in lines:
        if _declares(line, pkg_name):
            return line
    raise LookupError(f"Package {pkg_name!r} not found in {manifest.name}")


# A requirement name at the start of the line (optionally quoted, as in
# pyproject/Pipfile/package.json). Comparing whole PEP 503 names, not
# substrings: `setuptools` must not match `setuptools-rust==1.11.1`.
_DECLARED_NAME = re.compile(r"""\s*["']?([A-Za-z0-9][A-Za-z0-9._-]*)""")


def _declares(line: str, pkg_name: str) -> bool:
    m = _DECLARED_NAME.match(line)
    return bool(m) and _pep503(m.group(1)) == _pep503(pkg_name)


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _rewrite_version(line: str, pkg_name: str, old_version: str, new_version: str) -> str:
    """Replace old_version with new_version anywhere in the line. Falls back to
    regex that matches the operator + version after the package name."""
    if old_version and old_version in line:
        return line.replace(old_version, new_version, 1)
    # pyproject.toml / requirements.txt forms: pkg==X, pkg>=X, pkg~=X, pkg<X
    pattern = re.compile(
        rf"({re.escape(pkg_name)}\s*)([<>=!~]+)(\s*)([A-Za-z0-9._-]+)",
        re.IGNORECASE,
    )
    return pattern.sub(rf"\g<1>==\g<3>{new_version}", line, count=1)
