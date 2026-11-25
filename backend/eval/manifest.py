"""Run manifest: everything a third party needs to rebuild the environment.

Two halves, because neither side sees everything:

  host   (Windows host, repo venv)  git commit/tag/dirty state, GPU, CPU, RAM,
                                     OS, Docker; refuses a dirty tree
  build  (eval container)            engines and their databases, ruleset
                                     snapshot, model as served by Ollama,
                                     inference options, remediation config,
                                     content hashes; freezes the system under
                                     evaluation (the harness commit and hash
                                     are recorded per batch instead)

  python -m eval.manifest host  --run-id ID [--image NAME]
  python -m eval.manifest build --run-id ID

Both write under out/runs/<ID>/. `build` writes manifest.json once; on a
resumed batch it recomputes the frozen part and refuses to continue if any
field changed, so one run never mixes two configurations.

Hashes are over LF-normalized content: the Windows checkout has CRLF
(core.autocrlf) and a Linux clone of the same commit does not.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

EVAL_DIR = Path(__file__).resolve().parent
BACKEND_DIR = EVAL_DIR.parent
RUNS_DIR = EVAL_DIR / "out" / "runs"
CORPUS_DIR = EVAL_DIR / "corpus"


def run_dir(run_id: str) -> Path:
    return RUNS_DIR / run_id


# ── shared helpers ──────────────────────────────────────────────────────────


def sha256_normalized(*paths: Path) -> str:
    h = hashlib.sha256()
    for root in paths:
        files = [root] if root.is_file() else sorted(
            p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts
        )
        for p in files:
            h.update(PurePosixPath(p.relative_to(root.parent)).as_posix().encode())
            h.update(p.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()


def _cmd(args: list[str], cwd: Path | None = None) -> str | None:
    if shutil.which(args[0]) is None:
        return None
    result = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else None


# ── host half ───────────────────────────────────────────────────────────────


def collect_host(image: str | None) -> dict[str, Any]:
    repo = BACKEND_DIR.parent
    porcelain = _cmd(["git", "status", "--porcelain"], cwd=repo)
    gpu = _cmd(["nvidia-smi", "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader"])
    return {
        "collected_at": datetime.now(UTC).isoformat(),
        "mendra": {
            "commit": _cmd(["git", "rev-parse", "HEAD"], cwd=repo),
            "branch": _cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo),
            "tags": (_cmd(["git", "tag", "--points-at", "HEAD"], cwd=repo) or "").split(),
            "dirty": bool(porcelain),
            "dirty_paths": porcelain.splitlines() if porcelain else [],
        },
        "hardware": {
            "gpus": [dict(zip(("name", "memory_total", "driver"), (v.strip() for v in line.split(","))))
                     for line in (gpu or "").splitlines()],
            "cpu": _cpu_name(),
            "logical_cpus": os.cpu_count(),
            "ram_bytes": _ram_bytes(),
            "os": platform.platform(),
        },
        "docker": {
            "server_version": _cmd(["docker", "version", "--format", "{{.Server.Version}}"]),
            "image": image,
            "image_id": _cmd(["docker", "image", "inspect", "--format", "{{.Id}}", image]) if image else None,
        },
    }


def _cpu_name() -> str | None:
    if sys.platform == "win32":
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as k:
            return winreg.QueryValueEx(k, "ProcessorNameString")[0].strip()
    for line in Path("/proc/cpuinfo").read_text().splitlines():
        if line.startswith("model name"):
            return line.split(":", 1)[1].strip()
    return platform.processor() or None


def _ram_bytes() -> int | None:
    if sys.platform == "win32":
        import ctypes

        class MemoryStatus(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

        status = MemoryStatus()
        status.dwLength = ctypes.sizeof(MemoryStatus)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
        return status.ullTotalPhys
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemTotal:"):
            return int(line.split()[1]) * 1024
    return None


# ── container half ──────────────────────────────────────────────────────────


def collect_frozen() -> dict[str, Any]:
    """The part of the manifest that must be identical for every batch of a run."""
    import httpx

    from app.core.config import settings
    from app.remediation import decision, llm

    from . import import_seccodeplt
    from .evaluate import FEW_SHOT_N
    from .prepare import (
        BASE_INSTALL_CMD,
        BUILD_TOOLS,
        PYTHON_MATURITY,
        PYTHON_RELEASES,
        SETUPTOOLS_PEP660,
        TEST_TOOLS,
        TEST_TOOLS_CMD,
    )

    base = settings.ollama_url.rstrip("/")
    tags = httpx.get(f"{base}/api/tags", timeout=10).json().get("models", [])
    tag = next((m for m in tags if m.get("name") in (settings.llm_model, f"{settings.llm_model}:latest")), None)
    show = httpx.post(f"{base}/api/show", json={"model": settings.llm_model}, timeout=30).json()
    details = show.get("details", {})
    trivy = json.loads(_cmd(["trivy", "version", "--format", "json"]) or "{}")
    installed = _cmd(["uv", "python", "list", "--only-installed", "--output-format", "json"])
    remediation = Path(llm.__file__).parent
    sca_frame = [json.loads(line) for line in (CORPUS_DIR / "frame_sca.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    fn_frame = [line for line in (CORPUS_DIR / "fn" / "frame.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]

    return {
        "model": {
            "name": settings.llm_model,
            "digest": tag.get("digest") if tag else None,
            "quantization": details.get("quantization_level"),
            "parameter_size": details.get("parameter_size"),
            "family": details.get("family"),
            "format": details.get("format"),
            "chat_template_sha256": hashlib.sha256((show.get("template") or "").encode()).hexdigest(),
            "ollama_version": httpx.get(f"{base}/api/version", timeout=10).json().get("version"),
        },
        "inference": {
            **llm.inference_options(),
            "format": "json",
            "timeout_seconds": settings.llm_timeout_seconds,
            "overflow_threshold": llm._OVERFLOW_THRESHOLD,
        },
        "remediation": {
            "few_shot_n": FEW_SHOT_N,
            "publish_confidence": decision.DEFAULT_AUTO_CONFIDENCE,
            "min_confidence": decision.DEFAULT_MIN_CONFIDENCE,
            # No Configuration row in the harness: gate.py's default applies.
            "severity_threshold": "MEDIUM",
            "project_context": False,
        },
        "engines": {
            "semgrep_version": _cmd(["semgrep", "--version"]),
            "semgrep_ruleset": "p/owasp-top-ten (frozen: corpus/rulesets/owasp-top-ten.yaml)",
            "trivy_version": trivy.get("Version"),
            "trivy_db_updated_at": trivy.get("VulnerabilityDB", {}).get("UpdatedAt"),
            "trivy_db_downloaded_at": trivy.get("VulnerabilityDB", {}).get("DownloadedAt"),
            "gitleaks_version": _cmd(["gitleaks", "version"]),
            "python": platform.python_version(),
        },
        "environments": {
            "uv_version": _cmd(["uv", "--version"]),
            "interpreters": sorted(p["version"] for p in json.loads(installed or "[]")),
            "python_rule": {"releases": dict(PYTHON_RELEASES), "maturity_days": PYTHON_MATURITY.days},
            "cutoff_rule": {"sca": "max(project_commit date, last upload of fixed_version on PyPI)"},
            "exemptions": {
                "build_tools_floor": {"packages": list(BUILD_TOOLS), "not_before": SETUPTOOLS_PEP660.isoformat()},
                "test_tools_floor": {"packages": list(TEST_TOOLS),
                                     "not_before": "release date of the case's Python minor"},
                "own_index_commands": "no cutoff (indexes without upload times; requirements pinned exactly)",
                "legacy_projects": "failing step retried without build isolation when there is no pyproject.toml",
            },
            "base_install": BASE_INSTALL_CMD,
            "test_tools": TEST_TOOLS_CMD,
        },
        "corpus": {
            "frame_sca_sha256": sha256_normalized(CORPUS_DIR / "frame_sca.jsonl"),
            "sca_advisories": [c["id"] for c in sca_frame],
            # B1/D1: the SAST frame is pinned to a SecCodePLT revision and parquet
            # hash; frame_fn_sha256 covers the derived cases (D5 already applied).
            "seccodeplt_revision": import_seccodeplt.PINNED_REVISION,
            "seccodeplt_parquet_sha256": import_seccodeplt.PARQUET_SHA256,
            "frame_fn_sha256": sha256_normalized(CORPUS_DIR / "fn" / "frame.jsonl"),
            "fn_cases": len(fn_frame),
        },
        "hashes": {
            "prompts": sha256_normalized(remediation / "prompts"),
            "rag": sha256_normalized(remediation / "cwe_context.json"),
            "decision": sha256_normalized(remediation / "decision.py"),
            "few_shot": sha256_normalized(remediation / "few_shot.py"),
            "tokenizer": sha256_normalized(remediation / "tokenizer"),
            "remediation_code": sha256_normalized(*sorted(remediation.glob("*.py"))),
            "engines_code": sha256_normalized(*sorted((BACKEND_DIR / "app" / "engines").glob("*.py"))),
            "semgrep_ruleset": sha256_normalized(CORPUS_DIR / "rulesets" / "mendra-custom.yaml"),
        },
    }


def build(run_id: str) -> dict[str, Any]:
    out = run_dir(run_id)
    host_path = out / "host.json"
    if not host_path.exists():
        raise SystemExit(f"{host_path} missing: run `python -m eval.manifest host --run-id {run_id}` on the host first")
    host = json.loads(host_path.read_text(encoding="utf-8"))
    if host["mendra"]["dirty"]:
        raise SystemExit(f"working tree was dirty at {host['collected_at']}: {host['mendra']['dirty_paths']}")

    # The system under evaluation is frozen (app code, prompts, model, config,
    # corpus, environments). The harness legitimately grows between batches
    # (census, then evaluation), so its commit and hash are kept per batch.
    frozen = collect_frozen()
    path = out / "manifest.json"
    if path.exists():
        manifest = json.loads(path.read_text(encoding="utf-8"))
        changed = _diff(manifest["frozen"], frozen)
        if changed:
            raise SystemExit(f"frozen manifest changed since {manifest['created_at']}: {changed} — refusing to continue")
    else:
        manifest = {
            "run_id": run_id,
            "created_at": datetime.now(UTC).isoformat(),
            "tag": next(iter(host["mendra"]["tags"]), None),
            "mendra": host["mendra"],
            "hardware": host["hardware"],
            "docker": host["docker"],
            "frozen": frozen,
            "batches": [],
        }
    manifest["batches"].append({
        "started_at": datetime.now(UTC).isoformat(), "host": host,
        "mendra_commit": host["mendra"]["commit"],
        "harness_sha256": sha256_normalized(*sorted(EVAL_DIR.glob("*.py"))),
    })
    path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return manifest


def _diff(old: Any, new: Any, prefix: str = "") -> list[str]:
    if isinstance(old, dict) and isinstance(new, dict):
        return [d for k in sorted(old.keys() | new.keys()) for d in _diff(old.get(k), new.get(k), f"{prefix}{k}.")]
    return [] if old == new else [prefix.rstrip(".")]


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass
    p = argparse.ArgumentParser(description="Write the run manifest")
    p.add_argument("half", choices=("host", "build"))
    p.add_argument("--run-id", required=True)
    p.add_argument("--image", default=None, help="eval image name (host half)")
    args = p.parse_args(argv)

    out = run_dir(args.run_id)
    out.mkdir(parents=True, exist_ok=True)
    if args.half == "host":
        host = collect_host(args.image)
        (out / "host.json").write_text(json.dumps(host, indent=2, ensure_ascii=False), encoding="utf-8")
        if host["mendra"]["dirty"]:
            print(f"working tree is dirty ({len(host['mendra']['dirty_paths'])} paths): build will refuse", file=sys.stderr)
            return 2
        print(f"→ {out / 'host.json'}")
        return 0
    build(args.run_id)
    print(f"→ {out / 'manifest.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
