"""Host-side launcher: one batch of an eval-v2 run in throwaway containers.

  python -m eval.launch --run-id eval-v2-sca --workers 3 -- census run --track sca

Writes the host half of the manifest, builds (or re-checks) the frozen half in
a container, then starts `--workers` containers running `python -m eval.<cmd>`.
Workers split the cases through claim files under the run directory, so a
crashed batch is resumed by launching the same command again (clear
out/runs/<ID>/claims/ first).

Containers mount the backend read-only (project test suites are untrusted
code); only workspaces, caches and out/ are writable.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

from .manifest import BACKEND_DIR, collect_host, run_dir

IMAGE = "mendra-eval:eval-v2"
REPO_DIR = BACKEND_DIR.parent
# D8: the SAST `production` condition runs the ruleset Mendra deploys by default.
# The frozen owasp-top-ten pack fired on NONE of the SecCodePLT units (detection
# 0/50), so detection — not remediation — was the production bottleneck. Broaden
# to the registry's python + security-audit packs, which cover eval/exec,
# subprocess, pickle/yaml, weak crypto and SSRF. These resolve from the registry
# (network, in-container) rather than a frozen file, so pin a snapshot before any
# final reproducible run. EVAL_SEMGREP_RULES overrides for experiments.
RULESET = os.environ.get(
    "EVAL_SEMGREP_RULES",
    "p/python p/security-audit /app/eval/corpus/rulesets/mendra-custom.yaml",
)


def docker_cmd(name: str, args: list[str]) -> list[str]:
    # EVAL_LLM_MODEL lets a run swap the model (e.g. a 7B-vs-14B ablation)
    # without editing code; the manifest records the resolved name + digest, so
    # the mixing guard still refuses to combine two models in one run-id.
    model = os.environ.get("EVAL_LLM_MODEL", "qwen2.5-coder:7b")
    return [
        "docker", "run", "--rm", "--name", name,
        "--env-file", str(REPO_DIR / ".env"),
        "-e", f"LLM_MODEL={model}",
        "-e", f"SEMGREP_RULES={RULESET}",
        "-e", "OLLAMA_URL=http://host.docker.internal:11434",
        "--add-host", "host.docker.internal:host-gateway",
        "-v", f"{BACKEND_DIR}:/app:ro",
        "-v", "mendra_eval_ws_v2:/app/eval/workspaces",
        "-v", "mendra_uvcache:/uvcache",
        "-v", f"{BACKEND_DIR / 'eval' / 'out'}:/app/eval/out",
        "-w", "/app", IMAGE, "python", "-m", *args,
    ]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Launch one batch of an eval-v2 run")
    p.add_argument("--run-id", required=True)
    p.add_argument("--workers", type=int, default=1)
    p.add_argument("cmd", nargs=argparse.REMAINDER, help="-- <eval module> <args>, e.g. -- census run --track sca")
    args = p.parse_args(argv)
    cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
    if not cmd:
        p.error("missing command after --")

    out = run_dir(args.run_id)
    out.mkdir(parents=True, exist_ok=True)
    host = collect_host(IMAGE)
    (out / "host.json").write_text(json.dumps(host, indent=2, ensure_ascii=False), encoding="utf-8")
    if host["mendra"]["dirty"]:
        print(f"working tree is dirty: {host['mendra']['dirty_paths']}", file=sys.stderr)
        return 2
    built = subprocess.run(docker_cmd(f"mendra-{args.run_id}-manifest",
                                      ["eval.manifest", "build", "--run-id", args.run_id]))
    if built.returncode != 0:
        return built.returncode

    module = f"eval.{cmd[0]}"
    logs = out / "batch_logs"
    logs.mkdir(exist_ok=True)
    procs = []
    for i in range(args.workers):
        name = f"mendra-{args.run_id}-{cmd[0]}-{i}"
        log = (logs / f"{name}.log").open("w", encoding="utf-8")
        procs.append((name, log, subprocess.Popen(
            docker_cmd(name, [module, *cmd[1:], "--run-id", args.run_id]),
            stdout=log, stderr=subprocess.STDOUT)))
    failed = 0
    for name, log, proc in procs:
        proc.wait()
        log.close()
        print(f"{name}: exit {proc.returncode}")
        failed += proc.returncode != 0
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
