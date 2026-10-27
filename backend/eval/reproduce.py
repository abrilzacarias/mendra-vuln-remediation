"""Check which frame cases reproduce, then draw the corpus sample from them.

A case enters corpus/<track>.jsonl only if its ground truth holds when actually
run (prepare + the real commands), never on the strength of metadata alone:

  SAST  exploit test fails on vulnerable (pytest exit 1: tests ran and failed;
        a collection or usage error proves nothing), passes on fixed, and the
        baseline suite passes on vulnerable.
  SCA   Trivy reports the case's id on vulnerable_version and stops reporting
        it once the manifest pins fixed_version; the baseline suite is green
        before and after the bump.

Usage:
  python -m eval.reproduce --track sast [--cases ID,ID] [--resume]
  python -m eval.reproduce --track sast --select 50 --seed 42

The first form writes out/reproduce_<track>.jsonl (one verdict per frame case);
the second draws a seeded random sample of the reproducing cases and writes it
to corpus/<track>.jsonl in frame order.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import shlex
import sys
from pathlib import Path
from typing import Any

from .prepare import (
    TRACKS,
    _slug,
    add_selection_args,
    corpus_path,
    load_cases,
    prepare_sast,
    prepare_sca,
    select_cases,
    set_pinned_version,
    workspace_dir,
)
from .run_eval import BASELINE_OK, OUT_DIR, _trivy_hits, run_cmd_rc

PYTEST_TESTS_FAILED = 1
CALIBRATION_ROUNDS = 4
_SUMMARY = re.compile(r"^(FAILED|ERROR) (.+?)(?: - .*)?$")


def verdict_path(track: str) -> Path:
    return OUT_DIR / f"reproduce_{track}.jsonl"


def failing_tests(pytest_output: str) -> list[str]:
    """Node ids from pytest's short summary (`FAILED <id> - msg`, `ERROR <id>`).
    The id itself is never truncated there, unlike the message after it."""
    ids = []
    for line in pytest_output.splitlines():
        m = _SUMMARY.match(line)
        if m and m.group(2) not in ids:
            ids.append(m.group(2))
    return ids


def without_tests(cmd: str, ids: list[str]) -> str:
    # --deselect only filters collected items; a file that fails to collect needs --ignore.
    flags = [f"--deselect {shlex.quote(i)}" if "::" in i else f"--ignore={shlex.quote(i)}" for i in ids]
    if not flags:
        return cmd
    argv = shlex.split(cmd)
    if argv[:2] == ["sh", "-c"]:
        # `sh -c 'install && pytest'`: the flags belong to pytest, the script's last command.
        argv[2] = " ".join([argv[2], *flags])
        return shlex.join(argv)
    return " ".join([cmd, *flags])


def _calibrated(cmd: str, reference: Path, log_dir: Path, kind: str) -> tuple[str, list[str], int]:
    """Vul4Py's auto_skip rule: a test that fails on the reference checkout is
    environment noise, so it is deselected. SAST uses the FIXED checkout (the fix
    does not make the test pass), never vulnerable, so it cannot hide a real
    failure; SCA uses the project before the bump, so a test the bump breaks
    still shows.

    Returns the calibrated command, the deselected ids and the exit status of
    that command on the reference checkout, so the caller need not rerun it."""
    noise: list[str] = []
    # A file that fails to collect interrupts the session and hides the other
    # failures, so repeat until the run is green or nothing new shows up.
    for attempt in range(CALIBRATION_ROUNDS + 1):
        log = log_dir / f"{kind}_{reference.name}.log"
        rc = run_cmd_rc(without_tests(cmd, noise), reference, log=log)
        new = [] if rc == 0 else [i for i in failing_tests(log.read_text(encoding="utf-8")) if i not in noise]
        if not new or attempt == CALIBRATION_ROUNDS:
            break
        noise += new
    return without_tests(cmd, noise), noise, rc


def reproduce_sast(case: dict[str, Any]) -> dict[str, Any]:
    prepare_sast(case)
    root = workspace_dir(case["id"])
    logs, fixed_dir, vuln_dir = root / "logs", root / "fixed", root / "vulnerable"
    cmds, noise, rc, reasons = {}, {}, {}, []
    for kind in ("exploit", "baseline"):
        cmds[kind], noise[kind], rc[f"{kind}_fixed"] = _calibrated(case[f"{kind}_test_cmd"], fixed_dir, logs, kind)
        rc[f"{kind}_vulnerable"] = run_cmd_rc(cmds[kind], vuln_dir, log=logs / f"{kind}_vulnerable.log")
        if kind == "exploit":
            if rc["exploit_vulnerable"] != PYTEST_TESTS_FAILED:
                reasons.append(f"exploit on vulnerable exited {rc['exploit_vulnerable']} (want 1)")
            if rc["exploit_fixed"] != 0:
                reasons.append(f"exploit on fixed exited {rc['exploit_fixed']} (want 0)")
            if reasons:
                # The oracle already fails; the full baseline (minutes on large
                # suites) cannot change the verdict.
                cmds["baseline"], noise["baseline"] = case["baseline_test_cmd"], []
                break
    if not reasons and rc["baseline_vulnerable"] not in BASELINE_OK:
        reasons.append(f"baseline on vulnerable exited {rc['baseline_vulnerable']} (want 0 or 5: no tests)")
    return {
        "rc": rc, "reasons": reasons,
        "exploit_test_cmd": cmds["exploit"], "baseline_test_cmd": cmds["baseline"],
        "deselected_as_noise": noise,
    }


def reproduce_sca(case: dict[str, Any]) -> dict[str, Any]:
    prepare_sca(case)
    root = workspace_dir(case["id"])
    project_dir = root / "project"
    manifest = project_dir / case["manifest_path"]

    detected_vulnerable = bool(_trivy_hits(project_dir, case))
    # Calibrating on the project before the bump already yields the "before" verdict.
    baseline, noise, baseline_vulnerable = _calibrated(case["baseline_test_cmd"], project_dir, root / "logs", "baseline")
    original = manifest.read_bytes()
    try:
        set_pinned_version(manifest, case["package"], case["fixed_version"], current=case["vulnerable_version"])
        detected_fixed = bool(_trivy_hits(project_dir, case))
        baseline_fixed = run_cmd_rc(baseline, project_dir, log=root / "logs" / "baseline_fixed.log")
    finally:
        manifest.write_bytes(original)

    reasons = []
    if not detected_vulnerable:
        reasons.append("Trivy does not report the id on vulnerable_version")
    if detected_fixed:
        reasons.append("Trivy still reports the id on fixed_version")
    if baseline_vulnerable not in BASELINE_OK:
        reasons.append(f"baseline before bump exited {baseline_vulnerable} (want 0 or 5: no tests)")
    if baseline_fixed not in BASELINE_OK:
        reasons.append(f"baseline after bump exited {baseline_fixed} (want 0 or 5: no tests)")
    return {
        "rc": {"baseline_vulnerable": baseline_vulnerable, "baseline_fixed": baseline_fixed},
        "trivy": {"vulnerable": detected_vulnerable, "fixed": detected_fixed},
        "reasons": reasons,
        "baseline_test_cmd": baseline, "deselected_as_noise": {"baseline": noise},
    }


def load_verdicts(track: str) -> dict[str, dict[str, Any]]:
    path = verdict_path(track)
    if not path.exists():
        return {}
    lines = path.read_text(encoding="utf-8").splitlines()
    return {v["id"]: v for v in map(json.loads, filter(str.strip, lines))}


def draw_sample(frame: list[dict[str, Any]], reproducing: set[str], n: int, seed: int) -> list[dict[str, Any]]:
    """Seeded draw of n reproducing cases (all of them if fewer), kept in frame
    order so the corpus file diffs cleanly between draws."""
    eligible = sorted(c["id"] for c in frame if c["id"] in reproducing)
    chosen = set(random.Random(seed).sample(eligible, min(n, len(eligible))))
    return [c for c in frame if c["id"] in chosen]


def _claim(track: str, case_id: str) -> bool:
    """Work queue for parallel --resume workers sharing one frame: the first
    worker to create the claim file runs the case, the others skip it. Clear
    out/claims/ before a fresh launch."""
    claims = OUT_DIR / "claims"
    claims.mkdir(parents=True, exist_ok=True)
    try:
        (claims / f"{track}_{_slug(case_id)}").open("x").close()
    except FileExistsError:
        return False
    return True


def run(track: str, cases_arg: str | None, resume: bool) -> int:
    selected = [c for _, c in select_cases(track, cases_arg, frame=True)]
    done = load_verdicts(track) if resume else {}
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    mode = "a" if resume else "w"
    with verdict_path(track).open(mode, encoding="utf-8") as out:
        for i, case in enumerate(selected, start=1):
            if case["id"] in done or (resume and not _claim(track, case["id"])):
                continue
            print(f"[{i}/{len(selected)}] {track} {case['id']} …", flush=True)
            try:
                result = (reproduce_sast if track == "sast" else reproduce_sca)(case)
            except Exception as exc:
                result = {"reasons": [f"setup failed: {exc}"]}
            verdict = {"id": case["id"], "reproduces": not result["reasons"], **result}
            out.write(json.dumps(verdict, ensure_ascii=False) + "\n")
            out.flush()
            print(f"    {'REPRODUCES' if verdict['reproduces'] else 'discard: ' + '; '.join(result['reasons'])}",
                  flush=True)
    return 0


def select(track: str, n: int, seed: int) -> int:
    frame = load_cases(track, frame=True)
    verdicts = load_verdicts(track)
    missing = [c["id"] for c in frame if c["id"] not in verdicts]
    if missing:
        print(f"no reproduction verdict for {len(missing)} frame cases: {missing}", file=sys.stderr)
        return 2

    reproducing = {i for i, v in verdicts.items() if v["reproduces"]}
    # The sample carries the commands as reproduced (noise deselected); the
    # frame keeps the originals so the calibration stays visible in the diff.
    sample = [
        {**c, **{k: verdicts[c["id"]][k] for k in ("exploit_test_cmd", "baseline_test_cmd") if k in verdicts[c["id"]]}}
        for c in draw_sample(frame, reproducing, n, seed)
    ]
    corpus_path(track).write_text(
        "".join(json.dumps(c, ensure_ascii=False) + "\n" for c in sample), encoding="utf-8",
    )

    print(f"{track}: frame {len(frame)}, reproduce {len(reproducing)}, "
          f"sampled {len(sample)} (target {n}, seed {seed}) → {corpus_path(track)}")
    if len(sample) < n:
        print(f"  only {len(sample)} cases reproduce: the sample is all of them")
    if track == "sast":
        single = sum(1 for c in sample if c["fix_spans_single_unit"])
        print(f"  fix spans one unit: {single}   multi-unit: {len(sample) - single}")
    print("  discarded (do not reproduce):")
    for c in frame:
        v = verdicts[c["id"]]
        if not v["reproduces"]:
            print(f"    {c['id']}: {'; '.join(v['reasons'])}")
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    p = argparse.ArgumentParser(description="Reproduce frame cases and draw the corpus sample")
    add_selection_args(p)
    p.add_argument("--resume", action="store_true", help="skip cases that already have a verdict")
    p.add_argument("--select", type=int, metavar="N", help="draw N reproducing cases into corpus/<track>.jsonl")
    p.add_argument("--seed", type=int, default=42)
    args = p.parse_args(argv)
    if args.track not in TRACKS:
        p.error("--track must be sast or sca")
    if args.select is not None:
        return select(args.track, args.select, args.seed)
    return run(args.track, args.cases, args.resume)


if __name__ == "__main__":
    raise SystemExit(main())
