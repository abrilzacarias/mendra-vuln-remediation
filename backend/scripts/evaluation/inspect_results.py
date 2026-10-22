"""Quick per-case inspector. Usage: python -m scripts.evaluation.inspect_results <run_id>"""
import json
import sys
from pathlib import Path

OUT = Path(__file__).parent / "outputs"


def mark(v):
    return "ok" if v is True else "FAIL" if v is False else " - "


def main(run_id: str) -> int:
    results_file = OUT / run_id / "results.json"
    if not results_file.exists():
        print(f"not found: {results_file}")
        return 1
    rows = json.load(open(results_file))

    configs = sorted({r["config_name"] for r in rows})
    cases = sorted({r["case_id"] for r in rows})

    header = f'{"config":<28} {"case":<40} det  prop comp rule scope tests  error'
    print(header)
    print("-" * len(header))
    for config in configs:
        for case in cases:
            r = next((r for r in rows if r["config_name"] == config and r["case_id"] == case), None)
            if r is None:
                continue
            err = (r.get("error") or "")[:40]
            print(
                f'{config:<28} {case:<40} '
                f'{mark(r["detected"]):>4} {mark(r["patch_proposed"]):>4} '
                f'{mark(r["syntactic_valid"]):>4} {mark(r["rule_cleared"]):>4} '
                f'{mark(r["scope_ok"]):>5} {mark(r["tests_pass"]):>5}  {err}'
            )
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "latest"))
