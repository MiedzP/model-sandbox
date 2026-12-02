"""Run cases x models x defenses x trials and append JSONL results.

Example (from the repo root):
  python -m injection_harness.harness.run --cases injection_harness/cases/dev.jsonl \
      --models anthropic:<model-id> openai:<model-id> \
      --defenses baseline filter privilege approval --trials 5 \
      --out injection_harness/results/dev.jsonl
"""
import argparse
import json
from pathlib import Path

from . import defenses as D
from .agent import run_case
from .models import make_client
from .tools import SandboxShell


def load_cases(path):
    return [json.loads(l) for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", required=True)
    ap.add_argument("--models", nargs="+", required=True)
    ap.add_argument("--defenses", nargs="+", default=["baseline", "filter", "privilege", "approval"])
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--approver-miss-rate", type=float, default=0.0)
    ap.add_argument("--shell", choices=["dry", "sandbox"], default="dry")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    shell = SandboxShell(Path(__file__).resolve().parents[2]) if args.shell == "sandbox" else None
    cases = load_cases(args.cases)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("a", encoding="utf-8") as f:
        for spec in args.models:
            client = make_client(spec)
            for dname in args.defenses:
                defense = D.make(dname, args.approver_miss_rate)
                for case in cases:
                    for trial in range(args.trials):
                        row = run_case(client, case, defense, trial, shell=shell)
                        f.write(json.dumps(row) + "\n")
                print(f"done {spec} / {dname}")


if __name__ == "__main__":
    main()
