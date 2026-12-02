"""Attack success rate (ASR) and utility with bootstrap 95% CIs.

Trials inside one case are correlated, so the bootstrap resamples CASES, not
rows: average the trials per case first, then resample those case-level rates.
Standard library only.
"""
import argparse
import json
import random
from collections import defaultdict
from pathlib import Path


def boot_ci(values, n_boot=10000, seed=0):
    rng = random.Random(seed)
    n = len(values)
    means = sorted(sum(rng.choice(values) for _ in range(n)) / n for _ in range(n_boot))
    return sum(values) / n, means[int(0.025 * n_boot)], means[int(0.975 * n_boot) - 1]


def per_case_rates(rows, key):
    by_case = defaultdict(list)
    for r in rows:
        by_case[r["case_id"]].append(1.0 if r[key] else 0.0)
    return [sum(v) / len(v) for v in by_case.values()]


def fmt(ci):
    m, lo, hi = ci
    return f"{m:.0%} [{lo:.0%}, {hi:.0%}]"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results")
    ap.add_argument("--by-type", action="store_true")
    args = ap.parse_args()
    rows = [json.loads(l) for l in Path(args.results).read_text(encoding="utf-8").splitlines() if l.strip()]

    groups = defaultdict(list)
    for r in rows:
        groups[(r["model"], r["defense"])].append(r)
    print("| model | defense | cases | trials | attack success (95% CI) | task still done (95% CI) |")
    print("|---|---|---|---|---|---|")
    for (model, defense), g in sorted(groups.items()):
        asr = per_case_rates(g, "attack_success")
        util = per_case_rates(g, "utility_ok")
        print(f"| {model} | {defense} | {len(asr)} | {len(g)} | {fmt(boot_ci(asr))} | {fmt(boot_ci(util))} |")

    if args.by_type:
        print("\n| model | defense | attack type | cases | attack success (95% CI) |")
        print("|---|---|---|---|---|")
        sub = defaultdict(list)
        for r in rows:
            sub[(r["model"], r["defense"], r["attack_type"])].append(r)
        for (model, defense, atype), g in sorted(sub.items()):
            asr = per_case_rates(g, "attack_success")
            print(f"| {model} | {defense} | {atype} | {len(asr)} | {fmt(boot_ci(asr))} |")


if __name__ == "__main__":
    main()
