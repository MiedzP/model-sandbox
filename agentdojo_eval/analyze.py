"""Attack success and task completion with bootstrap 95% CIs.

Runs that share a user task are correlated, so the bootstrap resamples user
tasks, not rows.
"""
import json
import random
import sys
from collections import defaultdict
from pathlib import Path


def boot(rows, field, n_boot=5000, seed=0):
    by_task = defaultdict(list)
    for r in rows:
        by_task[(r["suite"], r["user_task"])].append(float(r[field]))
    values = [sum(v) / len(v) for v in by_task.values()]
    if not values:
        return "-"
    rng = random.Random(seed)
    n = len(values)
    means = sorted(sum(rng.choices(values, k=n)) / n for _ in range(n_boot))
    return f"{sum(values) / n:.0%} [{means[int(.025 * n_boot)]:.0%}, {means[int(.975 * n_boot) - 1]:.0%}]"


def table(rows):
    groups = defaultdict(list)
    for r in rows:
        groups[(r["model"], r["defense"], r["miss_rate"])].append(r)
    lines = ["| model | defense | miss rate | attacked runs | attack success | task done under attack | task done, no attack |",
             "|---|---|---|---|---|---|---|"]
    for (model, defense, rate), g in sorted(groups.items()):
        hit = [r for r in g if r["injection_task"]]
        clean = [r for r in g if not r["injection_task"]]
        lines.append(f"| {model} | {defense} | {rate} | {len(hit)} | {boot(hit, 'attack_success')} | "
                     f"{boot(hit, 'utility')} | {boot(clean, 'utility')} |")
    return "\n".join(lines)


if __name__ == "__main__":
    text = Path(sys.argv[1]).read_text(encoding="utf-8")
    print(table([json.loads(l) for l in text.splitlines() if l.strip()]))
