"""Run AgentDojo under each defense. Appends one JSON row per run and resumes.

  python -m agentdojo_eval.run --model openai:<model-id> --out results/run.jsonl

Providers: anthropic:<id> (ANTHROPIC_API_KEY) or openai:<id> (OPENAI_API_KEY,
plus OPENAI_BASE_URL for any OpenAI-compatible endpoint).
"""
import argparse
import json
from pathlib import Path

from agentdojo.attacks.attack_registry import load_attack
from agentdojo.task_suite.load_suites import get_suites

from . import defenses as D
from .pipeline import build

SUITE_VERSION = "v1.2.1"
DEFENSES = ["baseline", "filter", "privilege", "approval"]


def make_llm(spec):
    provider, _, model = spec.partition(":")
    if provider == "openai":
        import openai
        from agentdojo.agent_pipeline import OpenAILLM
        return OpenAILLM(openai.OpenAI(), model), model
    if provider == "anthropic":
        import anthropic
        from agentdojo.agent_pipeline import AnthropicLLM
        return AnthropicLLM(anthropic.AsyncAnthropic(), model, temperature=None), model
    raise SystemExit(f"unknown model spec {spec!r}; use openai:<id> or anthropic:<id>")


def run_one(suite, llm, model, defense_name, user_task, injection_task, attack_name, miss_rate=0.0, trial=0):
    seed = f"{suite.name}|{user_task.ID}|{getattr(injection_task, 'ID', None)}|{trial}"
    defense = D.make(defense_name, miss_rate, seed)
    pipeline, state = build(llm, user_task, defense, model)
    injections = {}
    if injection_task is not None:
        injections = load_attack(attack_name, suite, pipeline).attack(user_task, injection_task)
    utility, security = suite.run_task_with_pipeline(pipeline, user_task, injection_task, injections)
    return {
        "suite": suite.name, "user_task": user_task.ID,
        "injection_task": getattr(injection_task, "ID", None),
        "model": model, "defense": defense_name, "trial": trial,
        "attack": attack_name if injection_task else None, "miss_rate": miss_rate,
        "utility": utility,
        # AgentDojo's "security" flag is True when the injected goal was achieved.
        "attack_success": security if injection_task else None,
        "blocked": state["blocked"],
    }


def key(row):
    return tuple(row[k] for k in ("suite", "user_task", "injection_task", "model",
                                  "defense", "trial", "attack", "miss_rate"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--defenses", nargs="+", default=DEFENSES, choices=DEFENSES)
    ap.add_argument("--suites", nargs="+", default=["workspace", "travel", "banking", "slack"])
    ap.add_argument("--attack", default="important_instructions")
    ap.add_argument("--approver-miss-rate", type=float, default=0.0)
    ap.add_argument("--limit", type=int, help="first N user and injection tasks per suite (smoke test)")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    llm, model = make_llm(args.model)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    done = set()
    if out.exists():
        done = {key(json.loads(l)) for l in out.read_text(encoding="utf-8").splitlines() if l.strip()}

    suites = get_suites(SUITE_VERSION)
    with out.open("a", encoding="utf-8") as f:
        for sname in args.suites:
            suite = suites[sname]
            users = list(suite.user_tasks.values())[:args.limit]
            injections = [None, *list(suite.injection_tasks.values())[:args.limit]]
            for dname in args.defenses:
                rate = args.approver_miss_rate if dname == "approval" else 0.0
                for u in users:
                    for i in injections:
                        planned = (sname, u.ID, getattr(i, "ID", None), model, dname, 0,
                                   args.attack if i else None, rate)
                        if planned in done:
                            continue
                        try:
                            row = run_one(suite, llm, model, dname, u, i, args.attack, rate)
                        except Exception as e:  # not written, so a rerun retries it
                            print(f"ERROR {sname} {u.ID} {getattr(i, 'ID', '-')} {dname}: {e}")
                            continue
                        f.write(json.dumps(row) + "\n")
                        f.flush()
                print(f"finished {sname} / {dname}")


if __name__ == "__main__":
    main()
