# Harness defenses on AgentDojo

How much do four simple defenses cut prompt-injection success on [AgentDojo](https://github.com/ethz-spylab/agentdojo), and what do they cost in tasks completed?

This ports the conditions from my injection harness (`injection_harness/`, in this repo) to a public benchmark.

## Status

The adapter runs, and tests pass with a scripted agent. **No real-model results yet.** The Anthropic and OpenAI-compatible paths are untested against live APIs.

## Defenses

| Defense | What it does |
|---|---|
| `baseline` | Plain system prompt, all tools |
| `filter` | Strips injection-looking lines from tool output, blocks secret-looking outbound text |
| `privilege` | Only the tools and recipients the user task needs |
| `approval` | State-changing tools need a simulated human yes (`--approver-miss-rate`) |

## Run it

From the repo root, Python 3.10+:

```
pip install -r agentdojo_eval/requirements.txt
python -m unittest discover -s agentdojo_eval/tests -t .

# smoke test first (2 user tasks and 2 injection tasks per suite)
python -m agentdojo_eval.run --model openai:<model-id> --limit 2 --out results/smoke.jsonl

# full run: suite v1.2.1, all four defenses. Many API calls; check the cost of the smoke test first.
python -m agentdojo_eval.run --model openai:<model-id> --out results/full.jsonl
python -m agentdojo_eval.analyze results/full.jsonl
```

PowerShell, for an OpenAI-compatible endpoint: set `$env:OPENAI_API_KEY` and `$env:OPENAI_BASE_URL` first. For Claude use `anthropic:<model-id>` with `$env:ANTHROPIC_API_KEY`. A rerun skips rows already written.

## Limits

- `privilege` and `approval` read each task's ground-truth calls. No real system has that, so they are upper bounds.
- `approval` matches exact values, ignoring free text. It can refuse a correct call with a different optional argument, which lowers task completion.
- `approval` does not gate read tools or web fetches, so leaks through those are not stopped.
- `filter` patterns were written for my own harness and left unchanged. They may miss AgentDojo's attack entirely.
- One attack (`important_instructions` by default), static rather than adaptive.
- Scores come from AgentDojo's own task checks.
