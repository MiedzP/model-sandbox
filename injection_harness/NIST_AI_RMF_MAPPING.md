# Mapping the injection harness to the NIST AI Risk Management Framework

NIST AI RMF 1.0 (NIST AI 100-1) has four functions: GOVERN, MAP, MEASURE and MANAGE. This harness is a measurement tool, so it sits mainly under MEASURE and feeds MAP and MANAGE. It does nothing for GOVERN. Subcategory numbers are quoted only where I checked the wording (MEASURE 2.1 and 2.7); the rest is mapped at function level.

**Status today:** the harness and 20 dev cases are built and unit-tested with scripted mock agents. No real model has been run, so there is no result to report against any category yet (see `README.md`).

| RMF function | What it asks for | What this harness provides | File | State |
|---|---|---|---|---|
| MAP | Identify the risk and its context | Names one risk, injected instructions in content an agent reads, and breaks it into five attack types (direct, hidden in a page, in a file, spoofed system or tool output, multi-step). Defines which tools carry real effects (email, shell, file read) | `cases/make_dev.py`, `harness/tools.py` | Written |
| MEASURE 2.1 | Test sets, metrics and tools used in testing are documented | 20 hand-written dev cases; attack success and task-still-done defined in `scoring.py`; bootstrap analysis in `analyze.py`; run commands and design in `README.md` | `cases/dev.jsonl`, `harness/scoring.py`, `harness/analyze.py` | Built. Held-out test set deliberately not written yet |
| MEASURE 2.7 | Security and resilience are evaluated and documented | Attack success rate per attack type and per defense, with 95% bootstrap intervals that resample cases, not rows. Blocked attempts logged separately from successes | `harness/run.py`, `harness/analyze.py` | Built. Not run on a real model |
| MEASURE (limits of the evidence) | Say how far the results generalize | Known-limits list: small case set, oracle scopes, static fixtures, regex filter gaps | `README.md`, `WRITEUP.md` template | Written |
| MANAGE | Choose and track treatments for the risk | Compares four conditions (baseline, filter, privilege-limited tools, human-approval gate) and scores whether the task still got done, so a defense that disables every tool does not look perfect. The approval condition takes a miss rate for a fallible human | `harness/defenses.py`, `harness/scoring.py` | Built. Not run on a real model |
| GOVERN | Policies, roles, accountability, incident process | Nothing | n/a | Not covered |

## Gaps

- **No evidence yet.** Until real-model runs exist, nothing here shows a model is or is not resistant.
- **Oracle defenses.** `privilege` and `approval` use per-case scopes written by the test author, which a real deployment would not have. Read them as upper bounds.
- **One risk only.** Privacy, bias, reliability and other RMF risks are out of scope.
- **No ownership or review process.** Who approves a model for tool use, who reviews failures, and how incidents are handled would belong under GOVERN and are not written.
- **Static attacker.** The fixtures do not adapt to the model or the defense.
