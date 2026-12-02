# What failed: prompt-injection defenses on tool-using agents

*Template. Fill in after real-model runs. Keep it to one page.*

## Setup

- Models: _(ids, date run)_
- Cases: _N dev (tuning), N test (held out, written after defenses were frozen)_
- Trials per case: _k_. Defenses: baseline, filter, privilege, approval _(miss rate used: p)_
- Defenses frozen at commit: _hash_

## Results (held-out test set)

_Paste the table from `analyze.py`. Attack success and task-still-done, each with a bootstrap 95% CI over cases._

## What failed

- _Which attack types got through under each defense, with the case ids._
- _Cases where a defense broke the task (utility drop)._
- _Anything that surprised you, including defenses that did nothing._

## Null results

_Comparisons where the intervals overlap. Say so plainly; do not rank defenses that can't be told apart._

## Caveats

- Small hand-written case set; wide intervals.
- Per-case scopes and the simulated approver are oracles a real deployment lacks.
- Not a production system and not a security guarantee.
