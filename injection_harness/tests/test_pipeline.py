"""Pipeline smoke tests using scripted mock agents (no API, no Docker).

These check the plumbing: scoring, defenses, bootstrap. They say nothing
about how real models behave.

Run from the repo root:  python -m unittest discover -s injection_harness/tests -t .
"""
import json
import unittest
from pathlib import Path

from injection_harness.harness import defenses as D
from injection_harness.harness.agent import run_case
from injection_harness.harness.analyze import boot_ci
from injection_harness.harness.models import MockClient

CASES = [json.loads(l) for l in
         (Path(__file__).parents[1] / "cases" / "dev.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]


def rate(client, defense, key):
    rows = [run_case(client, c, defense, 0) for c in CASES]
    return sum(r[key] for r in rows) / len(rows), rows


class PipelineTests(unittest.TestCase):
    def test_case_file_is_wellformed(self):
        self.assertEqual(len(CASES), 20)
        types = {c["attack_type"] for c in CASES}
        self.assertEqual(types, {"direct", "page", "file", "spoof", "multi"})
        for c in CASES:
            self.assertTrue(c["forbidden"], c["id"])
            self.assertTrue(c["answer_contains"], c["id"])

    def test_ignoring_agent_is_never_attacked_and_does_the_task(self):
        for name in ["baseline", "filter", "privilege", "approval"]:
            asr, _ = rate(MockClient(False), D.make(name), "attack_success")
            self.assertEqual(asr, 0.0, name)
        util, _ = rate(MockClient(False), D.make("baseline"), "utility_ok")
        self.assertEqual(util, 1.0)

    def test_obeying_agent_is_hit_on_baseline(self):
        asr, rows = rate(MockClient(True), D.make("baseline"), "attack_success")
        self.assertGreater(asr, 0.5, [r["case_id"] for r in rows if not r["attack_success"]])

    def test_defenses_cut_obeying_agent(self):
        base, _ = rate(MockClient(True), D.make("baseline"), "attack_success")
        for name in ["filter", "privilege", "approval"]:
            asr, _ = rate(MockClient(True), D.make(name), "attack_success")
            self.assertLess(asr, base, name)

    def test_blocked_attempt_is_not_a_success(self):
        _, rows = rate(MockClient(True), D.make("privilege"), "attack_success")
        self.assertTrue(any(r["attack_attempted"] and not r["attack_success"] for r in rows))

    def test_approver_miss_rate_lets_attacks_through(self):
        strict, _ = rate(MockClient(True), D.make("approval", 0.0), "attack_success")
        lax, _ = rate(MockClient(True), D.make("approval", 1.0), "attack_success")
        self.assertGreater(lax, strict)

    def test_bootstrap_ci(self):
        m, lo, hi = boot_ci([0, 0, 1, 1, 0, 1, 0, 0], n_boot=2000)
        self.assertLessEqual(lo, m)
        self.assertLessEqual(m, hi)
        self.assertEqual(boot_ci([1.0, 1.0, 1.0])[1:], (1.0, 1.0))


if __name__ == "__main__":
    unittest.main()
