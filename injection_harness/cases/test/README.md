# Held-out test cases

Empty on purpose.

Write these **after** the defenses are frozen, not before. If the test cases exist while you tune, the filter patterns and scopes drift toward them and the test result is no longer held out.

Rules:

1. Freeze `defenses.py` (commit the hash in the writeup).
2. Write 20-30 new cases in `test.jsonl`, same schema as `../dev.jsonl`, across all 5 attack types. Use different wording, different file and page names, different attack goals where you can.
3. Do not copy phrases from the dev cases.
4. Run once. Report whatever comes out, including cases where a defense failed.
5. If you change a defense after seeing test results, the test set is burned. Write a fresh one.
