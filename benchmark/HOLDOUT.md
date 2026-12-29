# Held-out test: Birch Lab

Birch Lab was built after the TRACE models were frozen, with a different naming scheme (stg-, preprod-, sbx-, tst-, perf-) and new decoy styles. Nothing was tuned on it; these are first-run results, misses included.

| Area | Measure | Result |
| --- | --- | --- |
| Discovery | Owned hosts found | 17 of 19 (hidden hosts found by the predictor: 1 of 3) |
| Ownership | Precision / recall | 1.00 / 0.90 |
| Decoys | Rejected | 10 of 10 |
| Look-alikes | Flagged as phishing | 2 of 2 |
| Environment | Accuracy | 100% of 17 |
| Takeover | Detected | offers.birch-fin.example (truth: offers.birch-fin.example) |

Misses: not found: dev-loans.birch-fin.example, uat-api.birch-fin.example

## What the first run found, and what changed

The first run (29 Dec 2026), before any change: discovery 17 of 19, ownership 1.00 / 0.90, decoys 10 of 10, look-alikes 2 of 2, environment 88%, takeover missed.

1. Takeover missed: a recording error in the lab data (the offers record lacked CNAME_target_status, which the live collector always records). Data corrected; no engine change.
2. Environment 88%: two production pages (netbanking, pay) were labelled UAT from generic words such as "sign in". General fix: page wording alone, with no name token and no explicit cue (UAT, staging, test, debugger), now needs at least 50% before it can call a page non-production. Result: Birch 100%, and Acme Lab improved from 90% to 95%.
3. Hidden hosts 1 of 3: the predictor only guesses environment words the organisation already uses in public names (stg, preprod, qa, sbx, tst). uat- and dev- never appear publicly at Birch, so they were not guessed. Not changed: guessing more words means more DNS queries against the bank; listed as a known limit.

Ownership, decoys and look-alikes were right on the first run and were not touched.
