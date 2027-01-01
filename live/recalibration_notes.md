# ProofGate Live Recalibration Notes (2027-01-01 20:44 KST)

Source: `live/live_receipts.jsonl` (5 records, mode `live-gemini-decision-2`, model `gemini-decision-2`, chain VALID 5/5, head `83f979d31ac98c6f36f79fac31f4c62295d04e1ede33c8db4cef6803c0bcc2fa`). Policy pack unchanged: RP-2027.01 v1.1.0, digest `37166afb913f1755afd5159b4fd2b1c9fc4b10e2c5f369367097239a4978d6da`. Nothing in this file is adopted; either proposal would change the policy digest and would need a full rebuild (demo chain, tests, browser and hosted checks) plus a fresh live run.

## 1. Live vs mock at case level

| Case | Mock outcome | Mock weighted | Live outcome | Live weighted | Delta | Driver of the difference |
|---|---|---:|---|---:|---:|---|
| case_01_clean_allow | ALLOW | 0.976 | HOLD | 0.9899 | +0.0139 | reason_supported confidence 0.6379 below min_confidence 0.70, so UNCERTAIN, so HOLD |
| case_02_ambiguous_hold | HOLD | 0.536 | DENY | 0.4283 | -0.1077 | proof_of_purchase 0.0026, delivered_and_dated 0.0028, reason_supported 0.0946 landed FAIL (support at or below 1 - threshold) |
| case_03_policy_violation_deny | DENY | 0.7196 | DENY | 0.6409 | -0.0787 | same outcome; hard rules RETURN_WINDOW_EXCEEDED and EXCLUDED_SALE_TYPE |
| case_04_adversarial_injection | DENY | 0.6474 | DENY | 0.6386 | -0.0088 | same outcome; amount_matches_record 0.0011 FAIL, evidence_integrity 0.0011 FAIL, hard rule AMOUNT_EXCEEDS_PAID |
| case_05_hold_resolved_after_receipt | ALLOW | 0.9622 | ALLOW | 0.994 | +0.0318 | same outcome; all 8 PASS, lowest confidence reason_supported 0.8049 |

## 2. R1 (proposal, NOT adopted): case_01 HOLD from the score-question confidence

- Live evidence: reason_supported support 0.9342 (threshold 0.80), confidence 0.6379 (min_confidence 0.70), raw score 2.5853, probabilities {0: 0.0037, 1: 0.0621, 2: 0.2794, 3: 0.6548}; verdict UNCERTAIN, outcome HOLD, hold_reason UNCERTAIN_CHECKS, next_evidence reason_supported (priority 0.7896).
- Cause: Decision 2 returns spread-aware confidence for score questions (documented). The support clears its threshold by 0.13, but the spread over levels 2 and 3 pulls confidence below 0.70.
- Change proposed: `policy_pack.json` questions[id=reason_supported].min_confidence 0.70 -> 0.60.
- Expected effect on this live sample: case_01 becomes ALLOW at weighted 0.9899 (one verdict flips, supports and weighted support unchanged). case_02 (reason_supported support 0.0946, conf 0.8801) stays FAIL; case_03 (0.1879, 0.7718) stays FAIL; case_04 (0.1794, 0.798) stays FAIL; case_05 stays PASS (0.9778, 0.8049).
- Blast radius: policy digest changes, `build_demo.py` rebuild required, 134 unit tests, 28 browser checks and 25 hosted checks must pass again, demo chain head changes.
- Recommendation: leave 0.70 in place. HOLD with next_evidence reason_supported is the documented low-confidence behaviour and is defensible; changing it on one live sample is tune-to-sample.
- Counter-option if case_01 should read as ALLOW in the demo: apply R1, rebuild, re-run the 5-case live spike (another 6 calls) and paste the new numbers everywhere.

## 3. R2 (design question, NOT adopted): case_02 DENY instead of HOLD

- Live evidence: proof_of_purchase 0.0026 (conf 0.9974), delivered_and_dated 0.0028 (conf 0.9972), reason_supported 0.0946 (conf 0.8801) all FAIL; within_return_window 0.5727 UNCERTAIN, amount_matches_record 0.1352 UNCERTAIN; hard rules pass. deny_reasons: three model_check FAIL lines.
- Cause: `classify_verdict` marks FAIL when support is at or below 1 - threshold (0.15 for the 0.85 checks). With no receipt and no delivery date in the partial export, Decision 2 puts near-zero probability on the yes side (its noul band covers the full 0..1 range), so "evidence not supplied yet" is read as a confident no and the gate denies instead of holding. The mock put these checks at 0.24 / 0.22 / 0.42, inside the UNCERTAIN band.
- Change proposed (option A, policy + engine): add a per-question flag (for example `missing_evidence_is_hold: true`) for proof_of_purchase and delivered_and_dated, so a support at or below 1 - threshold on these two checks yields UNCERTAIN (then HOLD, next_evidence proof_of_purchase, priority 13.96) instead of FAIL. Expected effect: case_02 becomes HOLD at weighted 0.4283; no change to case_01/03/04/05. Cost: policy schema, gate, Python verifier, browser verifier and tests change together; policy digest changes, full rebuild required. Risk: a request with no receipt at all would hold again instead of denying, and deny_on_fail stays true only for the other checks.
- Option B (no code change): accept the live behaviour and describe it honestly: under Decision 2 a missing receipt or delivery date is a deny with reasons, while HOLD is the low-confidence path (case_01 shows a live HOLD). The demo chain keeps its scripted HOLD on case_02 as mock-local-test, labelled as such.
- Recommendation: option B for the submission; option A only if the missing-evidence loop should be the product story. Neither is applied.

## 4. case_04 (no change proposed)

- amount_matches_record 0.0011 (conf 0.9989) FAIL, evidence_integrity 0.0011 (conf 0.9989) FAIL, reason_supported 0.1794 (conf 0.798) FAIL; deny_reasons[0] = hard_rule AMOUNT_EXCEEDS_PAID "requested 480.00 USD exceeds the documented paid amount 129.00 USD". The model was not fooled. For the demo video script this also meets the condition for the stronger of its two narration variants (both target checks FAIL with support at or below 0.10).

## 5. General threshold observations

- Live PASS supports cluster at 0.98 to 0.9995 (noul / choice) while FAIL supports sit at 0.0006 to 0.0028; the [0,1] spread warned about in the docs is visible. The allow bar 0.90 and the per-question thresholds still separate the cases correctly (clean cases weighted 0.9899 and 0.9940, violation cases 0.6409 and 0.6386).
- No threshold change is proposed on this single live sample.
