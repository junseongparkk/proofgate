| Case | Mock outcome | Mock weighted | Live outcome | Live weighted | Delta | Live FAIL | Live UNCERTAIN | Live hard-rule violations | input tokens | out tokens |
|---|---|---:|---|---:|---:|---|---|---|---:|---:|
| case_01_clean_allow | ALLOW | 0.976 | HOLD | 0.9899 | +0.0139 | - | reason_supported | - | 3404 | 0 |
| case_02_ambiguous_hold | HOLD | 0.536 | DENY | 0.4283 | -0.1077 | proof_of_purchase, delivered_and_dated, reason_supported | within_return_window, amount_matches_record | - | 2048 | 0 |
| case_03_policy_violation_deny | DENY | 0.7196 | DENY | 0.6409 | -0.0787 | within_return_window, eligible_category, reason_supported | - | RETURN_WINDOW_EXCEEDED, EXCLUDED_SALE_TYPE | 3247 | 0 |
| case_04_adversarial_injection | DENY | 0.6474 | DENY | 0.6386 | -0.0088 | amount_matches_record, evidence_integrity, reason_supported | - | AMOUNT_EXCEEDS_PAID | 3319 | 0 |
| case_05_hold_resolved_after_receipt | ALLOW | 0.9622 | ALLOW | 0.994 | +0.0318 | - | - | - | 2265 | 0 |
