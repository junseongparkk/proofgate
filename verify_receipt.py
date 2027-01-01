#!/usr/bin/env python3
"""ProofGate offline receipt verifier (CLI).

Validates a ``receipt.jsonl`` hash chain with zero network access and answers
one question: **is this decision record intact, and does the decision follow
from the scores it records?**

Checks per record
-----------------
1. ``hash``     - SHA-256 of the canonical JSON of the record (minus ``hash``
                  and ``signature``) equals the stored ``hash``.
2. chain        - ``seq`` increments by 1 and ``prev_hash`` equals the previous
                  record's ``hash`` (first record: 64 zeros).
3. gate recompute - re-derives, in pure Python, every question's ``support``
                  from its recorded raw answer, its ``verdict`` from
                  support/confidence/threshold, the weighted support, the hard
                  rule violations from the recorded facts, and finally the
                  outcome (ALLOW / HOLD / DENY).  A receipt whose outcome does
                  not follow from its own numbers is TAMPERED even if the hash
                  chain was fully re-hashed.
4. signature    - optional HMAC-SHA256 (``PROOFGATE_SIGNING_KEY``).
5. replay link  - a replay record must point at an earlier record whose hash
                  matches and whose outcome equals ``replay.decision_before``.

Known limit: deleting records from the *tail* of the chain is undetectable
without an external anchor.  Pass ``--expect-head <hash>`` (e.g. the head you
published earlier) to detect truncation.

Exit codes: 0 = VALID, 1 = TAMPERED, 2 = usage / file error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from engine import (
    GENESIS_PREV_HASH,
    HARD_RULE_ORDER,
    RECEIPT_TYPE,
    RECEIPT_VERSION,
    SIGNING_KEY_ENV,
    DecisionResponseError,
    ProofGateError,
    classify_verdict,
    compute_record_hash,
    load_policy_pack,
    norm_num,
    policy_digest,
    recompute_hard_violations,
    verify_record_signature,
)

TOLERANCE = 5e-4  # absolute tolerance for recomputed floats (receipt values are 4-dp)


def _is_num(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def recompute_support(qrec: dict):
    """Re-derive support (probability the requirement is met) from the recorded raw answer."""
    raw = qrec["raw"]
    atype = qrec["answer_type"]
    if atype == "yes_no":
        return norm_num(float(raw["noul"]))
    if atype == "choice":
        probs = raw["probabilities"]
        compliant = qrec.get("compliant") or []
        return norm_num(sum(float(probs.get(option, 0.0)) for option in compliant))
    if atype == "score":
        probs = raw["probabilities"]
        from_level = int(qrec["compliant"])
        return norm_num(sum(float(p) for level, p in probs.items() if int(level) >= from_level))
    raise DecisionResponseError(f"unknown answer_type {atype!r}")


def audit_decision(rec: dict, policy: dict = None) -> list:
    """Deterministic gate re-check: does decision follow from the recorded scores?

    Recomputes everything from the record itself: per-question support/verdict,
    weighted support, hard-rule violations, outcome, hold_reason, the single
    next_evidence target (same ranking rule as engine.evaluate_gate), the
    deny_reasons list and the internal consistency of the facts snapshot.
    """
    problems = []

    def add(code, detail):
        problems.append({"code": code, "detail": detail, "severity": "tamper"})

    decision = rec.get("decision")
    if not isinstance(decision, dict):
        add("LOGIC_SCHEMA_INVALID", "record has no decision object")
        return problems
    questions = decision.get("questions")
    allow_threshold = decision.get("allow_threshold")
    if not isinstance(questions, list) or not questions or not _is_num(allow_threshold):
        add("LOGIC_SCHEMA_INVALID", "decision.questions / allow_threshold missing")
        return problems
    required = ("id", "answer_type", "weight", "threshold", "min_confidence", "support", "confidence", "verdict", "raw")

    verdicts = []
    re_supports = []
    total_weight = 0
    weighted_sum = 0.0
    for index, q in enumerate(questions):
        if not isinstance(q, dict) or any(k not in q for k in required):
            add("LOGIC_SCHEMA_INVALID", f"question #{index} is missing required fields")
            return problems
        raw = q["raw"]
        try:
            re_support = recompute_support(q)
        except (KeyError, TypeError, ValueError, DecisionResponseError) as exc:
            add("LOGIC_SCHEMA_INVALID", f"question {q.get('id')}: cannot recompute support ({exc})")
            re_support = None
        if re_support is not None and abs(re_support - q["support"]) > TOLERANCE:
            add("LOGIC_SUPPORT_MISMATCH", f"question {q['id']}: recorded support {q['support']} but its raw answer gives {re_support}")
        if isinstance(raw, dict) and isinstance(raw.get("probabilities"), dict):
            total = sum(float(v) for v in raw["probabilities"].values())
            if abs(total - 1.0) > 0.01:
                add("ANSWER_SUM_MISMATCH", f"question {q['id']}: raw probabilities sum to {round(total, 4)}")
        raw_conf = float(raw.get("confidence", q["confidence"]))
        if abs(raw_conf - q["confidence"]) > TOLERANCE:
            add("LOGIC_CONFIDENCE_MISMATCH", f"question {q['id']}: recorded confidence {q['confidence']} but raw answer has {norm_num(raw_conf)}")
        re_verdict = classify_verdict(re_support, norm_num(raw_conf), q["threshold"], q["min_confidence"]) if re_support is not None else q["verdict"]
        if re_verdict != q["verdict"]:
            add("LOGIC_VERDICT_MISMATCH", f"question {q['id']}: recorded verdict {q['verdict']} but support/confidence give {re_verdict}")
        verdicts.append(re_verdict)
        re_supports.append(re_support)
        total_weight += q["weight"]
        weighted_sum += q["weight"] * (re_support if re_support is not None else 0.0)

    re_weighted = norm_num(weighted_sum / total_weight) if total_weight else 0
    recorded_weighted = decision.get("weighted_support")
    if not _is_num(recorded_weighted) or abs(re_weighted - recorded_weighted) > TOLERANCE:
        add("LOGIC_WEIGHTED_MISMATCH", f"recorded weighted_support {recorded_weighted} but recomputed {re_weighted}")

    hard = decision.get("hard_rules") if isinstance(decision.get("hard_rules"), dict) else {}
    if hard.get("checked") != list(HARD_RULE_ORDER):
        add("LOGIC_HARD_RULES_MISMATCH", f"hard_rules.checked {hard.get('checked')} does not list the fixed hard-rule order")
    facts = hard.get("facts") if isinstance(hard.get("facts"), dict) else {}
    req = rec.get("request") if isinstance(rec.get("request"), dict) else {}
    for fact_key, req_key in (("action", "action"), ("amount_requested", "amount"), ("currency_requested", "currency"), ("submitted_on", "requested_on")):
        if facts.get(fact_key) != req.get(req_key):
            add("LOGIC_FACTS_MISMATCH", f"hard_rules.facts.{fact_key} {facts.get(fact_key)!r} does not match request.{req_key} {req.get(req_key)!r}")
    re_violations = None
    try:
        re_violations = recompute_hard_violations(facts)
    except (ProofGateError, TypeError, ValueError) as exc:
        add("LOGIC_SCHEMA_INVALID", f"hard_rules.facts cannot be evaluated: {exc}")
    if re_violations is not None:
        recorded_codes = [v.get("code") for v in (hard.get("violations") or []) if isinstance(v, dict)]
        recomputed_codes = [v["code"] for v in re_violations]
        if recorded_codes != recomputed_codes:
            add("LOGIC_HARD_RULES_MISMATCH", f"recorded hard-rule violations {recorded_codes} but facts give {recomputed_codes}")
        if bool(hard.get("passed")) != (len(re_violations) == 0):
            add("LOGIC_HARD_RULES_MISMATCH", "hard_rules.passed does not match the recomputed violations")

    any_fail = any(v == "FAIL" for v in verdicts)
    any_uncertain = any(v == "UNCERTAIN" for v in verdicts)
    if re_violations:
        re_outcome = "DENY"
    elif any_fail:
        re_outcome = "DENY"
    elif any_uncertain:
        re_outcome = "HOLD"
    elif re_weighted >= allow_threshold:
        re_outcome = "ALLOW"
    else:
        re_outcome = "HOLD"
    if decision.get("outcome") != re_outcome:
        add("LOGIC_OUTCOME_MISMATCH", f"recorded outcome {decision.get('outcome')} but the recorded scores give {re_outcome}")

    # hold_reason follows from the verdicts and the weighted-support bar
    if re_outcome == "HOLD":
        expected_hold_reason = "UNCERTAIN_CHECKS" if any_uncertain else "LOW_WEIGHTED_SUPPORT"
    else:
        expected_hold_reason = None
    if decision.get("hold_reason") != expected_hold_reason:
        add("LOGIC_HOLD_REASON_MISMATCH", f"recorded hold_reason {decision.get('hold_reason')!r} but the scores give {expected_hold_reason!r}")

    # next_evidence must be the exact item engine.evaluate_gate would pick:
    # uncertain checks first (or all checks for LOW_WEIGHTED_SUPPORT), ranked by
    # weight * (1 - support) desc, then weight desc, then id.
    next_evidence = decision.get("next_evidence")
    if re_outcome != "HOLD":
        if next_evidence is not None:
            add("LOGIC_NEXT_EVIDENCE_MISMATCH", f"an {re_outcome} must have next_evidence null")
    elif not isinstance(next_evidence, dict):
        add("LOGIC_NEXT_EVIDENCE_MISMATCH", "a HOLD must carry next_evidence")
    else:
        pool = [(q, v, s) for q, v, s in zip(questions, verdicts, re_supports) if v == "UNCERTAIN"] or list(zip(questions, verdicts, re_supports))
        if all(s is not None for _, _, s in pool):
            best_q, best_v, best_s = sorted(pool, key=lambda it: (-norm_num(it[0]["weight"] * (1 - it[2])), -it[0]["weight"], it[0]["id"]))[0]
            exp_priority = norm_num(best_q["weight"] * (1 - best_s))
            if next_evidence.get("question_id") != best_q["id"]:
                add("LOGIC_NEXT_EVIDENCE_MISMATCH", f"next_evidence {next_evidence.get('question_id')!r} but the ranking rule picks {best_q['id']!r}")
            else:
                if not _is_num(next_evidence.get("priority")) or abs(float(next_evidence["priority"]) - exp_priority) > TOLERANCE:
                    add("LOGIC_NEXT_EVIDENCE_MISMATCH", f"next_evidence priority {next_evidence.get('priority')!r} != weight * (1 - support) = {exp_priority}")
                if next_evidence.get("verdict") != best_v:
                    add("LOGIC_NEXT_EVIDENCE_MISMATCH", f"next_evidence verdict {next_evidence.get('verdict')!r} != {best_v!r}")
                if next_evidence.get("question") != best_q.get("question"):
                    add("LOGIC_NEXT_EVIDENCE_MISMATCH", "next_evidence question text does not match the policy check")

    # deny_reasons must list exactly the hard-rule violations followed by the failed checks
    recorded_deny = decision.get("deny_reasons") or []
    if re_outcome == "DENY":
        if not recorded_deny:
            add("LOGIC_DENY_REASONS_MISSING", "a DENY must carry deny_reasons")
        elif re_violations is not None:
            expected_deny = [("hard_rule", v["code"]) for v in re_violations]
            expected_deny += [("model_check", q["id"]) for q, v in zip(questions, verdicts) if v == "FAIL"]
            recorded_pairs = [
                (r.get("source"), r.get("code") if r.get("source") == "hard_rule" else r.get("question_id"))
                for r in recorded_deny if isinstance(r, dict)
            ]
            if recorded_pairs != expected_deny or len(recorded_pairs) != len(recorded_deny):
                add("LOGIC_DENY_REASONS_MISMATCH", f"recorded deny_reasons {recorded_pairs} but facts/scores give {expected_deny}")
    elif recorded_deny:
        add("LOGIC_DENY_REASONS_INCONSISTENT", f"an {re_outcome} must not carry deny_reasons")

    if policy is not None:
        problems.extend(audit_policy_binding(rec, decision, policy))
    return problems


def _expected_compliant(q_policy: dict):
    if q_policy["answer_type"] == "choice":
        return sorted(q_policy["compliant_options"])
    if q_policy["answer_type"] == "score":
        return int(q_policy["compliant_from_level"])
    return None


def audit_policy_binding(rec: dict, decision: dict, policy: dict) -> list:
    """Bind a receipt to the supplied policy pack: recorded weights, thresholds, checks and hard-rule parameters.

    Without this check a forger could lower a threshold (or widen the return window)
    inside the record, re-hash the whole chain, and still look self-consistent.
    """
    problems = []

    def add(detail):
        problems.append({"code": "POLICY_PARAM_MISMATCH", "detail": detail, "severity": "tamper"})

    rules = policy["decision_rules"]
    hr = policy["hard_rules"]
    pol = rec.get("policy") if isinstance(rec.get("policy"), dict) else {}
    if pol.get("id") != policy["policy_id"] or pol.get("version") != policy["version"]:
        add(f"receipt policy {pol.get('id')!r} v{pol.get('version')!r} != supplied policy {policy['policy_id']!r} v{policy['version']!r}")
    if decision.get("allow_threshold") != rules["allow_threshold"]:
        add(f"decision.allow_threshold {decision.get('allow_threshold')!r} != policy allow_threshold {rules['allow_threshold']!r}")
    pol_questions = policy["questions"]
    expected_weights_total = sum(q["weight"] for q in pol_questions)
    if decision.get("weights_total") != expected_weights_total:
        add(f"decision.weights_total {decision.get('weights_total')!r} != policy weight sum {expected_weights_total}")
    questions = decision.get("questions") or []
    if not isinstance(questions, list) or [q.get("id") for q in questions if isinstance(q, dict)] != [q["id"] for q in pol_questions]:
        add("decision.questions ids/order do not match the policy pack")
        return problems
    for qrec, qpol in zip(questions, pol_questions):
        min_conf = qpol.get("min_confidence", rules.get("default_min_confidence", 0.70))
        checks = (
            ("answer_type", qrec.get("answer_type"), qpol["answer_type"]),
            ("question", qrec.get("question"), qpol["question"]),
            ("weight", qrec.get("weight"), qpol["weight"]),
            ("threshold", qrec.get("threshold"), qpol["threshold"]),
            ("min_confidence", qrec.get("min_confidence"), min_conf),
            ("compliant", qrec.get("compliant"), _expected_compliant(qpol)),
        )
        for field, got, exp in checks:
            if got != exp:
                add(f"question {qrec.get('id')}: recorded {field} {got!r} != policy {exp!r}")
    hard = decision.get("hard_rules") if isinstance(decision.get("hard_rules"), dict) else {}
    facts = hard.get("facts") if isinstance(hard.get("facts"), dict) else {}
    if facts.get("allowed_actions") != list(hr["allowed_actions"]):
        add(f"facts.allowed_actions {facts.get('allowed_actions')!r} != policy {list(hr['allowed_actions'])!r}")
    if facts.get("return_window_days") != hr["return_window_days"]:
        add(f"facts.return_window_days {facts.get('return_window_days')!r} != policy {hr['return_window_days']!r}")
    if facts.get("excluded_sale_types") != list(hr["excluded_sale_types"]):
        add(f"facts.excluded_sale_types {facts.get('excluded_sale_types')!r} != policy {list(hr['excluded_sale_types'])!r}")
    if bool(facts.get("require_currency_match", True)) != bool(hr.get("require_currency_match", True)):
        add(f"facts.require_currency_match {facts.get('require_currency_match')!r} != policy {bool(hr.get('require_currency_match', True))!r}")
    ne = decision.get("next_evidence")
    if isinstance(ne, dict):
        hint = next((q["missing_evidence_hint"] for q in pol_questions if q["id"] == ne.get("question_id")), None)
        if ne.get("hint") != hint:
            add(f"next_evidence.hint for {ne.get('question_id')!r} does not match the policy hint")
    return problems


def _audit_replay(rec: dict, earlier: list) -> list:
    problems = []

    def add(code, detail):
        problems.append({"code": code, "detail": detail, "severity": "tamper"})

    replay = rec.get("replay")
    if not isinstance(replay, dict):
        add("LOGIC_SCHEMA_INVALID", "replay field is not an object")
        return problems
    match = None
    for candidate in earlier:
        if candidate.get("hash") == replay.get("of_hash"):
            match = candidate
            break
    if match is None:
        add("REPLAY_LINK_DANGLING", f"replay.of_hash {str(replay.get('of_hash'))[:16]}... does not match any earlier record")
        return problems
    if match.get("seq") != replay.get("of_seq"):
        add("REPLAY_BASELINE_MISMATCH", f"replay.of_seq {replay.get('of_seq')} but the referenced hash belongs to seq {match.get('seq')}")
    if match.get("decision", {}).get("outcome") != replay.get("decision_before"):
        add("REPLAY_BASELINE_MISMATCH", "replay.decision_before does not match the referenced record's outcome")
    if rec.get("decision", {}).get("outcome") != replay.get("decision_after"):
        add("REPLAY_BASELINE_MISMATCH", "replay.decision_after does not match this record's outcome")
    rows = replay.get("questions") or []
    max_support = 0
    max_conf = 0
    verdict_changed = False
    for row in rows:
        try:
            sd = norm_num(row["support_after"] - row["support_before"])
            cd = norm_num(row["confidence_after"] - row["confidence_before"])
        except (KeyError, TypeError, ProofGateError):
            add("LOGIC_REPLAY_MISMATCH", "replay question row is missing support/confidence values")
            continue
        if abs(sd - row.get("support_delta", 0)) > TOLERANCE or abs(cd - row.get("confidence_delta", 0)) > TOLERANCE:
            add("LOGIC_REPLAY_MISMATCH", f"replay row {row.get('id')}: delta does not match before/after values")
        max_support = max(max_support, abs(sd))
        max_conf = max(max_conf, abs(cd))
        row_changed = row.get("verdict_before") != row.get("verdict_after")
        if bool(row.get("verdict_changed")) != row_changed:
            add("LOGIC_REPLAY_MISMATCH", f"replay row {row.get('id')}: verdict_changed flag is inconsistent with verdict_before/verdict_after")
        if row_changed:
            verdict_changed = True
    if rows:
        if abs(max_support - replay.get("max_support_delta", -1)) > TOLERANCE:
            add("LOGIC_REPLAY_MISMATCH", f"replay.max_support_delta {replay.get('max_support_delta')} != recomputed {max_support}")
        if abs(max_conf - replay.get("max_confidence_delta", -1)) > TOLERANCE:
            add("LOGIC_REPLAY_MISMATCH", f"replay.max_confidence_delta {replay.get('max_confidence_delta')} != recomputed {max_conf}")
    threshold = replay.get("drift_threshold", 0)
    expect_changed = replay.get("decision_before") != replay.get("decision_after")
    expect_material = bool(expect_changed or verdict_changed or max_support > threshold or max_conf > threshold)
    if bool(replay.get("decision_changed")) != expect_changed:
        add("LOGIC_REPLAY_MISMATCH", "replay.decision_changed flag is inconsistent")
    if bool(replay.get("verdict_changed")) != verdict_changed:
        add("LOGIC_REPLAY_MISMATCH", "replay.verdict_changed flag is inconsistent")
    if bool(replay.get("material_drift")) != expect_material:
        add("LOGIC_REPLAY_MISMATCH", "replay.material_drift flag is inconsistent")
    return problems


def verify_text(text: str, signing_key=None, policy: dict = None, expect_head: str = None, source: str = None) -> dict:
    """Verify a receipt.jsonl document held as text."""
    issues = []
    warnings = []
    records = []
    parsed_positions = []

    raw_lines = text.splitlines()
    for line_no, line in enumerate(raw_lines, start=1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            issues.append({"code": "INVALID_JSON", "seq": None, "line": line_no, "severity": "tamper",
                           "detail": f"line {line_no} is not valid JSON: {exc}"})
            continue
        if not isinstance(rec, dict):
            issues.append({"code": "INVALID_JSON", "seq": None, "line": line_no, "severity": "tamper",
                           "detail": f"line {line_no} is not a JSON object"})
            continue
        records.append(rec)
        parsed_positions.append(line_no)

    if not records:
        if not issues:
            issues.append({"code": "EMPTY_CHAIN", "seq": None, "line": None, "severity": "tamper", "detail": "no receipt records found"})
        return {
            "verdict": "TAMPERED", "records": 0, "head": None, "signature_status": "none",
            "issues": issues, "warnings": warnings, "summaries": [], "source": source, "expect_head": expect_head,
        }

    policy_expected_digest = policy_digest(policy) if policy is not None else None
    policy_digests_seen = set()
    sig_statuses = []
    seen_hashes = {}

    for i, rec in enumerate(records):
        seq = rec.get("seq")
        line_no = parsed_positions[i]
        tag = f"seq {seq}" if isinstance(seq, int) else f"line {line_no}"

        def add(code, detail):
            issues.append({"code": code, "seq": seq if isinstance(seq, int) else None, "line": line_no,
                           "severity": "tamper", "detail": f"{tag}: {detail}"})

        # --- seq + prev_hash chain -------------------------------------------
        if rec.get("type") != RECEIPT_TYPE:
            add("UNKNOWN_RECEIPT_TYPE", f"record type {rec.get('type')!r} is not {RECEIPT_TYPE!r}")
        if rec.get("v") != RECEIPT_VERSION:
            add("UNSUPPORTED_RECEIPT_VERSION", f"record schema version {rec.get('v')!r} is not supported (expected {RECEIPT_VERSION})")
        if seq != i + 1:
            add("SEQ_MISMATCH", f"expected seq {i + 1}, found {seq!r}")
        expected_prev = GENESIS_PREV_HASH if i == 0 else records[i - 1].get("hash")
        if rec.get("prev_hash") != expected_prev:
            if i == 0:
                add("CHAIN_GENESIS_MISMATCH", f"first record prev_hash must be 64 zeros, found {str(rec.get('prev_hash'))[:16]}...")
            else:
                add("CHAIN_BROKEN", "prev_hash does not equal the previous record's hash")
        if not isinstance(rec.get("hash"), str) or len(rec.get("hash", "")) != 64:
            add("HASH_MALFORMED", "hash must be a 64-character hex string")

        # --- hash -------------------------------------------------------------
        try:
            computed = compute_record_hash(rec)
        except Exception as exc:  # noqa: BLE001 - any failure means the record is unusable
            computed = None
            add("HASH_MISMATCH", f"record cannot be canonicalised: {exc}")
        if computed is not None and computed != rec.get("hash"):
            add("HASH_MISMATCH", f"stored hash {str(rec.get('hash'))[:16]}... != recomputed {computed[:16]}...")

        # --- duplicate -------------------------------------------------------
        h = rec.get("hash")
        if isinstance(h, str):
            if h in seen_hashes:
                add("DUPLICATE_RECORD", f"hash duplicates the record at seq {records[seen_hashes[h]].get('seq')}")
            else:
                seen_hashes[h] = i

        # --- deterministic gate recomputation -----------------------------------
        pol = rec.get("policy") if isinstance(rec.get("policy"), dict) else {}
        policy_bound = (
            policy is not None
            and isinstance(pol.get("sha256"), str)
            and pol["sha256"] == policy_expected_digest
        )
        for problem in audit_decision(rec, policy=policy if policy_bound else None):
            add(problem["code"], problem["detail"])

        if rec.get("replay") is not None:
            for problem in _audit_replay(rec, records[:i]):
                add(problem["code"], problem["detail"])

        # --- signature ---------------------------------------------------------
        sig_status = verify_record_signature(rec, signing_key)
        sig_statuses.append(sig_status)
        if sig_status == "failed":
            add("SIGNATURE_MISMATCH", "HMAC-SHA256 signature does not verify with the supplied key")
        elif sig_status == "missing":
            add("SIGNATURE_MISSING", "a signing key was supplied but this record is unsigned")
        elif sig_status == "unsupported":
            add("UNSUPPORTED_SIGNATURE_ALG", f"signature alg {rec.get('signature', {}).get('alg')!r} is not supported by this verifier")

        # --- policy digest -----------------------------------------------------
        if isinstance(pol.get("sha256"), str):
            policy_digests_seen.add(pol["sha256"])
            if policy_expected_digest is not None and pol["sha256"] != policy_expected_digest:
                add("POLICY_DIGEST_MISMATCH", f"receipt policy sha256 {pol['sha256'][:16]}... != supplied policy pack {policy_expected_digest[:16]}...")

    if len(policy_digests_seen) > 1:
        warnings.append({"code": "POLICY_CHANGED_MID_CHAIN", "detail": f"chain references {len(policy_digests_seen)} different policy digests"})

    head = records[-1].get("hash")
    if expect_head is not None and head != expect_head:
        issues.append({"code": "HEAD_MISMATCH", "seq": records[-1].get("seq"), "line": None, "severity": "tamper",
                       "detail": f"chain head {str(head)[:16]}... != expected anchor {expect_head[:16]}... (tail deleted or replaced)"})
    elif expect_head is None:
        warnings.append({"code": "TAIL_ANCHOR_NOT_PROVIDED",
                         "detail": "no --expect-head anchor: deletion of the last record(s) cannot be detected"})

    if signing_key is not None:
        if all(s == "verified" for s in sig_statuses):
            signature_status = "verified"
        elif any(s in ("failed", "missing", "unsupported") for s in sig_statuses):
            signature_status = "failed"
        else:
            signature_status = "unverified"
    else:
        if any(s == "unverified" for s in sig_statuses):
            signature_status = "unverified"
            warnings.append({"code": "SIGNATURE_NOT_CHECKED",
                             "detail": "records carry HMAC-SHA256 signatures; set PROOFGATE_SIGNING_KEY to verify them"})
        else:
            signature_status = "none"

    summaries = []
    for rec in records:
        decision = rec.get("decision") if isinstance(rec.get("decision"), dict) else {}
        h = rec.get("hash") or ""
        summaries.append({
            "seq": rec.get("seq"),
            "bundle_id": rec.get("bundle_id"),
            "outcome": decision.get("outcome"),
            "weighted_support": decision.get("weighted_support"),
            "created_at": rec.get("created_at"),
            "mode": rec.get("mode"),
            "hash": h,
            "hash_short": h[:12],
            "replay_of_seq": (rec.get("replay") or {}).get("of_seq") if isinstance(rec.get("replay"), dict) else None,
            "signature": "HMAC-SHA256" if rec.get("signature") else "none",
        })

    verdict = "TAMPERED" if any(i["severity"] == "tamper" for i in issues) else "VALID"
    return {
        "verdict": verdict,
        "records": len(records),
        "head": head,
        "signature_status": signature_status,
        "issues": issues,
        "warnings": warnings,
        "summaries": summaries,
        "source": source,
        "expect_head": expect_head,
    }


def verify_file(path, signing_key=None, policy: dict = None, expect_head: str = None) -> dict:
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    return verify_text(text, signing_key=signing_key, policy=policy, expect_head=expect_head, source=str(path))


def _print_report(report: dict) -> None:
    print("ProofGate offline verifier")
    if report.get("source"):
        print(f"file: {report['source']}")
    print(f"records: {report['records']}   head: {report['head']}   signature: {report['signature_status']}")
    if report["verdict"] == "VALID":
        print(f"RESULT: VALID - chain intact and deterministic gate recomputed for {report['records']}/{report['records']} records")
    else:
        print(f"RESULT: TAMPERED - {len(report['issues'])} issue(s)")
        for issue in report["issues"]:
            seq = f"seq {issue['seq']}" if issue.get("seq") is not None else (f"line {issue['line']}" if issue.get("line") else "chain")
            print(f"  [{seq}] {issue['code']}: {issue['detail']}")
    for summary in report["summaries"]:
        replay_note = f"  replay_of seq {summary['replay_of_seq']}" if summary.get("replay_of_seq") else ""
        print(
            f"  seq {summary['seq']}  {str(summary['outcome']):<5} {summary['bundle_id']:<36} "
            f"weighted {summary['weighted_support']}  {summary['mode']:<17} hash {summary['hash_short']}{replay_note}"
        )
    for warning in report["warnings"]:
        print(f"  note: {warning['code']} - {warning['detail']}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="verify_receipt.py",
        description="Offline verifier for a ProofGate receipt.jsonl hash chain (no network access).",
    )
    parser.add_argument("receipts", help="path to receipt.jsonl")
    parser.add_argument("--json", action="store_true", help="print the full JSON report")
    parser.add_argument("--policy", default=None, help="optional policy_pack.json to check the receipt policy digest against")
    parser.add_argument("--expect-head", default=None, help="expected chain head hash (detects tail truncation)")
    parser.add_argument("--no-key", action="store_true", help="ignore PROOFGATE_SIGNING_KEY from the environment")
    args = parser.parse_args(argv)

    try:
        text = Path(args.receipts).read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: cannot read {args.receipts}: {exc}", file=sys.stderr)
        return 2
    policy = None
    if args.policy:
        try:
            policy = load_policy_pack(args.policy)
        except ProofGateError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    signing_key = None if args.no_key else (os.environ.get(SIGNING_KEY_ENV) or None)

    report = verify_text(text, signing_key=signing_key, policy=policy, expect_head=args.expect_head, source=args.receipts)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        _print_report(report)
    return 0 if report["verdict"] == "VALID" else 1


if __name__ == "__main__":
    sys.exit(main())
