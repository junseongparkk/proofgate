#!/usr/bin/env python3
"""Optional browser smoke check for demo_ui/index.html (requires Playwright + Chromium).

Not part of the stdlib unit suite. Run it from the proofgate directory:
    python3 tools/ui_browser_check.py

It opens demo_ui/index.html straight from disk (file://), exercises the verifier,
the tamper lab, the file upload path and the replay diff, saves screenshots to
evidence/ and writes evidence/ui_verification.json.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))


import engine  # noqa: E402
import verify_receipt  # noqa: E402

from playwright.sync_api import sync_playwright  # noqa: E402

OUT = BASE / "evidence"
URL = (BASE / "demo_ui" / "index.html").as_uri()
RECEIPTS = BASE / "receipts" / "receipt.jsonl"
TAMPERED_AMOUNT = BASE / "receipts" / "tampered_examples" / "01_amount_digit_flip.jsonl"

results = []


def check(name, condition, detail=""):
    results.append({"check": name, "ok": bool(condition), "detail": str(detail)[:300]})
    print(("PASS  " if condition else "FAIL  ") + name + ((" - " + str(detail)[:160]) if detail else ""))


def main() -> int:
    OUT.mkdir(exist_ok=True)
    records = [json.loads(line) for line in RECEIPTS.read_text(encoding="utf-8").splitlines() if line.strip()]

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
        context = browser.new_context(viewport={"width": 1280, "height": 900}, device_scale_factor=2)
        page = context.new_page()
        console_errors, page_errors, requests = [], [], []
        page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: page_errors.append(str(e)))
        page.on("request", lambda r: requests.append(r.url))

        page.goto(URL)
        page.wait_for_selector("#verdictText")

        # ---- 1. initial state: demo chain auto-verifies ------------------
        verdict = page.inner_text("#verdictText").strip()
        check("index.html loads from file:// and shows VERIFIED", verdict == "VERIFIED", verdict)
        report = page.evaluate("() => ({verdict: PG.state.report.verdict, records: PG.state.report.records, issues: PG.state.report.issues.length, head: PG.state.report.head})")
        check("browser report: VALID with 6 records, 0 issues, head == Python head",
              report["verdict"] == "VALID" and report["records"] == 6 and report["issues"] == 0 and report["head"] == records[-1]["hash"], report["head"])

        # ---- 2. JS crypto canonicalisation must equal Python --------------
        abc = page.evaluate("() => PG.sha256Hex('abc')")
        check("JS sha256('abc') equals Python hashlib", abc == hashlib.sha256(b"abc").hexdigest(), abc)
        sample = {"b": 1, "a": {"z": [3, 1.5], "y": 0.976}}
        got = page.evaluate("(s) => PG.canonical(s)", sample)
        check("JS canonical JSON equals engine.canonical_json", got == engine.canonical_json(sample), got)
        hashes_ok = page.evaluate("""() => {
            const recs = PG.parseRecords(PROOFGATE_DEMO.jsonl);
            return recs.map(r => {
                const payload = {}; Object.keys(r).forEach(k => { if (k !== 'hash' && k !== 'signature') payload[k] = r[k]; });
                return PG.sha256Hex(PG.canonical(payload)) === r.hash;
            });
        }""")
        check("JS recomputes all 6 record hashes identically to Python", all(hashes_ok) and len(hashes_ok) == 6, hashes_ok)

        # ---- 3. replay diff view -----------------------------------------
        replay_visible = page.is_visible("#replayCard")
        replay_text = page.inner_text("#replayCard") if replay_visible else ""
        check("replay diff panel visible", replay_visible and "Replay diff" in replay_text)
        check("replay diff: ALLOW -> ALLOW unchanged, no material drift",
              "ALLOW → ALLOW (unchanged)" in replay_text and "no material drift" in replay_text and "max support Δ 0.0300" in replay_text, replay_text[:160].replace("\n", " | "))

        page.screenshot(path=str(OUT / "01_verifier_valid.png"), full_page=True)
        check("screenshot 01_verifier_valid.png saved", (OUT / "01_verifier_valid.png").exists())

        # ---- 4. tamper lab: one digit in the amount ----------------------
        page.click('[data-tamper="amount"]')
        check("tamper amount: badge turns TAMPERED", page.inner_text("#verdictText").strip() == "TAMPERED")
        check("tamper amount: issues card visible with HASH_MISMATCH", page.is_visible("#issuesCard") and "HASH_MISMATCH" in page.inner_text("#issueList"), page.inner_text("#issueList").replace("\n", " | ")[:180])
        check("tamper amount: record #1 flagged TAMPERED", page.locator("details.rec.bad").count() == 1 and "TAMPERED" in page.locator("details.rec").first.inner_text())
        page.screenshot(path=str(OUT / "02_verifier_tampered_amount_digit.png"), full_page=False)

        # ---- 5. tamper lab: one digit in a support score -----------------
        page.click('[data-tamper="support"]')
        issue_text = page.inner_text("#issueList")
        check("tamper support: HASH_MISMATCH + LOGIC_SUPPORT_MISMATCH", "HASH_MISMATCH" in issue_text and "LOGIC_SUPPORT_MISMATCH" in issue_text, issue_text.replace("\n", " | ")[:180])

        # ---- 6. tamper lab: delete record ---------------------------------
        page.click('[data-tamper="delete"]')
        issue_text = page.inner_text("#issueList")
        check("tamper delete: CHAIN_BROKEN + SEQ_MISMATCH", page.inner_text("#verdictText").strip() == "TAMPERED" and "CHAIN_BROKEN" in issue_text and "SEQ_MISMATCH" in issue_text, issue_text.replace("\n", " | ")[:180])

        # ---- 7. tamper lab: swap records -----------------------------------
        page.click('[data-tamper="swap"]')
        issue_text = page.inner_text("#issueList")
        check("tamper swap: TAMPERED with SEQ_MISMATCH", page.inner_text("#verdictText").strip() == "TAMPERED" and "SEQ_MISMATCH" in issue_text)

        # ---- 8. tamper lab: forge DENY -> ALLOW and re-hash the chain -----
        page.click('[data-tamper="forge"]')
        issue_text = page.inner_text("#issueList")
        check("tamper forge + rehash: TAMPERED by logic audit (no HASH_MISMATCH)",
              page.inner_text("#verdictText").strip() == "TAMPERED" and "LOGIC_OUTCOME_MISMATCH" in issue_text and "HASH_MISMATCH" not in issue_text,
              issue_text.replace("\n", " | ")[:200])
        page.screenshot(path=str(OUT / "03_verifier_tampered_forged_rehash.png"), full_page=False)

        # ---- 8b. tamper lab: forged policy parameter (lower allow bar) + rehash ----
        page.click('[data-tamper="param"]')
        issue_text = page.inner_text("#issueList")
        check("tamper param (allow bar 0.90 -> 0.50 + rehash): TAMPERED only by POLICY_PARAM_MISMATCH",
              page.inner_text("#verdictText").strip() == "TAMPERED" and "POLICY_PARAM_MISMATCH" in issue_text and "HASH_MISMATCH" not in issue_text,
              issue_text.replace("\n", " | ")[:220])

        # ---- 9. reset -----------------------------------------------------
        page.click("#resetBtn")
        check("reset restores VERIFIED", page.inner_text("#verdictText").strip() == "VERIFIED" and not page.is_visible("#issuesCard"))

        # ---- 10. real edited file from disk via the file picker -----------
        page.set_input_files("#fileInput", str(TAMPERED_AMOUNT))
        page.wait_for_function("() => document.getElementById('verdictText').textContent.trim() === 'TAMPERED'")
        check("opening receipts/tampered_examples/01_amount_digit_flip.jsonl shows TAMPERED",
              "HASH_MISMATCH" in page.inner_text("#issueList") and "01_amount_digit_flip" in page.inner_text("#sourceLine"),
              page.inner_text("#sourceLine"))
        page.set_input_files("#fileInput", str(RECEIPTS))
        page.wait_for_function("() => document.getElementById('verdictText').textContent.trim() === 'VERIFIED'")
        check("opening the pristine receipts/receipt.jsonl shows VERIFIED", page.inner_text("#verdictText").strip() == "VERIFIED" and "receipt.jsonl" in page.inner_text("#sourceLine"))

        # ---- 11. record detail + replay screenshot -------------------------
        fourth = page.locator("details.rec").nth(3)
        fourth.locator("summary").click()
        page.wait_for_timeout(150)
        detail_text = fourth.inner_text()
        check("record #4 detail shows DENY checks, hard rules and blocking reasons",
              "within_return_window" in detail_text and "FAIL" in detail_text and "RETURN_WINDOW_EXCEEDED" in detail_text
              and "BLOCKING REASONS (4)" in detail_text.upper() and "GEMINI DECISION 2 CHECKS (8)" in detail_text.upper())
        fourth.screenshot(path=str(OUT / "04_record_detail_deny_case.png"))
        check("record #4 detail shows the synthetic receipt PNG attachment digest",
              "doc-03 PNG" in detail_text and "KB" in detail_text, detail_text[:200].replace("\n", " | "))
        page.locator("#replayCard").scroll_into_view_if_needed()
        page.wait_for_timeout(150)
        page.screenshot(path=str(OUT / "05_replay_diff.png"), full_page=False)

        # ---- 12. light only (no dark mode, no toggle) ----------------------
        page.evaluate("() => window.scrollTo(0, 0)")
        page.emulate_media(color_scheme="dark")
        page.wait_for_timeout(120)
        light_only = page.evaluate("""() => ({
            toggles: document.querySelectorAll('[data-theme-toggle], #themeToggle, .theme-toggle').length,
            schemeAttr: document.documentElement.getAttribute('data-theme'),
            bg: getComputedStyle(document.body).backgroundColor,
            ink: getComputedStyle(document.body).color,
            darkRules: Array.from(document.styleSheets).some(sh => {
                try { return Array.from(sh.cssRules).some(r => (r.cssText || '').indexOf('data-theme="dark"') >= 0); }
                catch (e) { return false; }
            })
        })""")
        check("light only: no toggle, no dark rules, forced dark scheme stays light",
              light_only["toggles"] == 0 and light_only["schemeAttr"] is None
              and light_only["bg"] == "rgb(250, 250, 252)" and light_only["ink"] == "rgb(29, 29, 31)"
              and not light_only["darkRules"], light_only)
        page.screenshot(path=str(OUT / "06_verifier_valid_light_only.png"), full_page=False)
        page.emulate_media(color_scheme="light")

        # ---- 12b. policy binding parity (Python vs browser) ----------------
        policy = engine.load_policy_pack(BASE / "policy_pack.json")
        embedded = page.evaluate("() => ({digest: PROOFGATE_DEMO.policy_digest, version: PROOFGATE_DEMO.policy_version, params: PROOFGATE_DEMO.policy_params})")
        check("embedded policy digest/version/params match policy_pack.json",
              embedded["digest"] == engine.policy_digest(policy) and embedded["version"] == policy["version"]
              and embedded["params"] == engine.policy_binding_params(policy), embedded["version"] + " " + embedded["digest"][:12])

        def rehash(recs, start):
            prev = recs[start - 1]["hash"] if start > 0 else engine.GENESIS_PREV_HASH
            for i in range(start, len(recs)):
                recs[i]["prev_hash"] = prev
                recs[i]["hash"] = engine.compute_record_hash(recs[i])
                prev = recs[i]["hash"]

        def to_text(recs):
            return "\n".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in recs) + "\n"

        def js_codes(text):
            return sorted(set(page.evaluate(
                "(t) => PG.verifyText(t, {policyDigest: PROOFGATE_DEMO.policy_digest, policyParams: PROOFGATE_DEMO.policy_params}).issues.map(i => i.code)",
                text)))

        forged = copy.deepcopy(records)
        forged[5]["decision"]["allow_threshold"] = 0.5
        rehash(forged, 5)
        forged_text = to_text(forged)
        py_codes = sorted({i["code"] for i in verify_receipt.verify_text(forged_text, policy=policy)["issues"]})
        got = js_codes(forged_text)
        check("forged allow bar + rehash: Python and browser both flag POLICY_PARAM_MISMATCH",
              py_codes == got == ["POLICY_PARAM_MISMATCH"], f"py={py_codes} js={got}")

        forged = copy.deepcopy(records)
        forged[1]["decision"]["next_evidence"]["question_id"] = "delivered_and_dated"
        rehash(forged, 1)
        forged_text = to_text(forged)
        py_codes = sorted({i["code"] for i in verify_receipt.verify_text(forged_text, policy=policy)["issues"]})
        got = js_codes(forged_text)
        check("forged next-evidence + rehash: Python and browser flag LOGIC_NEXT_EVIDENCE_MISMATCH",
              py_codes == got and "LOGIC_NEXT_EVIDENCE_MISMATCH" in py_codes, f"py={py_codes} js={got}")

        # ---- 13. hygiene: no console errors, no page errors, no network ----
        check("no JS console errors", len(console_errors) == 0, console_errors[:3])
        check("no uncaught page errors", len(page_errors) == 0, page_errors[:3])
        http_requests = [u for u in requests if not u.startswith("file://")]
        check("zero network requests (file:// only)", len(http_requests) == 0, http_requests[:3])

        browser.close()

    summary = {
        "url": URL,
        "total": len(results),
        "passed": sum(1 for r in results if r["ok"]),
        "failed": sum(1 for r in results if not r["ok"]),
        "results": results,
        "python_cross_check": {
            "python_verify_receipt_verdict": verify_receipt.verify_file(RECEIPTS)["verdict"],
            "python_head": verify_receipt.verify_file(RECEIPTS)["head"],
        },
    }
    (OUT / "ui_verification.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n{summary['passed']}/{summary['total']} browser checks passed")
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
