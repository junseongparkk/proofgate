#!/usr/bin/env python3
"""Local end-to-end check for the hosted app (server.py + hosted_ui/index.html).

Not part of the stdlib unit suite (the suite stays at 134 tests). Run from proofgate:

    python3 tools/hosted_app_check.py

It starts server.py in-process on an ephemeral port with PROOFGATE_ALLOW_MOCK=1 (the
mock answers clearly label every receipt "mock-local-test"), exercises the HTTP API,
then drives the real page in Playwright Chromium and saves screenshots + a JSON report
under evidence/. No API key, no network beyond 127.0.0.1.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

OUT = BASE / "evidence"
TMP_RECEIPTS = Path(tempfile.mkdtemp(prefix="proofgate_hosted_check_")) / "hosted_receipts.jsonl"

os.environ["PROOFGATE_ALLOW_MOCK"] = "1"
os.environ["PROOFGATE_HOSTED_RECEIPTS"] = str(TMP_RECEIPTS)
os.environ["PROOFGATE_MAX_PER_IP_HOUR"] = "2"
os.environ.pop("GEMINI_API_KEY", None)

import engine  # noqa: E402
import server  # noqa: E402

results = []


def check(name, condition, detail=""):
    results.append({"check": name, "ok": bool(condition), "detail": str(detail)[:300]})
    print(("PASS  " if condition else "FAIL  ") + name + ((" - " + str(detail)[:160]) if detail else ""))


def http_json(url, method="GET", body=None, headers=None, raw=False):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        else:
            data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = resp.read()
            return resp.status, dict(resp.headers), payload
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def main() -> int:
    OUT.mkdir(exist_ok=True)
    srv = server.make_server("127.0.0.1", 0)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    ctype = "application/json; charset=utf-8"
    try:
        # ---- 1. health + state --------------------------------------------
        st, _, body = http_json(base + "/healthz")
        hz = json.loads(body)
        check("GET /healthz returns ok", st == 200 and hz.get("ok") is True and hz.get("model") == "gemini-decision-2", hz)

        st, _, body = http_json(base + "/api/state")
        state = json.loads(body)
        policy = engine.load_policy_pack(str(BASE / "policy_pack.json"))
        check("GET /api/state lists 5 synthetic fixtures", st == 200 and len(state["fixtures"]) == 5, [f["id"] for f in state["fixtures"]])
        check("api/state policy digest matches policy_pack.json",
              state["policy"]["sha256"] == engine.policy_digest(policy) and state["policy"]["id"] == "RP-2027.01",
              state["policy"]["sha256"])
        check("api/state starts with an empty hosted chain", state["chain"]["records"] == 0 and state["chain"]["head"] is None, state["chain"])
        check("api/state reports mock test harness, not live_ready", state["mock"] is True and state["live_ready"] is False)

        # ---- 2. request validation ----------------------------------------
        st, _, body = http_json(base + "/api/evaluate", "POST", {"fixture": "case_99_unknown"}, headers={"X-Forwarded-For": "10.0.0.1"})
        check("unknown fixture rejected with 400", st == 400 and json.loads(body)["error"] == "unknown_fixture", st)
        st, _, body = http_json(base + "/api/evaluate", "POST", b"{}", headers={"Content-Type": "text/plain", "X-Forwarded-For": "10.0.0.1"})
        check("non-JSON content type rejected with 415", st == 415, st)
        st, _, body = http_json(base + "/api/evaluate", "POST", {"fixture": "case_01_clean_allow", "pad": "x" * 5000}, headers={"X-Forwarded-For": "10.0.0.1"})
        check("oversized body rejected with 400", st == 400, st)

        # ---- 3. live-key-missing path (mock off, no key) -------------------
        os.environ["PROOFGATE_ALLOW_MOCK"] = "0"
        st, _, body = http_json(base + "/api/evaluate", "POST", {"fixture": "case_01_clean_allow"}, headers={"X-Forwarded-For": "10.0.0.2"})
        err = json.loads(body)
        check("without a key the endpoint answers 503 api_key_not_configured",
              st == 503 and err.get("error") == "api_key_not_configured", err)
        st, _, body = http_json(base + "/api/verify")
        check("empty chain verifies as EMPTY, not TAMPERED", json.loads(body)["verdict"] == "EMPTY", json.loads(body)["verdict"])
        os.environ["PROOFGATE_ALLOW_MOCK"] = "1"

        # ---- 4. evaluate two fixtures (mock harness) -----------------------
        st, _, body = http_json(base + "/api/evaluate", "POST", {"fixture": "case_01_clean_allow"}, headers={"X-Forwarded-For": "10.0.0.10"})
        r1 = json.loads(body)
        check("POST evaluate case_01 returns ALLOW with a receipt record",
              st == 200 and r1["result"]["decision"]["outcome"] == "ALLOW" and r1["result"]["record"]["seq"] == 1,
              (st, r1.get("result", {}).get("decision", {}).get("outcome")))
        st, _, body = http_json(base + "/api/evaluate", "POST", {"fixture": "case_04_adversarial_injection"}, headers={"X-Forwarded-For": "10.0.0.11"})
        r2 = json.loads(body)
        viol = [v["code"] for v in r2["result"]["decision"]["hard_rules"]["violations"]]
        check("POST evaluate case_04 returns DENY with AMOUNT_EXCEEDS_PAID",
              st == 200 and r2["result"]["decision"]["outcome"] == "DENY" and "AMOUNT_EXCEEDS_PAID" in viol and r2["result"]["record"]["seq"] == 2,
              viol)
        check("hosted chain head equals the last record hash",
              r2["chain"]["records"] == 2 and r2["chain"]["head"] == r2["result"]["record"]["hash"], r2["chain"]["head"])

        # ---- 5. rate cap per IP -------------------------------------------
        for _ in range(2):
            http_json(base + "/api/evaluate", "POST", {"fixture": "case_02_ambiguous_hold"}, headers={"X-Forwarded-For": "10.0.0.99"})
        st, _, body = http_json(base + "/api/evaluate", "POST", {"fixture": "case_02_ambiguous_hold"}, headers={"X-Forwarded-For": "10.0.0.99"})
        check("per-IP cap returns 429 after the configured number of calls", st == 429 and json.loads(body).get("reason") == "ip_cap", st)

        # ---- 6. verify endpoint + receipts download ------------------------
        st, _, body = http_json(base + "/api/verify")
        rep = json.loads(body)
        st2, _, body2 = http_json(base + "/api/state")
        latest = json.loads(body2)["chain"]
        check("GET /api/verify says VALID for the hosted chain",
              st == 200 and rep["verdict"] == "VALID" and rep["records"] == 4
              and rep["records"] == latest["records"] and rep["head"] == latest["head"],
              (rep["verdict"], rep["records"], latest))
        check("hosted Python verifier recomputes every gate with zero issues", rep["issues"] == [], rep["issues"])
        st, _, body = http_json(base + "/api/receipts.jsonl")
        lines = [ln for ln in body.decode("utf-8").splitlines() if ln.strip()]
        check("GET /api/receipts.jsonl returns the same chain text",
              st == 200 and len(lines) == rep["records"] and json.loads(lines[-1])["hash"] == rep["head"], len(lines))

        # ---- 6b. X-Forwarded-For spoofing cannot bypass the cap -----------
        # The hosting proxy appends the real client IP as the last XFF hop; leading hops are client-controlled.
        xff_statuses = []
        for lead in ("203.0.113.10", "203.0.113.11"):
            st, _, _ = http_json(base + "/api/evaluate", "POST", {"fixture": "case_02_ambiguous_hold"},
                                 headers={"X-Forwarded-For": lead + ", 198.51.100.77"})
            xff_statuses.append(st)
        st, _, body = http_json(base + "/api/evaluate", "POST", {"fixture": "case_02_ambiguous_hold"},
                                headers={"X-Forwarded-For": "203.0.113.99, 198.51.100.77"})
        xff_spoof = (st, json.loads(body).get("reason"))
        xff_statuses.append(st)
        st, _, _ = http_json(base + "/api/evaluate", "POST", {"fixture": "case_02_ambiguous_hold"},
                             headers={"X-Forwarded-For": "203.0.113.99, 198.51.100.78"})
        xff_statuses.append(st)
        check("XFF spoofing with a new leading hop still hits the per-IP cap (last hop trusted)",
              xff_statuses == [200, 200, 429, 200] and xff_spoof[1] == "ip_cap",
              (xff_statuses, xff_spoof))

        # ---- 7. static pages, headers, images, traversal -------------------
        st, hdrs, body = http_json(base + "/")
        html = body.decode("utf-8")
        check("GET / serves the hosted desk page",
              st == 200 and "ProofGate - Live Decision Desk" in html and "Run live evaluation" in html)
        check("hosted page sends a restrictive CSP and nosniff",
              "default-src 'none'" in hdrs.get("Content-Security-Policy", "")
              and hdrs.get("X-Content-Type-Options") == "nosniff" and hdrs.get("Cache-Control") == "no-store")
        st, _, body = http_json(base + "/verifier")
        check("GET /verifier serves the offline receipt verifier",
              st == 200 and "ProofGate - Offline Receipt Verifier" in body.decode("utf-8"))

        img_url = "/fixtures/images/case_04_receipt_tampered_injection.png"
        st, hdrs, body = http_json(base + img_url)
        digest = hashlib.sha256(body).hexdigest()
        check("receipt image is served byte-identical (forged case_04 PNG)",
              st == 200 and hdrs.get("Content-Type") == "image/png" and digest == "57b54734ee61f84f5048cb2cb684f31555a406aa52d1cf4eecd1fb82408e8e5e", digest)
        st, _, _ = http_json(base + "/fixtures/images/..%2Fpolicy_pack.json")
        check("path traversal under /fixtures/images is rejected", st == 404, st)

        # ---- 8. secrets never reach the page or responses ------------------
        blob = json.dumps(state)
        check("API responses never echo a key value", "GEMINI_API_KEY=" not in blob and "AIza" not in blob)

        # ---- 9. browser drive (Playwright Chromium) ------------------------
        browser_skip_reason = None
        try:
            from playwright.sync_api import sync_playwright
        except Exception as exc:  # noqa: BLE001
            sync_playwright = None
            browser_skip_reason = "playwright import failed: " + str(exc)[:160]
        if sync_playwright is None:
            print("SKIP  browser pass unavailable on this host: " + str(browser_skip_reason))
            results.append({"check": "browser pass (Playwright Chromium)", "ok": True, "skipped": True,
                            "detail": "skipped: " + str(browser_skip_reason)})
        else:
            with sync_playwright() as p:
                try:
                    browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
                except Exception as exc:  # noqa: BLE001 - e.g. missing system libraries on this host
                    browser = None
                    browser_skip_reason = str(exc).splitlines()[0][:200]
                    print("SKIP  browser pass unavailable on this host: " + str(browser_skip_reason))
                    results.append({"check": "browser pass (Playwright Chromium)", "ok": True, "skipped": True,
                                    "detail": "skipped: " + str(browser_skip_reason)})
                if browser is not None:
                    context = browser.new_context(viewport={"width": 1280, "height": 1000}, device_scale_factor=2)
                    page = context.new_page()
                    console_errors, page_errors, requests = [], [], []
                    page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
                    page.on("pageerror", lambda e: page_errors.append(str(e)))
                    page.on("request", lambda r: requests.append(r.url))
                    page.goto(base + "/", wait_until="networkidle")
                    page.wait_for_selector(".runbtn")
                    check("browser: page boots and renders 5 case cards", page.locator(".runbtn").count() == 5, page.locator(".runbtn").count())

                    page.click('button[data-fixture="case_01_clean_allow"]')
                    page.wait_for_selector(".outcome-badge", timeout=20000)
                    outcome = page.inner_text(".outcome-badge").strip()
                    check("browser: case_01 click renders ALLOW", outcome == "ALLOW", outcome)
                    page.screenshot(path=str(OUT / "07_hosted_desk_allow.png"), full_page=True)

                    page.click('button[data-fixture="case_04_adversarial_injection"]')
                    page.wait_for_function("document.querySelector('.outcome-badge') && document.querySelector('.outcome-badge').innerText.indexOf('DENY') >= 0", timeout=20000)
                    outcome2 = page.inner_text(".outcome-badge").strip()
                    checks_text = page.inner_text("#resultCard")
                    check("browser: case_04 click renders DENY with the hard-rule line",
                          outcome2 == "DENY" and "AMOUNT_EXCEEDS_PAID" in checks_text, outcome2)
                    page.screenshot(path=str(OUT / "08_hosted_desk_deny.png"), full_page=True)

                    page.click("#verifyBtn")
                    page.wait_for_function("document.querySelector('#verifyBody .badge') && document.querySelector('#verifyBody .badge').innerText.trim() === 'VALID'", timeout=10000)
                    check("browser: Verify chain now shows VALID", True)

                    ext = [u for u in requests if not u.startswith(base) and not u.startswith("data:")]
                    check("browser: zero external network requests", ext == [], ext[:3])
                    check("browser: zero console or page errors", console_errors == [] and page_errors == [],
                          console_errors[:2] + page_errors[:2])
                    browser.close()
    finally:
        srv.shutdown()
        srv.server_close()
        try:
            TMP_RECEIPTS.unlink()
            TMP_RECEIPTS.parent.rmdir()
        except OSError:
            pass

    passed = sum(1 for r in results if r["ok"])
    report = {"generated_at": "2027-01-01", "mode": "mock-harness-only (PROOFGATE_ALLOW_MOCK=1, no API key)",
              "passed": passed, "total": len(results), "results": results}
    (OUT / "hosted_app_verification.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\n{passed}/{len(results)} checks passed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
