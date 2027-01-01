#!/usr/bin/env python3
"""ProofGate hosted desk: a small stdlib HTTP server around engine.py.

Routes
------
GET  /                     hosted desk page (pick a synthetic case, run a live Gemini decision)
GET  /verifier             the standalone offline receipt verifier (demo_ui/index.html)
GET  /healthz              {"ok": true, ...} for host health checks
GET  /api/state            service status, policy digest, fixtures, hosted chain summary
POST /api/evaluate         {"fixture": "<case id>"} -> one live Decisions API call, gate, receipt
GET  /api/verify           verify the hosted live receipt chain with verify_receipt.py
GET  /api/receipts.jsonl   download the hosted live receipt chain (JSONL)
GET  /fixtures/images/<f>  the synthetic receipt images referenced by the fixtures

Design rules
------------
* Python standard library only (same as engine.py / verify_receipt.py).
* The Gemini API key is read from the GEMINI_API_KEY environment variable by
  engine.GeminiDecisionClient and is never logged, stored, or sent to the page.
* Only the five bundled synthetic fixtures can be evaluated. There is no upload
  path and no arbitrary prompt surface.
* Per-IP and daily request caps keep the free-tier quota safe on a public URL.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

BASE = Path(__file__).resolve().parent
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import engine  # noqa: E402
import verify_receipt  # noqa: E402

HOSTED_UI = BASE / "hosted_ui" / "index.html"
DEMO_VERIFIER = BASE / "demo_ui" / "index.html"
POLICY_PATH = BASE / "policy_pack.json"
FIXTURES_DIR = BASE / "fixtures"
IMAGES_DIR = FIXTURES_DIR / "images"
MOCK_DIR = FIXTURES_DIR / "mock_answers"

DEFAULT_HOSTED_RECEIPTS = "/tmp/proofgate_hosted_receipts.jsonl"
FIXTURE_ORDER = [
    "case_01_clean_allow",
    "case_02_ambiguous_hold",
    "case_03_policy_violation_deny",
    "case_04_adversarial_injection",
    "case_05_hold_resolved_after_receipt",
]

MAX_BODY_BYTES = 4096
MAX_PER_IP_PER_HOUR = int(os.environ.get("PROOFGATE_MAX_PER_IP_HOUR", "20"))
MAX_GLOBAL_PER_DAY = int(os.environ.get("PROOFGATE_MAX_PER_DAY", "500"))

EVAL_LOCK = threading.Lock()
RATE_LOCK = threading.Lock()
_IP_HISTORY: dict[str, list[float]] = {}
_DAY_STATE = {"day": None, "count": 0}

CSP = (
    "default-src 'none'; "
    "script-src 'unsafe-inline'; "
    "style-src 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

STATIC_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".png": "image/png",
}


def receipts_path() -> Path:
    return Path(os.environ.get("PROOFGATE_HOSTED_RECEIPTS") or DEFAULT_HOSTED_RECEIPTS)


def mock_allowed() -> bool:
    """PROOFGATE_ALLOW_MOCK=1 is for the local test harness only; never set it on a host."""
    return os.environ.get("PROOFGATE_ALLOW_MOCK") == "1"


def api_key_configured() -> bool:
    return bool(os.environ.get(engine.API_KEY_ENV, "").strip())


def signing_key():
    value = os.environ.get(engine.SIGNING_KEY_ENV)
    return value if value else None


def load_policy() -> dict:
    return engine.load_policy_pack(str(POLICY_PATH))


def fixture_summary(fixture_id: str) -> dict:
    bundle = engine.load_fixture(str(FIXTURES_DIR / f"{fixture_id}.json"))
    meta = bundle.get("_fixture") or {}
    req = bundle["request"]
    image_url = None
    for doc in bundle["documents"]:
        att = doc.get("attachment")
        if att and att.get("type") == "image":
            name = Path(att["path"]).name
            image_url = "/fixtures/images/" + name
            break
    return {
        "id": fixture_id,
        "title": bundle.get("title") or meta.get("title") or fixture_id,
        "order_id": req["order_id"],
        "amount": req["amount"],
        "currency": req["currency"],
        "reason_code": req["reason_code"],
        "requested_on": req["requested_on"],
        "receipt_image_url": image_url,
    }


def chain_summary() -> dict:
    path = receipts_path()
    if not path.exists():
        return {"records": 0, "head": None}
    try:
        lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        head = json.loads(lines[-1]).get("hash") if lines else None
        return {"records": len(lines), "head": head}
    except (OSError, json.JSONDecodeError):
        return {"records": 0, "head": None}


def day_key() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def check_rate(client_ip: str) -> tuple[bool, str]:
    now = time.time()
    with RATE_LOCK:
        day = day_key()
        if _DAY_STATE["day"] != day:
            _DAY_STATE["day"] = day
            _DAY_STATE["count"] = 0
        if _DAY_STATE["count"] >= MAX_GLOBAL_PER_DAY:
            return False, "daily_cap"
        recent = [t for t in _IP_HISTORY.get(client_ip, []) if now - t < 3600]
        if len(recent) >= MAX_PER_IP_PER_HOUR:
            _IP_HISTORY[client_ip] = recent
            return False, "ip_cap"
        recent.append(now)
        _IP_HISTORY[client_ip] = recent
        _DAY_STATE["count"] += 1
        return True, "ok"


def refund_rate(client_ip: str) -> None:
    """Give a slot back when the API call failed before producing a receipt."""
    with RATE_LOCK:
        recent = _IP_HISTORY.get(client_ip, [])
        if recent:
            recent.pop()
        if _DAY_STATE["day"] == day_key() and _DAY_STATE["count"] > 0:
            _DAY_STATE["count"] -= 1


def evaluate_fixture(fixture_id: str) -> dict:
    policy = load_policy()
    bundle = engine.load_fixture(str(FIXTURES_DIR / f"{fixture_id}.json"))
    if mock_allowed():
        client = engine.GeminiDecisionClient(mock=True, mock_answers_path=str(MOCK_DIR / f"{fixture_id}.json"))
    else:
        client = engine.GeminiDecisionClient.from_env()
    chain = engine.ReceiptChain(receipts_path(), signing_key=signing_key())
    return engine.run_evaluation(bundle, policy, client, chain=chain)


def verify_hosted_chain() -> dict:
    path = receipts_path()
    if not path.exists():
        return {"verdict": "EMPTY", "records": 0, "head": None, "issues": [], "warnings": [], "summaries": []}
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        return {"verdict": "EMPTY", "records": 0, "head": None, "issues": [], "warnings": [], "summaries": []}
    report = verify_receipt.verify_text(
        text, signing_key=signing_key(), policy=load_policy(), expect_head=None, source="hosted live chain",
    )
    return report


def state_payload() -> dict:
    policy = load_policy()
    fixtures = []
    for fid in FIXTURE_ORDER:
        try:
            fixtures.append(fixture_summary(fid))
        except Exception:  # noqa: BLE001 - a broken fixture must not take the page down
            fixtures.append({"id": fid, "title": fid, "order_id": None, "amount": None,
                             "currency": None, "reason_code": None, "requested_on": None,
                             "receipt_image_url": None})
    return {
        "service": "ProofGate hosted desk",
        "model": policy.get("model"),
        "policy": {
            "id": policy["policy_id"],
            "version": policy["version"],
            "sha256": engine.policy_digest(policy),
            "allow_threshold": policy["decision_rules"]["allow_threshold"],
        },
        "live_ready": api_key_configured() and not mock_allowed(),
        "mock": mock_allowed(),
        "fixtures": fixtures,
        "chain": chain_summary(),
        "limits": {"per_ip_per_hour": MAX_PER_IP_PER_HOUR, "per_day": MAX_GLOBAL_PER_DAY},
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "ProofGate"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # -- helpers -----------------------------------------------------------
    def log_message(self, fmt, *args):  # concise access log, path only, never bodies or headers
        sys.stderr.write("[proofgate] %s %s\n" % (self.address_string(), fmt % args))

    def _send(self, status: int, body: bytes, content_type: str, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, obj) -> None:
        self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _file(self, path: Path) -> None:
        if not path.is_file():
            self._json(404, {"error": "not_found"})
            return
        ctype = STATIC_TYPES.get(path.suffix, "application/octet-stream")
        self._send(200, path.read_bytes(), ctype)

    def client_ip(self) -> str:
        forwarded = self.headers.get("X-Forwarded-For", "")
        if forwarded:
            # The hosting proxy appends the real client IP as the last hop; earlier hops are client-controlled.
            parts = [part.strip() for part in forwarded.split(",") if part.strip()]
            if parts:
                return parts[-1]
        return self.client_address[0]

    # -- routes ------------------------------------------------------------
    def do_HEAD(self):  # noqa: N802
        self.do_GET()

    def do_GET(self):  # noqa: N802
        try:
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                self._file(HOSTED_UI)
            elif path in ("/verifier", "/verifier/", "/verifier/index.html"):
                self._file(DEMO_VERIFIER)
            elif path == "/healthz":
                self._json(200, {"ok": True, "live_ready": api_key_configured() and not mock_allowed(),
                                 "model": load_policy().get("model")})
            elif path == "/api/state":
                self._json(200, state_payload())
            elif path == "/api/verify":
                report = verify_hosted_chain()
                self._json(200, report)
            elif path == "/api/receipts.jsonl":
                rp = receipts_path()
                text = rp.read_text(encoding="utf-8") if rp.exists() else ""
                self._send(200, text.encode("utf-8"), "application/x-ndjson; charset=utf-8",
                           {"Content-Disposition": 'attachment; filename="proofgate_live_receipts.jsonl"'})
            elif path.startswith("/fixtures/images/"):
                name = unquote(path[len("/fixtures/images/"):])
                if not re.fullmatch(r"[A-Za-z0-9_]+\.png", name):
                    self._json(404, {"error": "not_found"})
                    return
                if not any(str(IMAGES_DIR / name) == str(p) for p in IMAGES_DIR.glob("*.png")):
                    self._json(404, {"error": "not_found"})
                    return
                self._file(IMAGES_DIR / name)
            elif path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
            else:
                self._json(404, {"error": "not_found"})
        except Exception as exc:  # noqa: BLE001 - never leak a traceback or a key to the client
            sys.stderr.write("[proofgate] GET error: %s\n" % type(exc).__name__)
            self._json(500, {"error": "internal_error"})

    def do_POST(self):  # noqa: N802
        try:
            path = urlparse(self.path).path
            if path != "/api/evaluate":
                self._json(404, {"error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            if length <= 0 or length > MAX_BODY_BYTES:
                self._json(400, {"error": "bad_request_size"})
                return
            ctype = self.headers.get("Content-Type", "")
            if not ctype.lower().startswith("application/json"):
                self._json(415, {"error": "json_required"})
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._json(400, {"error": "invalid_json"})
                return
            if not isinstance(body, dict):
                self._json(400, {"error": "invalid_body"})
                return
            fixture_id = body.get("fixture")
            if fixture_id not in FIXTURE_ORDER:
                self._json(400, {"error": "unknown_fixture", "allowed": FIXTURE_ORDER})
                return

            if not mock_allowed() and not api_key_configured():
                self._json(503, {
                    "error": "api_key_not_configured",
                    "detail": "This deployment has no GEMINI_API_KEY in its environment yet. "
                              "The offline verifier at /verifier works without a key.",
                })
                return

            allowed, reason = check_rate(self.client_ip())
            if not allowed:
                self._json(429, {"error": "rate_limited", "reason": reason,
                                 "detail": "This public demo caps live Gemini calls per visitor and per day."})
                return

            try:
                with EVAL_LOCK:
                    result = evaluate_fixture(fixture_id)
            except engine.MissingAPIKeyError:
                refund_rate(self.client_ip())
                self._json(503, {"error": "api_key_not_configured"})
                return
            except engine.DecisionAPIError as exc:
                refund_rate(self.client_ip())
                status = 429 if exc.status == 429 else 502
                self._json(status, {"error": "gemini_api_error", "upstream_status": exc.status,
                                    "code": exc.code, "detail": str(exc)[:300]})
                return
            except engine.DecisionResponseError as exc:
                refund_rate(self.client_ip())
                self._json(502, {"error": "gemini_response_error", "detail": str(exc)[:300]})
                return
            except engine.ProofGateError as exc:
                refund_rate(self.client_ip())
                self._json(500, {"error": "evaluation_error", "detail": str(exc)[:300]})
                return

            self._json(200, {"result": result, "chain": chain_summary()})
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write("[proofgate] POST error: %s\n" % type(exc).__name__)
            self._json(500, {"error": "internal_error"})


def make_server(host: str, port: int) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server


def main() -> int:
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8080"))
    server = make_server(host, port)
    sys.stderr.write(
        "[proofgate] hosted desk on http://%s:%d (live_ready=%s, model=%s)\n"
        % (host, port, api_key_configured() and not mock_allowed(), load_policy().get("model"))
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
