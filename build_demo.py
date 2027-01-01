#!/usr/bin/env python3
"""Rebuild the ProofGate demo chain, write tampered example files, and embed the demo chain in demo_ui/index.html.

Usage (from the proofgate directory):
    python3 build_demo.py

Outputs
-------
- receipts/receipt.jsonl                      6-record demo chain (mock-local-test mode)
- receipts/tampered_examples/*.jsonl          5 deliberately tampered copies (for manual verification)
- demo_ui/index.html                          demo chain + policy digest + policy params embedded between markers
"""

from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import engine  # noqa: E402
import verify_receipt  # noqa: E402

RECEIPTS = BASE / "receipts" / "receipt.jsonl"
TAMPER_DIR = BASE / "receipts" / "tampered_examples"
UI_PATH = BASE / "demo_ui" / "index.html"
BEGIN = "/*__DEMO_RECEIPTS_BEGIN__*/"
END = "/*__DEMO_RECEIPTS_END__*/"


def _line(rec: dict) -> str:
    return json.dumps(rec, ensure_ascii=False, separators=(",", ":"))


def _rehash_from(records: list, start: int) -> None:
    prev = records[start - 1]["hash"] if start > 0 else engine.GENESIS_PREV_HASH
    for i in range(start, len(records)):
        records[i]["prev_hash"] = prev
        records[i]["hash"] = engine.compute_record_hash(records[i])
        prev = records[i]["hash"]


def build_tampered_examples(text: str, out_dir: Path) -> dict:
    """Derive deliberately tampered copies of the demo chain; each must verify as TAMPERED."""
    out_dir.mkdir(parents=True, exist_ok=True)
    base = [json.loads(line) for line in text.splitlines() if line.strip()]
    examples = {}

    def write(name, records):
        path = out_dir / name
        path.write_text("\n".join(_line(r) for r in records) + "\n", encoding="utf-8")
        examples[name] = path

    records = copy.deepcopy(base)
    records[0]["request"]["amount"] = "84.01"
    write("01_amount_digit_flip.jsonl", records)

    records = copy.deepcopy(base)
    records[0]["decision"]["questions"][0]["support"] = 0.98
    write("02_support_digit_flip.jsonl", records)

    records = copy.deepcopy(base)
    records[3]["decision"]["outcome"] = "ALLOW"
    records[3]["decision"]["deny_reasons"] = []
    _rehash_from(records, 3)
    write("03_forged_outcome_rehashed.jsonl", records)

    records = copy.deepcopy(base)
    del records[2]
    write("04_deleted_record.jsonl", records)

    records = copy.deepcopy(base)
    records[1], records[2] = records[2], records[1]
    write("05_swapped_records.jsonl", records)

    records = copy.deepcopy(base)
    records[5]["replay"]["of_hash"] = "f" * 64
    _rehash_from(records, 5)
    write("06_dangling_replay_link.jsonl", records)

    # Every example must be flagged TAMPERED by the CLI verifier logic.
    for name, path in examples.items():
        report = verify_receipt.verify_file(path)
        if report["verdict"] != "TAMPERED":
            raise SystemExit(f"tampered example {name} was not detected: {report['verdict']}")
    return examples


def embed_demo_ui(html_path: Path, text: str, policy: dict) -> None:
    html = html_path.read_text(encoding="utf-8")
    if BEGIN not in html or END not in html:
        raise SystemExit("demo_ui/index.html is missing the demo embedding markers")
    payload = {
        "built_for": "2027-01-01",
        "note": "Embedded demo receipt.jsonl (mock-local-test mode, synthetic fixtures). Rebuild with: python3 build_demo.py",
        "policy_id": policy["policy_id"],
        "policy_version": policy["version"],
        "policy_digest": engine.policy_digest(policy),
        "allow_threshold": policy["decision_rules"]["allow_threshold"],
        "model": policy["model"],
        "policy_params": engine.policy_binding_params(policy),
        "jsonl": text,
    }
    blob = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    start = html.index(BEGIN) + len(BEGIN)
    end = html.index(END)
    html_path.write_text(html[:start] + "const PROOFGATE_DEMO = " + blob + ";" + html[end:], encoding="utf-8")


def main() -> int:
    policy = engine.load_policy_pack(BASE / "policy_pack.json")
    signing_key = os.environ.get(engine.SIGNING_KEY_ENV) or None
    results = engine.run_demo(receipts_path=RECEIPTS, policy_path=BASE / "policy_pack.json", signing_key=signing_key)
    text = RECEIPTS.read_text(encoding="utf-8")

    report = verify_receipt.verify_text(text, signing_key=signing_key, policy=policy)
    if report["verdict"] != "VALID":
        raise SystemExit(f"demo chain failed verification: {report['issues']}")

    examples = build_tampered_examples(text, TAMPER_DIR)
    embed_demo_ui(UI_PATH, text, policy)

    print(f"demo receipts : {RECEIPTS}  ({len(results)} records, head {report['head']})")
    print(f"verification  : {report['verdict']}  signature={report['signature_status']}  policy={policy['policy_id']} v{policy['version']} sha256={engine.policy_digest(policy)}")
    for r in results:
        rec = r["record"]
        replay = f"  replay_of seq {r['replay']['of_seq']}  drift={r['replay']['material_drift']}" if r.get("replay") else ""
        print(f"  seq {rec['seq']}  {r['decision']['outcome']:<5} {r['bundle_id']:<36} weighted={r['decision']['weighted_support']}{replay}")
    print(f"tampered files: {len(examples)} in {TAMPER_DIR}")
    print(f"embedded into : {UI_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
