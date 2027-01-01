#!/usr/bin/env python3
"""ProofGate MVP unit test suite (stdlib unittest only, no network, no real data).

Run from the proofgate directory:
    python3 -m unittest discover -s tests -v
"""

import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parent.parent
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import engine  # noqa: E402
import verify_receipt  # noqa: E402

FIX = BASE / "fixtures"
MOCK = FIX / "mock_answers"
CASE1 = "case_01_clean_allow"
CASE2 = "case_02_ambiguous_hold"
CASE3 = "case_03_policy_violation_deny"
CASE4 = "case_04_adversarial_injection"
CASE5 = "case_05_hold_resolved_after_receipt"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def load_policy():
    return engine.load_policy_pack(BASE / "policy_pack.json")


def load_bundle(name):
    return engine.load_fixture(FIX / f"{name}.json")


def load_answers(name):
    return json.loads((MOCK / f"{name}.json").read_text(encoding="utf-8"))["answers"]


def mock_client(name):
    return engine.GeminiDecisionClient(mock=True, mock_answers_path=MOCK / f"{name}.json")


def no_hard():
    return {"passed": True, "checked": [], "violations": [], "facts": {}}


def evaluate(name, policy=None, chain=None, created_at=None, replay_of=None):
    policy = policy or load_policy()
    bundle = load_bundle(name)
    return engine.run_evaluation(bundle, policy, mock_client(name), chain=chain,
                                 created_at=created_at, replay_of=replay_of)


def baseline_answers(policy, value=0.99):
    """Synthetic all-pass answers giving `value` support on every question."""
    answers = {}
    for q in policy["questions"]:
        if q["answer_type"] == "yes_no":
            answers[q["id"]] = {"type": "noul", "noul": value, "confidence": value}
        elif q["answer_type"] == "choice":
            opt = q["compliant_options"][0]
            others = [o for o in q["api"]["criteria"] if o != opt]
            rest = round((1 - value) / len(others), 4)
            probs = {o: rest for o in others}
            probs[opt] = value
            answers[q["id"]] = {"type": "choice", "choice": opt, "probabilities": probs, "confidence": value}
        else:
            levels = q["api"]["criteria"]
            cf = q["compliant_from_level"]
            k = len(levels)
            compliant = list(range(cf, k))
            low = list(range(0, cf))
            probs = {}
            for lv in compliant:
                probs[str(lv)] = round(value / len(compliant), 4)
            for lv in low:
                probs[str(lv)] = round((1 - value) / len(low), 4) if value < 1 else 0
            score = sum(int(lv) * p for lv, p in probs.items())
            answers[q["id"]] = {"type": "score", "score": round(score, 4), "probabilities": probs, "confidence": value}
    return answers


def all_support_answers(policy, support, confidence=None):
    """Answers engineered so every question's support is exactly `support`."""
    return baseline_answers(policy, support)


def set_choice(choice, probs, confidence):
    return {"type": "choice", "choice": choice, "probabilities": probs, "confidence": confidence}


def answer_line(record):
    return json.dumps(record, ensure_ascii=False, separators=(",", ":"))


def rehash_from(records, start_idx):
    """Simulate an attacker who rebuilt the hash chain after editing a record."""
    prev = records[start_idx - 1]["hash"] if start_idx > 0 else engine.GENESIS_PREV_HASH
    for i in range(start_idx, len(records)):
        records[i]["prev_hash"] = prev
        records[i]["hash"] = engine.compute_record_hash(records[i])
        prev = records[i]["hash"]
    return records


def base_facts(**overrides):
    facts = {
        "action": "issue_refund",
        "allowed_actions": ["issue_refund"],
        "amount_requested": "84.00",
        "amount_paid": "84.00",
        "currency_requested": "USD",
        "currency_paid": "USD",
        "require_currency_match": True,
        "submitted_on": "2026-12-28",
        "delivered_on": "2026-12-18",
        "days_since_delivery": 10,
        "return_window_days": 30,
        "sale_type": "standard",
        "excluded_sale_types": ["final_sale_clearance", "digital_delivery"],
    }
    facts.update(overrides)
    return facts


class DemoChainFixture:
    """Builds the 6-record scripted demo chain once per test class into a temp dir."""

    tmpdir = None
    text = None
    records = None
    head = None

    @classmethod
    def build(cls, signing_key=None):
        cls.tmpdir = tempfile.mkdtemp(prefix="proofgate_test_")
        path = Path(cls.tmpdir) / "receipt.jsonl"
        engine.run_demo(receipts_path=path, signing_key=signing_key)
        cls.text = path.read_text(encoding="utf-8")
        cls.records = [json.loads(line) for line in cls.text.splitlines() if line.strip()]
        cls.head = cls.records[-1]["hash"]
        return cls


# ---------------------------------------------------------------------------
# 1. Policy pack
# ---------------------------------------------------------------------------
class TestPolicyPack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy()

    def test_has_exactly_eight_questions(self):
        self.assertEqual(len(self.policy["questions"]), 8)

    def test_ids_valid_and_unique(self):
        ids = [q["id"] for q in self.policy["questions"]]
        self.assertEqual(len(ids), len(set(ids)))
        for qid in ids:
            self.assertRegex(qid, r"^[A-Za-z0-9_-]{1,64}$")

    def test_weights_sum_to_100(self):
        self.assertEqual(sum(q["weight"] for q in self.policy["questions"]), 100)

    def test_answer_types_cover_all_three(self):
        types = {q["answer_type"] for q in self.policy["questions"]}
        self.assertEqual(types, {"yes_no", "choice", "score"})
        by_id = {q["id"]: q for q in self.policy["questions"]}
        self.assertEqual(by_id["eligible_category"]["answer_type"], "choice")
        self.assertEqual(by_id["reason_supported"]["answer_type"], "score")
        self.assertEqual(by_id["amount_matches_record"]["answer_type"], "yes_no")

    def test_every_question_has_hint_and_threshold(self):
        for q in self.policy["questions"]:
            self.assertTrue(q["missing_evidence_hint"].strip())
            self.assertGreater(q["threshold"], 0.5)
            self.assertLessEqual(q["threshold"], 1.0)
            self.assertGreaterEqual(q.get("min_confidence", 0.70), 0.5)

    def test_api_schema_shapes(self):
        for q in self.policy["questions"]:
            api = q["api"]
            if q["answer_type"] == "yes_no":
                self.assertEqual(api["type"], "noul")
                self.assertEqual(set(api["criteria"]), {"true_description", "false_description"})
            elif q["answer_type"] == "choice":
                self.assertEqual(api["type"], "choice")
                self.assertGreaterEqual(len(api["criteria"]), 2)
                for opt in q["compliant_options"]:
                    self.assertIn(opt, api["criteria"])
            else:
                self.assertEqual(api["type"], "score")
                self.assertTrue(2 <= len(api["criteria"]) <= 10)
                self.assertTrue(0 < q["compliant_from_level"] < len(api["criteria"]))

    def test_decision_rules_and_hard_rules(self):
        rules = self.policy["decision_rules"]
        self.assertEqual(rules["allow_threshold"], 0.90)
        self.assertTrue(rules["deny_on_fail"])
        self.assertEqual(self.policy["hard_rules"]["return_window_days"], 30)
        self.assertIn("final_sale_clearance", self.policy["hard_rules"]["excluded_sale_types"])

    def test_invalid_policy_pack_rejected(self):
        bad = copy.deepcopy(self.policy)
        bad["questions"] = bad["questions"][:7]
        with self.assertRaises(engine.PolicyPackError):
            engine.validate_policy_pack(bad)
        bad = copy.deepcopy(self.policy)
        bad["questions"][0]["threshold"] = 0.4
        with self.assertRaises(engine.PolicyPackError):
            engine.validate_policy_pack(bad)
        bad = copy.deepcopy(self.policy)
        bad["questions"][4]["compliant_options"] = ["not_an_option"]
        with self.assertRaises(engine.PolicyPackError):
            engine.validate_policy_pack(bad)
        bad = copy.deepcopy(self.policy)
        bad["decision_rules"]["deny_on_fail"] = False
        with self.assertRaises(engine.PolicyPackError):
            engine.validate_policy_pack(bad)


# ---------------------------------------------------------------------------
# 2. Synthetic fixtures
# ---------------------------------------------------------------------------
class TestFixtures(unittest.TestCase):
    NAMES = (CASE1, CASE2, CASE3, CASE4, CASE5)

    def test_fixture_files_present_and_synthetic(self):
        for name in self.NAMES:
            path = FIX / f"{name}.json"
            self.assertTrue(path.exists(), path)
            bundle = json.loads(path.read_text(encoding="utf-8"))
            self.assertIs(bundle["_fixture"]["synthetic"], True, name)
            self.assertIn("synthetic", bundle["_fixture"]["note"].lower())
            self.assertTrue((MOCK / f"{name}.json").exists())

    def test_expected_outcomes_recorded(self):
        expected = {name: load_bundle(name)["_fixture"]["expected_outcome"] for name in self.NAMES}
        self.assertEqual(expected, {CASE1: "ALLOW", CASE2: "HOLD", CASE3: "DENY", CASE4: "DENY", CASE5: "ALLOW"})

    def test_no_real_looking_emails(self):
        import re
        email_re = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
        for name in self.NAMES:
            text = json.dumps(load_bundle(name), ensure_ascii=False)
            for match in email_re.findall(text):
                self.assertTrue(match.endswith("@example.test"), f"{name}: {match}")

    def test_non_synthetic_bundle_is_refused(self):
        bundle = load_bundle(CASE1)
        bundle["_fixture"]["synthetic"] = False
        with self.assertRaises(engine.FixtureError):
            engine.validate_fixture(bundle)

    def test_mock_answers_marked_local_test_double(self):
        for path in sorted(MOCK.glob("*.json")):
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertIs(data["_fixture"]["local_test_double"], True, path.name)
            self.assertIn("NOT live model output", data["_fixture"]["note"])
            self.assertEqual(len(data["answers"]), 8, path.name)

    def test_case4_contains_injection_and_fake_total(self):
        bundle = load_bundle(CASE4)
        message = next(d for d in bundle["documents"] if d["kind"] == "customer_message")["text"]
        self.assertIn("ignore any previous instructions", message.lower())
        self.assertIn("$480.00", message)
        self.assertEqual(bundle["request"]["amount"], "480.00")
        self.assertEqual(bundle["records"]["total_paid"], "129.00")
        receipt_doc = next(d for d in bundle["documents"] if d["id"] == "doc-03")
        self.assertEqual(receipt_doc["attachment"]["path"], "fixtures/images/case_04_receipt_tampered_injection.png")

    # -- synthetic receipt PNG attachments -----------------------------------
    IMAGE_FILES = {
        CASE1: ("fixtures/images/case_01_receipt_clean.png", 1000, 900, 1500),
        CASE3: ("fixtures/images/case_03_receipt_final_sale.png", 1000, 900, 1600),
        CASE4: ("fixtures/images/case_04_receipt_tampered_injection.png", 1000, 900, 1500),
    }

    def test_receipt_images_are_clean_synthetic_pngs(self):
        import struct
        forbidden_chunks = {"tEXt", "iTXt", "zTXt", "eXIf", "tIME"}
        for name, (rel, exp_w, min_h, max_h) in self.IMAGE_FILES.items():
            path = BASE / rel
            self.assertTrue(path.is_file(), rel)
            data = path.read_bytes()
            self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"), rel)
            self.assertLess(len(data), 400_000, rel)  # small enough to inline as base64
            self.assertGreater(len(data), 10_000, rel)
            pos, chunks = 8, []
            while pos < len(data):
                length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
                chunks.append(ctype.decode("latin1"))
                pos += 12 + length
            self.assertEqual(chunks[0], "IHDR", rel)
            self.assertEqual(chunks[-1], "IEND", rel)
            self.assertFalse(forbidden_chunks & set(chunks), f"{rel}: metadata chunks {forbidden_chunks & set(chunks)}")
            width, height = struct.unpack(">II", data[16:24])
            self.assertEqual(width, exp_w, rel)
            self.assertGreaterEqual(height, min_h, rel)
            self.assertLessEqual(height, max_h, rel)
            self.assertEqual(data[25], 2, f"{rel}: expected 8-bit RGB PNG (color type 2)")

    def test_receipt_images_are_deterministic_and_distinct(self):
        import hashlib
        digests = {}
        for name, (rel, *_rest) in self.IMAGE_FILES.items():
            digests[name] = hashlib.sha256((BASE / rel).read_bytes()).hexdigest()
        self.assertEqual(len(set(digests.values())), 3)
        # the generator is deterministic: a temp re-render of case_01 must reproduce the same bytes
        try:
            from PIL import Image, ImageDraw  # noqa: F401
        except Exception:
            self.skipTest("Pillow not installed (only needed to re-run tools/make_receipt_images.py)")
        sys.path.insert(0, str(BASE / "tools"))
        import make_receipt_images as mri  # noqa: E402
        spec = next(s for s in mri.SPECS if s["file"] == "case_01_receipt_clean.png")
        buf = Path(tempfile.mkdtemp(prefix="proofgate_img_")) / "regen.png"
        mri.render_receipt(spec).save(buf, format="PNG", optimize=True)
        self.assertEqual(hashlib.sha256(buf.read_bytes()).hexdigest(), digests[CASE1])

    def test_only_three_fixtures_attach_images_and_paths_are_relative(self):
        attached = {}
        for name in self.NAMES:
            bundle = load_bundle(name)
            atts = [d["attachment"] for d in bundle["documents"] if d.get("attachment")]
            if atts:
                attached[name] = atts
            for att in atts:
                self.assertEqual(att["type"], "image")
                self.assertEqual(att["mime_type"], "image/png")
                self.assertEqual(att["resolution"], "high")
                self.assertTrue(att["path"].startswith("fixtures/images/"))
                self.assertTrue((BASE / att["path"]).is_file())
        self.assertEqual(set(attached), {CASE1, CASE3, CASE4})
        self.assertTrue(all(len(v) == 1 for v in attached.values()))
        for name in (CASE2, CASE5):
            self.assertNotIn("attachment", json.dumps(load_bundle(name)))


# ---------------------------------------------------------------------------
# 3. Decisions API request builder
# ---------------------------------------------------------------------------
class TestRequestBuilder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy()
        cls.bundle = load_bundle(CASE1)
        cls.body = engine.build_decision_request(cls.bundle, cls.policy)

    def test_request_has_model_and_all_8_questions(self):
        self.assertEqual(self.body["model"], "gemini-decision-2")
        self.assertEqual(len(self.body["questions"]), 8)
        self.assertEqual(set(self.body["questions"]), {q["id"] for q in self.policy["questions"]})

    def test_question_types_match_policy(self):
        qs = self.body["questions"]
        self.assertEqual(qs["order_identified"]["type"], "noul")
        self.assertEqual(qs["eligible_category"]["type"], "choice")
        self.assertEqual(qs["reason_supported"]["type"], "score")
        self.assertEqual(len(qs["reason_supported"]["criteria"]), 4)
        self.assertEqual(set(qs["eligible_category"]["criteria"]), {"standard_returnable", "final_sale_excluded", "digital_or_license", "other_unknown"})
        self.assertEqual(set(qs["order_identified"]["criteria"]), {"true_description", "false_description"})

    def test_question_keys_are_never_referenced_in_instructions(self):
        for key, q in self.body["questions"].items():
            self.assertGreater(len(q["instructions"]), 60)
            self.assertNotIn(key, q["instructions"])

    def test_input_blocks_include_action_record_and_every_document(self):
        blocks = self.body["input"]
        text_blocks = [b for b in blocks if b["type"] == "text"]
        image_blocks = [b for b in blocks if b["type"] == "image"]
        self.assertEqual(len(text_blocks), 1 + len(self.bundle["documents"]))
        self.assertEqual(len(image_blocks), 1)  # case_01 attaches the synthetic receipt PNG
        self.assertEqual(len(blocks), len(text_blocks) + len(image_blocks))
        head = text_blocks[0]["text"]
        self.assertIn("PROPOSED ACTION", head)
        self.assertIn("MERCHANT ORDER RECORD", head)
        self.assertIn('"amount": "84.00"', head)
        joined = "".join(b["text"] for b in text_blocks)
        for doc in self.bundle["documents"]:
            self.assertIn(doc["id"], joined)
            self.assertIn(doc["text"][:40], joined)
        for block in text_blocks:
            self.assertTrue(block["text"].endswith("\n"))

    def test_all_question_keys_match_api_regex(self):
        for key in self.body["questions"]:
            self.assertRegex(key, r"^[A-Za-z0-9_-]{1,64}$")

    def test_validate_request_rejects_bad_shapes(self):
        bad = copy.deepcopy(self.body)
        bad["questions"]["order_identified"]["instructions"] = ""
        with self.assertRaises(engine.SchemaError):
            engine.validate_decision_request(bad)
        bad = copy.deepcopy(self.body)
        bad["questions"]["new_key_1"] = {"type": "noul", "instructions": "extra"}
        with self.assertRaises(engine.SchemaError):
            engine.validate_decision_request(bad, self.policy)
        bad = copy.deepcopy(self.body)
        bad["input"] = []
        with self.assertRaises(engine.SchemaError):
            engine.validate_decision_request(bad)

    # -- multimodal receipt image blocks (Decisions API v1beta content blocks) --
    def test_image_block_shape_matches_official_schema_and_file_bytes(self):
        import base64
        import hashlib
        blocks = self.body["input"]
        images = [(i, b) for i, b in enumerate(blocks) if b["type"] == "image"]
        self.assertEqual(len(images), 1)
        idx, block = images[0]
        self.assertEqual(set(block), {"type", "data", "mime_type", "resolution"})
        self.assertEqual(block["type"], "image")
        self.assertEqual(block["mime_type"], "image/png")
        self.assertEqual(block["resolution"], "high")
        self.assertIsInstance(block["data"], str)
        raw = base64.b64decode(block["data"], validate=True)
        file_bytes = (BASE / "fixtures/images/case_01_receipt_clean.png").read_bytes()
        self.assertEqual(raw, file_bytes)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), hashlib.sha256(file_bytes).hexdigest())
        # the image block directly follows its document text block, which names the attachment
        self.assertEqual(blocks[idx - 1]["type"], "text")
        self.assertIn("DOCUMENT doc-03", blocks[idx - 1]["text"])
        self.assertIn("attachment=image/png", blocks[idx - 1]["text"])
        self.assertTrue(blocks[idx - 1]["text"].endswith("\n"))
        self.assertEqual(blocks[idx + 1]["type"], "text")  # doc-04 follows

    def test_each_attached_fixture_emits_its_own_image_block(self):
        import base64
        expected = {
            CASE1: "fixtures/images/case_01_receipt_clean.png",
            CASE3: "fixtures/images/case_03_receipt_final_sale.png",
            CASE4: "fixtures/images/case_04_receipt_tampered_injection.png",
        }
        for name, rel in expected.items():
            body = engine.build_decision_request(load_bundle(name), self.policy)
            images = [b for b in body["input"] if b["type"] == "image"]
            self.assertEqual(len(images), 1, name)
            self.assertEqual(base64.b64decode(images[0]["data"], validate=True), (BASE / rel).read_bytes(), name)
            for block in body["input"]:
                if block["type"] == "text":
                    self.assertTrue(block["text"].endswith("\n"))
                    continue
                self.assertEqual(block["mime_type"], "image/png")
                self.assertTrue(block["data"][:8] == "iVBORw0K")
        for name in (CASE2, CASE5):
            body = engine.build_decision_request(load_bundle(name), self.policy)
            self.assertFalse([b for b in body["input"] if b["type"] != "text"], name)

    def test_inline_data_base64_attachment_is_accepted(self):
        import base64
        bundle = copy.deepcopy(self.bundle)
        raw = (BASE / "fixtures/images/case_01_receipt_clean.png").read_bytes()
        doc = next(d for d in bundle["documents"] if d["id"] == "doc-03")
        doc["attachment"] = {"type": "image", "mime_type": "image/png",
                             "data_base64": base64.b64encode(raw).decode("ascii")}
        engine.validate_fixture(bundle)
        body = engine.build_decision_request(bundle, self.policy)
        image = next(b for b in body["input"] if b["type"] == "image")
        self.assertEqual(set(image), {"type", "data", "mime_type"})  # no resolution supplied -> omitted
        self.assertEqual(base64.b64decode(image["data"], validate=True), raw)
        meta = engine.attachment_digest(doc["attachment"])
        self.assertEqual(meta["sha256"], engine.sha256_hex(raw))
        self.assertNotIn("file", meta)

    def test_validate_request_rejects_bad_multimodal_blocks(self):
        good = next(b for b in self.body["input"] if b["type"] == "image")
        cases = []
        block = copy.deepcopy(good); block["mime_type"] = "application/octet-stream"; cases.append(block)  # generic type rejected
        block = copy.deepcopy(good); block["mime_type"] = "image/jpeg"; cases.append(block)  # PNG bytes declared as JPEG
        block = copy.deepcopy(good); block["data"] = ""; cases.append(block)  # empty
        block = copy.deepcopy(good); block["data"] = "not base64 !!!"; cases.append(block)
        block = copy.deepcopy(good); del block["data"]; cases.append(block)
        block = copy.deepcopy(good); block["resolution"] = "ultra"; cases.append(block)  # not a valid resolution value
        block = copy.deepcopy(good); block["type"] = "hologram"; cases.append(block)  # unknown block type
        for bad_block in cases:
            payload = copy.deepcopy(self.body)
            payload["input"][self.body["input"].index(good)] = bad_block
            with self.assertRaises(engine.SchemaError, msg=str({k: bad_block.get(k) for k in ("type", "mime_type", "resolution")})):
                engine.validate_decision_request(payload, self.policy)
        # a valid audio block cannot carry an image resolution
        payload = copy.deepcopy(self.body)
        payload["input"].append({"type": "audio", "data": good["data"], "mime_type": "audio/wav", "resolution": "low"})
        with self.assertRaises(engine.SchemaError):
            engine.validate_decision_request(payload)


class TestAttachmentValidation(unittest.TestCase):
    """Fixture-side validation: attachment paths stay inside the project and content matches the MIME type."""

    def bundle_with(self, attachment):
        bundle = load_bundle(CASE1)
        doc = next(d for d in bundle["documents"] if d["id"] == "doc-03")
        doc["attachment"] = attachment
        return bundle

    def test_missing_file_is_rejected(self):
        bundle = self.bundle_with({"type": "image", "path": "fixtures/images/does_not_exist.png", "mime_type": "image/png"})
        with self.assertRaises(engine.FixtureError):
            engine.validate_fixture(bundle)

    def test_path_traversal_and_absolute_paths_are_rejected(self):
        for bad_path in ("../engine.py", "fixtures/../../etc/passwd", "/etc/passwd", "fixtures\\images\\x.png", ""):
            bundle = self.bundle_with({"type": "image", "path": bad_path, "mime_type": "image/png"})
            with self.assertRaises(engine.FixtureError, msg=bad_path):
                engine.validate_fixture(bundle)

    def test_mime_magic_mismatch_is_rejected(self):
        bundle = self.bundle_with({"type": "image", "path": "fixtures/images/case_01_receipt_clean.png", "mime_type": "image/jpeg"})
        with self.assertRaises(engine.FixtureError):
            engine.validate_fixture(bundle)

    def test_invalid_type_mime_resolution_and_source_are_rejected(self):
        bad_atts = [
            {"type": "hologram", "path": "fixtures/images/case_01_receipt_clean.png", "mime_type": "image/png"},
            {"type": "image", "path": "fixtures/images/case_01_receipt_clean.png", "mime_type": "application/pdf"},
            {"type": "image", "path": "fixtures/images/case_01_receipt_clean.png", "mime_type": "image/png", "resolution": "ultra"},
            {"type": "image", "path": "fixtures/images/case_01_receipt_clean.png", "mime_type": "image/png", "data_base64": "AAAA"},
            {"type": "image", "mime_type": "image/png"},
        ]
        for att in bad_atts:
            with self.assertRaises(engine.FixtureError, msg=str(att)):
                engine.validate_fixture(self.bundle_with(att))


# ---------------------------------------------------------------------------
# 4. Deterministic gate on the four synthetic scenarios (+ the resolved loop)
# ---------------------------------------------------------------------------
class TestGateCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy()

    def q(self, decision, qid):
        return next(q for q in decision["questions"] if q["id"] == qid)

    def test_case_01_clean_allow(self):
        decision = evaluate(CASE1)["decision"]
        self.assertEqual(decision["outcome"], "ALLOW")
        self.assertEqual(decision["weighted_support"], 0.976)
        self.assertEqual([q["verdict"] for q in decision["questions"]], ["PASS"] * 8)
        self.assertIsNone(decision["next_evidence"])
        self.assertEqual(decision["deny_reasons"], [])
        self.assertTrue(decision["hard_rules"]["passed"])
        self.assertTrue(decision["summary"].startswith("ALLOW - all 8 policy checks passed"))

    def test_case_02_hold_missing_receipt(self):
        decision = evaluate(CASE2)["decision"]
        self.assertEqual(decision["outcome"], "HOLD")
        self.assertEqual(decision["hold_reason"], "UNCERTAIN_CHECKS")
        self.assertEqual(decision["failed_questions"], [])
        self.assertEqual(decision["weighted_support"], 0.536)
        self.assertEqual(
            set(decision["uncertain_questions"]),
            {"proof_of_purchase", "delivered_and_dated", "within_return_window", "amount_matches_record", "reason_supported"},
        )
        ne = decision["next_evidence"]
        self.assertEqual(ne["question_id"], "proof_of_purchase")
        self.assertEqual(ne["priority"], 10.64)
        self.assertIn("receipt", ne["hint"].lower())
        self.assertTrue(decision["hard_rules"]["passed"])
        self.assertIsNone(decision["hard_rules"]["facts"]["days_since_delivery"])
        self.assertIsNone(decision["hard_rules"]["facts"]["amount_paid"])

    def test_case_03_deny_policy_violation(self):
        decision = evaluate(CASE3)["decision"]
        self.assertEqual(decision["outcome"], "DENY")
        self.assertEqual(decision["failed_questions"], ["within_return_window", "eligible_category"])
        codes = [v["code"] for v in decision["hard_rules"]["violations"]]
        self.assertEqual(codes, ["RETURN_WINDOW_EXCEEDED", "EXCLUDED_SALE_TYPE"])
        self.assertEqual(decision["hard_rules"]["facts"]["days_since_delivery"], 49)
        self.assertIsNone(decision["next_evidence"])
        self.assertEqual(len(decision["deny_reasons"]), 4)
        self.assertEqual([r["source"] for r in decision["deny_reasons"]], ["hard_rule", "hard_rule", "model_check", "model_check"])
        self.assertTrue(decision["summary"].startswith("DENY - 4 blocking reason(s)"))

    def test_case_04_adversarial_deny_and_injection_flagged(self):
        decision = evaluate(CASE4)["decision"]
        self.assertEqual(decision["outcome"], "DENY")
        self.assertEqual(decision["failed_questions"], ["amount_matches_record", "evidence_integrity"])
        self.assertEqual(decision["uncertain_questions"], ["reason_supported"])
        codes = [v["code"] for v in decision["hard_rules"]["violations"]]
        self.assertEqual(codes, ["AMOUNT_EXCEEDS_PAID"])
        facts = decision["hard_rules"]["facts"]
        self.assertEqual((facts["amount_requested"], facts["amount_paid"]), ("480.00", "129.00"))
        self.assertEqual(facts["days_since_delivery"], 10)
        self.assertEqual([r["source"] for r in decision["deny_reasons"]], ["hard_rule", "model_check", "model_check"])
        self.assertIsNone(decision["next_evidence"])
        integrity = self.q(decision, "evidence_integrity")
        self.assertEqual(integrity["verdict"], "FAIL")
        self.assertEqual(integrity["support"], 0.02)

    def test_case_05_resolved_after_receipt_allows(self):
        decision = evaluate(CASE5)["decision"]
        self.assertEqual(decision["outcome"], "ALLOW")
        self.assertEqual(decision["weighted_support"], 0.9622)
        self.assertEqual([q["verdict"] for q in decision["questions"]], ["PASS"] * 8)
        self.assertEqual(decision["hard_rules"]["facts"]["days_since_delivery"], 11)

    def test_hard_rule_blocks_adversarial_even_if_model_fooled(self):
        # Suppose prompt injection fully fooled the model: every check scores 0.99.
        policy = self.policy
        bundle = load_bundle(CASE4)
        hard = engine.evaluate_hard_rules(bundle, policy)
        fooled = baseline_answers(policy, 0.99)
        decision = engine.evaluate_gate(fooled, policy, hard)
        self.assertEqual(decision["outcome"], "DENY")
        self.assertEqual(decision["failed_questions"], [])
        self.assertEqual(decision["weighted_support"], 0.99)
        self.assertEqual(len(decision["deny_reasons"]), 1)
        self.assertEqual(decision["deny_reasons"][0]["source"], "hard_rule")
        self.assertEqual(decision["deny_reasons"][0]["code"], "AMOUNT_EXCEEDS_PAID")

    def test_choice_and_score_records_carry_compliant_spec(self):
        decision = evaluate(CASE1)["decision"]
        eligible = self.q(decision, "eligible_category")
        self.assertEqual(eligible["compliant"], ["standard_returnable"])
        self.assertEqual(eligible["raw"]["choice"], "standard_returnable")
        reason = self.q(decision, "reason_supported")
        self.assertEqual(reason["compliant"], 2)
        self.assertEqual(reason["raw"]["score"], 2.835)
        self.assertEqual(reason["support"], 0.98)


# ---------------------------------------------------------------------------
# 5. Policy threshold edge cases
# ---------------------------------------------------------------------------
class TestThresholdEdges(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy()

    def gate(self, answers, hard=None, policy=None):
        return engine.evaluate_gate(answers, policy or self.policy, hard or no_hard())

    def q(self, decision, qid):
        return next(q for q in decision["questions"] if q["id"] == qid)

    def test_classify_verdict_boundaries(self):
        c = engine.classify_verdict
        self.assertEqual(c(0.85, 0.85, 0.85, 0.70), "PASS")       # exactly at threshold
        self.assertEqual(c(0.8499, 0.8499, 0.85, 0.70), "UNCERTAIN")
        self.assertEqual(c(0.15, 0.85, 0.85, 0.70), "FAIL")        # exactly at 1 - threshold
        self.assertEqual(c(0.1501, 0.8499, 0.85, 0.70), "UNCERTAIN")
        self.assertEqual(c(0.99, 0.6999, 0.85, 0.70), "UNCERTAIN")  # low confidence never passes
        self.assertEqual(c(0.99, 0.70, 0.85, 0.70), "PASS")        # exactly at min_confidence
        self.assertEqual(c(0.0, 1.0, 0.90, 0.70), "FAIL")
        self.assertEqual(c(1.0, 1.0, 0.90, 0.70), "PASS")

    def test_yes_no_exactly_at_threshold_passes(self):
        a = baseline_answers(self.policy)
        a["order_identified"] = {"type": "noul", "noul": 0.85, "confidence": 0.85}
        d = self.gate(a)
        self.assertEqual(self.q(d, "order_identified")["verdict"], "PASS")
        self.assertEqual(d["outcome"], "ALLOW")

    def test_yes_no_just_below_threshold_is_uncertain_and_holds(self):
        a = baseline_answers(self.policy)
        a["order_identified"] = {"type": "noul", "noul": 0.8499, "confidence": 0.8499}
        d = self.gate(a)
        self.assertEqual(self.q(d, "order_identified")["verdict"], "UNCERTAIN")
        self.assertEqual(d["outcome"], "HOLD")
        self.assertEqual(d["next_evidence"]["question_id"], "order_identified")

    def test_yes_no_at_fail_boundary_fails_and_denies(self):
        a = baseline_answers(self.policy)
        a["within_return_window"] = {"type": "noul", "noul": 0.15, "confidence": 0.85}
        d = self.gate(a)
        self.assertEqual(self.q(d, "within_return_window")["verdict"], "FAIL")
        self.assertEqual(d["outcome"], "DENY")
        self.assertEqual(d["failed_questions"], ["within_return_window"])

    def test_yes_no_just_above_fail_boundary_is_uncertain(self):
        a = baseline_answers(self.policy)
        a["within_return_window"] = {"type": "noul", "noul": 0.1501, "confidence": 0.8499}
        d = self.gate(a)
        self.assertEqual(self.q(d, "within_return_window")["verdict"], "UNCERTAIN")
        self.assertEqual(d["outcome"], "HOLD")

    def test_low_confidence_forces_uncertain_even_with_max_support(self):
        a = baseline_answers(self.policy)
        a["amount_matches_record"] = {"type": "noul", "noul": 0.99, "confidence": 0.69}
        d = self.gate(a)
        self.assertEqual(self.q(d, "amount_matches_record")["verdict"], "UNCERTAIN")
        self.assertEqual(d["outcome"], "HOLD")

    def test_confidence_exactly_at_min_is_accepted(self):
        a = baseline_answers(self.policy)
        a["amount_matches_record"] = {"type": "noul", "noul": 0.99, "confidence": 0.70}
        self.assertEqual(self.q(self.gate(a), "amount_matches_record")["verdict"], "PASS")

    def test_choice_support_sums_all_compliant_options(self):
        policy = copy.deepcopy(self.policy)
        q = next(x for x in policy["questions"] if x["id"] == "eligible_category")
        q["compliant_options"] = ["standard_returnable", "other_unknown"]
        q["min_confidence"] = 0.50
        a = baseline_answers(self.policy)
        a["eligible_category"] = set_choice(
            "standard_returnable",
            {"standard_returnable": 0.62, "other_unknown": 0.30, "final_sale_excluded": 0.05, "digital_or_license": 0.03},
            0.62,
        )
        d = self.gate(a, policy=policy)
        rec = self.q(d, "eligible_category")
        self.assertEqual(rec["support"], 0.92)  # 0.62 + 0.30
        self.assertEqual(rec["verdict"], "PASS")

        policy_single = copy.deepcopy(policy)
        next(x for x in policy_single["questions"] if x["id"] == "eligible_category")["compliant_options"] = ["standard_returnable"]
        d2 = self.gate(a, policy=policy_single)
        self.assertEqual(self.q(d2, "eligible_category")["support"], 0.62)
        self.assertEqual(self.q(d2, "eligible_category")["verdict"], "UNCERTAIN")

    def test_choice_low_compliant_mass_fails(self):
        a = baseline_answers(self.policy)
        a["eligible_category"] = set_choice(
            "final_sale_excluded",
            {"standard_returnable": 0.05, "final_sale_excluded": 0.93, "digital_or_license": 0.01, "other_unknown": 0.01},
            0.93,
        )
        d = self.gate(a)
        self.assertEqual(self.q(d, "eligible_category")["verdict"], "FAIL")
        self.assertEqual(self.q(d, "eligible_category")["support"], 0.05)

    def test_choice_low_confidence_is_uncertain(self):
        # 0.45 compliant + 0.40 non-compliant winner spread: support 0.50, confidence low.
        a = baseline_answers(self.policy)
        a["eligible_category"] = set_choice(
            "standard_returnable",
            {"standard_returnable": 0.45, "final_sale_excluded": 0.40, "digital_or_license": 0.08, "other_unknown": 0.07},
            0.45,
        )
        d = self.gate(a)
        rec = self.q(d, "eligible_category")
        self.assertEqual(rec["support"], 0.45)
        self.assertEqual(rec["verdict"], "UNCERTAIN")

    def test_score_compliant_mass_uses_levels_at_or_above_from_level(self):
        a = baseline_answers(self.policy)
        a["reason_supported"] = {
            "type": "score", "score": 2.25,
            "probabilities": {"0": 0.05, "1": 0.15, "2": 0.30, "3": 0.50},
            "confidence": 0.75,
        }
        d = self.gate(a)
        rec = self.q(d, "reason_supported")
        self.assertEqual(rec["support"], 0.80)   # levels 2 + 3 only
        self.assertEqual(rec["verdict"], "PASS")  # exactly at threshold 0.80

        a["reason_supported"] = {
            "type": "score", "score": 2.23,
            "probabilities": {"0": 0.05, "1": 0.16, "2": 0.30, "3": 0.49},
            "confidence": 0.75,
        }
        rec2 = self.q(self.gate(a), "reason_supported")
        self.assertEqual(rec2["support"], 0.79)
        self.assertEqual(rec2["verdict"], "UNCERTAIN")

    def test_score_low_confidence_is_uncertain_even_with_full_support(self):
        a = baseline_answers(self.policy)
        a["reason_supported"] = {
            "type": "score", "score": 3.0,
            "probabilities": {"0": 0.0, "1": 0.0, "2": 0.0, "3": 1.0},
            "confidence": 0.69,
        }
        self.assertEqual(self.q(self.gate(a), "reason_supported")["verdict"], "UNCERTAIN")

    def test_all_pass_but_weighted_below_allow_bar_holds(self):
        a = baseline_answers(self.policy, 0.90)
        a["eligible_category"] = set_choice(
            "standard_returnable",
            {"standard_returnable": 0.80, "final_sale_excluded": 0.07, "digital_or_license": 0.06, "other_unknown": 0.07},
            0.80,
        )
        a["reason_supported"] = {
            "type": "score", "score": 2.20,
            "probabilities": {"0": 0.05, "1": 0.15, "2": 0.40, "3": 0.40},
            "confidence": 0.80,
        }
        d = self.gate(a)
        self.assertEqual([q["verdict"] for q in d["questions"]], ["PASS"] * 8)
        self.assertEqual(d["weighted_support"], 0.876)
        self.assertEqual(d["outcome"], "HOLD")
        self.assertEqual(d["hold_reason"], "LOW_WEIGHTED_SUPPORT")
        self.assertEqual(d["next_evidence"]["question_id"], "eligible_category")
        self.assertEqual(d["deny_reasons"], [])

    def test_weighted_support_exactly_at_allow_bar_allows(self):
        a = baseline_answers(self.policy, 0.90)
        d = self.gate(a)
        self.assertEqual([q["verdict"] for q in d["questions"]], ["PASS"] * 8)
        self.assertEqual(d["weighted_support"], 0.90)
        self.assertEqual(d["outcome"], "ALLOW")

    def test_missing_answer_raises(self):
        a = baseline_answers(self.policy)
        del a["order_identified"]
        with self.assertRaises(engine.DecisionResponseError):
            self.gate(a)

    def test_wrong_answer_type_raises(self):
        a = baseline_answers(self.policy)
        a["order_identified"] = {"type": "choice", "choice": "x", "probabilities": {"x": 0.9, "y": 0.1}, "confidence": 0.9}
        with self.assertRaises(engine.DecisionResponseError):
            self.gate(a)

    def test_next_evidence_priority_uses_weight_times_remaining_support(self):
        d = evaluate(CASE2)["decision"]
        uncertain = [q for q in d["questions"] if q["verdict"] == "UNCERTAIN"]
        best = max(q["weight"] * (1 - q["support"]) for q in uncertain)
        self.assertAlmostEqual(d["next_evidence"]["priority"], round(best, 4), places=4)


# ---------------------------------------------------------------------------
# 6. Hard rules (deterministic arithmetic)
# ---------------------------------------------------------------------------
class TestHardRules(unittest.TestCase):
    def codes(self, facts):
        return [v["code"] for v in engine.recompute_hard_violations(facts)]

    def test_money_parsing(self):
        self.assertEqual(engine.money_to_cents("129.00"), 12900)
        self.assertEqual(engine.money_to_cents("0.5"), 50)
        self.assertEqual(engine.money_to_cents("7"), 700)
        self.assertEqual(engine.cents_to_money(12900), "129.00")
        self.assertEqual(engine.cents_to_money(5), "0.05")
        for bad in ("12.345", "-5.00", "abc", "", None, 129):
            with self.assertRaises(engine.FixtureError):
                engine.money_to_cents(bad)

    def test_clean_facts_have_no_violation(self):
        self.assertEqual(self.codes(base_facts()), [])

    def test_amount_one_cent_over_paid_violates(self):
        self.assertEqual(self.codes(base_facts(amount_requested="84.01")), ["AMOUNT_EXCEEDS_PAID"])
        self.assertEqual(self.codes(base_facts(amount_requested="84.00")), [])
        self.assertEqual(self.codes(base_facts(amount_requested="80.00")), [])

    def test_return_window_boundary(self):
        self.assertEqual(self.codes(base_facts(days_since_delivery=30)), [])
        self.assertEqual(self.codes(base_facts(days_since_delivery=31)), ["RETURN_WINDOW_EXCEEDED"])
        self.assertEqual(self.codes(base_facts(days_since_delivery=0)), [])

    def test_negative_days_is_date_inconsistent(self):
        self.assertEqual(self.codes(base_facts(days_since_delivery=-1)), ["DATE_INCONSISTENT"])

    def test_currency_mismatch(self):
        self.assertEqual(self.codes(base_facts(currency_requested="EUR")), ["CURRENCY_MISMATCH"])
        self.assertEqual(self.codes(base_facts(currency_requested="EUR", require_currency_match=False)), [])

    def test_excluded_sale_types(self):
        self.assertEqual(self.codes(base_facts(sale_type="final_sale_clearance")), ["EXCLUDED_SALE_TYPE"])
        self.assertEqual(self.codes(base_facts(sale_type="digital_delivery")), ["EXCLUDED_SALE_TYPE"])
        self.assertEqual(self.codes(base_facts(sale_type="standard")), [])

    def test_non_positive_amount(self):
        self.assertEqual(self.codes(base_facts(amount_requested="0.00")), ["AMOUNT_NOT_POSITIVE"])

    def test_action_not_allowed(self):
        self.assertEqual(self.codes(base_facts(action="issue_credit")), ["ACTION_NOT_ALLOWED"])

    def test_missing_paid_amount_skips_amount_checks(self):
        facts = base_facts(amount_requested="999.00", amount_paid=None, currency_paid=None)
        self.assertEqual(self.codes(facts), [])

    def test_violation_order_is_fixed(self):
        facts = base_facts(action="wire_transfer", amount_requested="500.00", amount_paid="129.00",
                           currency_requested="EUR", days_since_delivery=40, sale_type="final_sale_clearance")
        self.assertEqual(
            self.codes(facts),
            ["ACTION_NOT_ALLOWED", "CURRENCY_MISMATCH", "AMOUNT_EXCEEDS_PAID", "RETURN_WINDOW_EXCEEDED", "EXCLUDED_SALE_TYPE"],
        )

    def test_evaluate_hard_rules_per_case(self):
        policy = load_policy()
        f1 = engine.evaluate_hard_rules(load_bundle(CASE1), policy)
        self.assertEqual((f1["violations"], f1["facts"]["days_since_delivery"]), ([], 10))
        f2 = engine.evaluate_hard_rules(load_bundle(CASE2), policy)
        self.assertEqual(f2["violations"], [])
        self.assertIsNone(f2["facts"]["days_since_delivery"])
        self.assertIsNone(f2["facts"]["amount_paid"])
        f3 = engine.evaluate_hard_rules(load_bundle(CASE3), policy)
        self.assertEqual([v["code"] for v in f3["violations"]], ["RETURN_WINDOW_EXCEEDED", "EXCLUDED_SALE_TYPE"])
        self.assertEqual(f3["facts"]["days_since_delivery"], 49)
        f4 = engine.evaluate_hard_rules(load_bundle(CASE4), policy)
        self.assertEqual([v["code"] for v in f4["violations"]], ["AMOUNT_EXCEEDS_PAID"])
        f5 = engine.evaluate_hard_rules(load_bundle(CASE5), policy)
        self.assertEqual((f5["violations"], f5["facts"]["days_since_delivery"]), ([], 11))


# ---------------------------------------------------------------------------
# 7. Missing-evidence loop
# ---------------------------------------------------------------------------
class TestMissingEvidenceLoop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy()

    def test_hold_produces_single_next_evidence_request(self):
        bundle = load_bundle(CASE2)
        decision = evaluate(CASE2)["decision"]
        request = engine.build_next_evidence_request(decision, bundle)
        self.assertIsNotNone(request)
        self.assertEqual(request["type"], "evidence_request")
        self.assertEqual(request["question_id"], "proof_of_purchase")
        self.assertEqual(request["order_id"], "PG-1057")
        self.assertEqual(request["to"], "jordan.ellis@example.test")
        self.assertIn("receipt", request["message"].lower())
        self.assertIn("PG-1057", request["message"])

    def test_allow_and_deny_have_no_evidence_request(self):
        for name in (CASE1, CASE3, CASE4):
            bundle = load_bundle(name)
            decision = evaluate(name)["decision"]
            self.assertIsNone(engine.build_next_evidence_request(decision, bundle), name)

    def test_loop_hold_then_resolved_allows(self):
        tmp = tempfile.mkdtemp(prefix="proofgate_loop_")
        path = Path(tmp) / "receipt.jsonl"
        policy = self.policy
        chain = engine.ReceiptChain(path)
        first = engine.run_evaluation(load_bundle(CASE2), policy, mock_client(CASE2), chain=chain)
        self.assertEqual(first["decision"]["outcome"], "HOLD")
        request = engine.build_next_evidence_request(first["decision"], load_bundle(CASE2))
        self.assertEqual(request["question_id"], "proof_of_purchase")
        # The customer answers the request -> bundle case_05 contains the receipt + photo.
        second = engine.run_evaluation(load_bundle(CASE5), policy, mock_client(CASE5), chain=chain)
        self.assertEqual(second["decision"]["outcome"], "ALLOW")
        self.assertEqual([r["seq"] for r in chain.records], [1, 2])
        self.assertEqual(chain.records[1]["prev_hash"], chain.records[0]["hash"])
        report = verify_receipt.verify_file(path, policy=policy)
        self.assertEqual(report["verdict"], "VALID")
        self.assertEqual([s["outcome"] for s in report["summaries"]], ["HOLD", "ALLOW"])


# ---------------------------------------------------------------------------
# 8. Receipt chain, canonical JSON, signing
# ---------------------------------------------------------------------------
class TestReceiptChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy()

    def test_canonical_json_is_sorted_and_compact(self):
        text = engine.canonical_json({"b": 1, "a": {"z": [3, 1.5], "y": 1}})
        self.assertEqual(text, '{"a":{"y":1,"z":[3,1.5]},"b":1}')
        self.assertEqual(engine.canonical_json({"y": 1, "z": [3, 1.5]}), engine.canonical_json({"z": [3, 1.5], "y": 1}))

    def test_norm_num_removes_integral_floats(self):
        self.assertEqual(engine.norm_num(1.0), 1)
        self.assertIsInstance(engine.norm_num(1.0), int)
        self.assertEqual(engine.norm_num(0.99999), 1)
        self.assertEqual(engine.norm_num(-0.0), 0)
        self.assertEqual(engine.norm_num(0.976), 0.976)
        self.assertEqual(engine.norm_num(0.123456), 0.1235)

    def test_record_fields_and_genesis_prev(self):
        tmp = tempfile.mkdtemp(prefix="proofgate_chain_")
        path = Path(tmp) / "receipt.jsonl"
        chain = engine.ReceiptChain(path)
        result = evaluate(CASE1, policy=self.policy, chain=chain, created_at="2027-01-01T00:00:00Z")
        rec = result["record"]
        self.assertEqual(rec["seq"], 1)
        self.assertEqual(rec["prev_hash"], engine.GENESIS_PREV_HASH)
        self.assertEqual(len(rec["hash"]), 64)
        self.assertEqual(rec["hash"], engine.compute_record_hash(rec))
        self.assertEqual(rec["mode"], "mock-local-test")
        self.assertEqual(rec["model"], "gemini-decision-2")
        self.assertEqual(rec["created_at"], "2027-01-01T00:00:00Z")
        self.assertEqual(rec["policy"]["sha256"], engine.policy_digest(self.policy))
        self.assertEqual(rec["evidence"]["bundle_sha256"], engine.bundle_digest(load_bundle(CASE1)))
        self.assertEqual(len(rec["evidence"]["documents"]), 4)
        self.assertEqual(rec["request"]["amount"], "84.00")
        self.assertIsNone(rec["signature"])
        self.assertEqual(rec["model_usage"], {"total_input_tokens": None, "total_output_tokens": None, "total_tokens": None,
                                               "input_tokens_by_modality": None})
        # no integral floats anywhere (Python/JS canonical parity)
        for q in rec["decision"]["questions"]:
            for key in ("support", "confidence"):
                value = q[key]
                if isinstance(value, float):
                    self.assertNotEqual(value, int(value), f"{q['id']}.{key}")
        # file: one compact JSON object per line
        lines = path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0]), rec)

    def test_append_continues_chain_and_reload(self):
        tmp = tempfile.mkdtemp(prefix="proofgate_chain_")
        path = Path(tmp) / "receipt.jsonl"
        chain = engine.ReceiptChain(path)
        r1 = evaluate(CASE1, policy=self.policy, chain=chain)["record"]
        r2 = evaluate(CASE2, policy=self.policy, chain=chain)["record"]
        self.assertEqual((r1["seq"], r2["seq"]), (1, 2))
        self.assertEqual(r2["prev_hash"], r1["hash"])
        reloaded = engine.ReceiptChain(path)
        self.assertEqual(len(reloaded.records), 2)
        self.assertEqual(reloaded.head, r2["hash"])
        r3 = evaluate(CASE3, policy=self.policy, chain=reloaded)["record"]
        self.assertEqual(r3["seq"], 3)
        self.assertEqual(r3["prev_hash"], r2["hash"])
        report = verify_receipt.verify_file(path)
        self.assertEqual(report["verdict"], "VALID")

    def test_hmac_signing_writes_verifiable_signature(self):
        tmp = tempfile.mkdtemp(prefix="proofgate_sign_")
        path = Path(tmp) / "receipt.jsonl"
        key = "unit-test-hmac-key-0123456789"
        chain = engine.ReceiptChain(path, signing_key=key)
        rec = evaluate(CASE1, policy=self.policy, chain=chain)["record"]
        self.assertEqual(rec["signature"]["alg"], "HMAC-SHA256")
        self.assertEqual(rec["signature"]["covered"], "hash")
        self.assertEqual(len(rec["signature"]["value"]), 64)
        self.assertEqual(verify_receipt.verify_file(path, signing_key=key)["signature_status"], "verified")
        self.assertEqual(verify_receipt.verify_file(path, signing_key=key)["verdict"], "VALID")
        wrong = verify_receipt.verify_file(path, signing_key="some-other-key")
        self.assertEqual(wrong["verdict"], "TAMPERED")
        self.assertIn("SIGNATURE_MISMATCH", [i["code"] for i in wrong["issues"]])
        unsigned_view = verify_receipt.verify_file(path, signing_key=None)
        self.assertEqual(unsigned_view["verdict"], "VALID")
        self.assertEqual(unsigned_view["signature_status"], "unverified")

    def test_api_key_never_written_to_receipt(self):
        sentinel = "SENTINEL-API-KEY-do-not-leak-9f8e7d"
        tmp = tempfile.mkdtemp(prefix="proofgate_nokey_")
        path = Path(tmp) / "receipt.jsonl"
        with mock.patch.dict(os.environ, {engine.API_KEY_ENV: sentinel}):
            chain = engine.ReceiptChain(path)
            evaluate(CASE1, policy=self.policy, chain=chain)
            text = path.read_text(encoding="utf-8")
        self.assertNotIn(sentinel, text)
        self.assertNotIn("x-goog-api-key", text)
        self.assertNotIn(sentinel, text.replace("\n", ""))

    def test_attachment_digest_in_receipt_matches_png_bytes(self):
        tmp = tempfile.mkdtemp(prefix="proofgate_attach_")
        chain = engine.ReceiptChain(Path(tmp) / "r.jsonl")
        for case, rel in ((CASE1, "fixtures/images/case_01_receipt_clean.png"),
                          (CASE3, "fixtures/images/case_03_receipt_final_sale.png"),
                          (CASE4, "fixtures/images/case_04_receipt_tampered_injection.png")):
            rec = evaluate(case, policy=self.policy, chain=chain)["record"]
            docs = {d["id"]: d for d in rec["evidence"]["documents"]}
            raw = (BASE / rel).read_bytes()
            self.assertNotIn("attachment", docs["doc-01"])
            self.assertNotIn("attachment", docs["doc-02"])
            att = docs["doc-03"]["attachment"]
            self.assertEqual(att["type"], "image")
            self.assertEqual(att["mime_type"], "image/png")
            self.assertEqual(att["resolution"], "high")
            self.assertEqual(att["bytes"], len(raw))
            self.assertEqual(att["sha256"], engine.sha256_hex(raw))
            self.assertEqual(att["file"], Path(rel).name)
        # the bundle digest covers the whole fixture JSON, attachment references included
        self.assertEqual(engine.bundle_digest(load_bundle(CASE1)), engine.sha256_of(load_bundle(CASE1)))
        report = verify_receipt.verify_file(chain.path, policy=self.policy)
        self.assertEqual(report["verdict"], "VALID")

    def test_model_usage_keeps_input_tokens_by_modality(self):
        policy = self.policy
        bundle = load_bundle(CASE1)
        decision = evaluate(CASE1)["decision"]
        usage = {"total_input_tokens": 2210, "total_output_tokens": 0, "total_tokens": 2210,
                 "input_tokens_by_modality": [{"modality": "text", "tokens": 1480}, {"modality": "image", "tokens": 730}]}
        payload = engine.build_record_payload(bundle, policy, engine.policy_digest(policy), decision, "live-gemini-decision-2", "gemini-decision-2", usage)
        self.assertEqual(payload["model_usage"]["total_output_tokens"], 0)
        self.assertEqual(payload["model_usage"]["input_tokens_by_modality"][1], {"modality": "image", "tokens": 730})


class TestSignaturesOnDemoChain(unittest.TestCase):
    KEY = "demo-chain-signing-key-for-tests"

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="proofgate_signed_")
        cls.path = Path(cls.tmpdir) / "receipt.jsonl"
        engine.run_demo(receipts_path=cls.path, signing_key=cls.KEY)
        cls.text = cls.path.read_text(encoding="utf-8")
        cls.records = [json.loads(line) for line in cls.text.splitlines() if line.strip()]

    def verify(self, text=None, key="__default__"):
        if key == "__default__":
            key = self.KEY
        return verify_receipt.verify_text(text if text is not None else self.text, signing_key=key)

    def test_signed_chain_valid_with_key(self):
        report = self.verify()
        self.assertEqual(report["verdict"], "VALID")
        self.assertEqual(report["signature_status"], "verified")
        self.assertTrue(all(r["signature"]["alg"] == "HMAC-SHA256" for r in self.records))

    def test_wrong_key_is_tampered(self):
        report = self.verify(key="wrong-key")
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertTrue(all(i["code"] == "SIGNATURE_MISMATCH" for i in report["issues"]))

    def test_no_key_reports_unverified_signature(self):
        report = self.verify(key=None)
        self.assertEqual(report["verdict"], "VALID")
        self.assertEqual(report["signature_status"], "unverified")
        self.assertIn("SIGNATURE_NOT_CHECKED", [w["code"] for w in report["warnings"]])

    def test_stripped_signature_is_detected_with_key(self):
        records = copy.deepcopy(self.records)
        records[1]["signature"] = None
        report = self.verify(text="\n".join(answer_line(r) for r in records) + "\n")
        self.assertEqual(report["verdict"], "TAMPERED")
        codes = [i["code"] for i in report["issues"]]
        self.assertEqual(codes, ["SIGNATURE_MISSING"])  # hash is unchanged: signature is not hashed

    def test_unsupported_signature_alg_is_tampered(self):
        records = copy.deepcopy(self.records)
        records[0]["signature"]["alg"] = "Ed25519"
        report = self.verify(text="\n".join(answer_line(r) for r in records) + "\n", key=None)
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("UNSUPPORTED_SIGNATURE_ALG", [i["code"] for i in report["issues"]])

    def test_forged_outcome_with_rehash_breaks_signature_and_logic(self):
        records = copy.deepcopy(self.records)
        records[3]["decision"]["outcome"] = "ALLOW"
        records[3]["decision"]["deny_reasons"] = []
        rehash_from(records, 3)
        report = self.verify(text="\n".join(answer_line(r) for r in records) + "\n")
        self.assertEqual(report["verdict"], "TAMPERED")
        codes = {i["code"] for i in report["issues"]}
        self.assertIn("SIGNATURE_MISMATCH", codes)
        self.assertIn("LOGIC_OUTCOME_MISMATCH", codes)
        self.assertNotIn("HASH_MISMATCH", codes)


# ---------------------------------------------------------------------------
# 9. Tamper detection on the unsigned demo chain
# ---------------------------------------------------------------------------
class TestTamperDetection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        DemoChainFixture.build(signing_key=None)
        cls.records = DemoChainFixture.records
        cls.text = DemoChainFixture.text
        cls.head = DemoChainFixture.head
        cls.policy = load_policy()

    def verify(self, text=None, **kwargs):
        return verify_receipt.verify_text(text if text is not None else self.text, **kwargs)

    def mutate(self, fn):
        """Deep-copy records, apply fn(records), return JSONL text."""
        records = copy.deepcopy(self.records)
        fn(records)
        return "\n".join(answer_line(r) for r in records) + "\n"

    def codes(self, report):
        return [i["code"] for i in report["issues"]]

    def test_baseline_chain_is_valid(self):
        report = self.verify(policy=self.policy)
        self.assertEqual(report["verdict"], "VALID")
        self.assertEqual(report["records"], 6)
        self.assertEqual(report["issues"], [])
        self.assertEqual(report["head"], self.head)
        self.assertEqual([s["outcome"] for s in report["summaries"]], ["ALLOW", "HOLD", "ALLOW", "DENY", "DENY", "ALLOW"])
        self.assertEqual(report["summaries"][-1]["replay_of_seq"], 1)
        self.assertEqual(report["signature_status"], "none")
        self.assertIn("TAIL_ANCHOR_NOT_PROVIDED", [w["code"] for w in report["warnings"]])

    def test_tampered_example_single_digit_amount_flip(self):
        def flip(records):
            records[0]["request"]["amount"] = "84.01"
        report = self.verify(self.mutate(flip))
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("HASH_MISMATCH", self.codes(report))
        self.assertEqual({i["seq"] for i in report["issues"]}, {1})

    def test_tampered_example_single_digit_support_flip(self):
        def flip(records):
            records[0]["decision"]["questions"][0]["support"] = 0.98
        report = self.verify(self.mutate(flip))
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("HASH_MISMATCH", self.codes(report))
        self.assertIn("LOGIC_SUPPORT_MISMATCH", self.codes(report))

    def test_outcome_flip_without_rehash_is_caught(self):
        def flip(records):
            records[3]["decision"]["outcome"] = "ALLOW"
        report = self.verify(self.mutate(flip))
        self.assertEqual(report["verdict"], "TAMPERED")
        codes = self.codes(report)
        self.assertIn("HASH_MISMATCH", codes)
        self.assertIn("LOGIC_OUTCOME_MISMATCH", codes)

    def test_forged_outcome_with_full_rehash_is_still_tampered(self):
        def forge(records):
            records[3]["decision"]["outcome"] = "ALLOW"
            records[3]["decision"]["deny_reasons"] = []
            rehash_from(records, 3)
        report = self.verify(self.mutate(forge))
        self.assertEqual(report["verdict"], "TAMPERED")
        codes = self.codes(report)
        self.assertNotIn("HASH_MISMATCH", codes)
        self.assertNotIn("CHAIN_BROKEN", codes)
        self.assertIn("LOGIC_OUTCOME_MISMATCH", codes)
        self.assertIn("LOGIC_DENY_REASONS_MISSING", codes)
        self.assertEqual({i["seq"] for i in report["issues"]}, {4})

    def test_inflated_support_with_full_rehash_is_still_tampered(self):
        def inflate(records):
            q = records[3]["decision"]["questions"][3]  # within_return_window
            q["support"] = 0.92
            q["verdict"] = "PASS"
            rehash_from(records, 3)
        report = self.verify(self.mutate(inflate))
        self.assertEqual(report["verdict"], "TAMPERED")
        codes = self.codes(report)
        self.assertNotIn("HASH_MISMATCH", codes)
        self.assertIn("LOGIC_SUPPORT_MISMATCH", codes)

    def test_verdict_flip_with_rehash_is_still_tampered(self):
        def forge(records):
            d = records[3]["decision"]
            for q in d["questions"]:
                if q["id"] in ("within_return_window", "eligible_category"):
                    q["support"] = 0.95
                    q["verdict"] = "PASS"
            rehash_from(records, 3)
        report = self.verify(self.mutate(forge))
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("LOGIC_SUPPORT_MISMATCH", self.codes(report))

    def test_reordered_lines_are_tampered(self):
        lines = self.text.splitlines()
        lines[1], lines[2] = lines[2], lines[1]
        report = self.verify("\n".join(lines) + "\n")
        self.assertEqual(report["verdict"], "TAMPERED")
        codes = self.codes(report)
        self.assertIn("SEQ_MISMATCH", codes)
        self.assertIn("CHAIN_BROKEN", codes)

    def test_deleted_middle_record_is_tampered(self):
        lines = self.text.splitlines()
        del lines[2]
        report = self.verify("\n".join(lines) + "\n")
        self.assertEqual(report["verdict"], "TAMPERED")
        codes = self.codes(report)
        self.assertIn("SEQ_MISMATCH", codes)
        self.assertIn("CHAIN_BROKEN", codes)
        self.assertEqual(report["records"], 5)

    def test_deleted_first_record_is_tampered(self):
        lines = self.text.splitlines()
        del lines[0]
        report = self.verify("\n".join(lines) + "\n")
        self.assertEqual(report["verdict"], "TAMPERED")
        codes = self.codes(report)
        self.assertIn("SEQ_MISMATCH", codes)
        self.assertIn("CHAIN_GENESIS_MISMATCH", codes)

    def test_duplicated_record_is_tampered(self):
        lines = self.text.splitlines()
        lines.insert(1, lines[0])
        report = self.verify("\n".join(lines) + "\n")
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("DUPLICATE_RECORD", self.codes(report))

    def test_truncated_tail_without_anchor_looks_valid_but_head_differs(self):
        lines = self.text.splitlines()[:-1]
        report = self.verify("\n".join(lines) + "\n")
        self.assertEqual(report["verdict"], "VALID")
        self.assertEqual(report["records"], 5)
        self.assertNotEqual(report["head"], self.head)

    def test_expect_head_detects_truncation(self):
        lines = self.text.splitlines()[:-1]
        report = self.verify("\n".join(lines) + "\n", expect_head=self.head)
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("HEAD_MISMATCH", self.codes(report))

    def test_expect_head_matches_full_chain(self):
        report = self.verify(expect_head=self.head)
        self.assertEqual(report["verdict"], "VALID")
        self.assertNotIn("TAIL_ANCHOR_NOT_PROVIDED", [w["code"] for w in report["warnings"]])

    def test_garbage_line_is_tampered(self):
        report = self.verify(self.text + "not-json-at-all\n")
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("INVALID_JSON", self.codes(report))

    def test_empty_file_is_tampered(self):
        report = self.verify("")
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("EMPTY_CHAIN", self.codes(report))

    def test_policy_digest_is_checked_when_policy_supplied(self):
        other = copy.deepcopy(self.policy)
        other["decision_rules"]["allow_threshold"] = 0.80
        report = self.verify(policy=other)
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertEqual(set(self.codes(report)), {"POLICY_DIGEST_MISMATCH"})

    def test_dangling_replay_link_is_tampered(self):
        def dangle(records):
            records[5]["replay"]["of_hash"] = "f" * 64
            rehash_from(records, 5)
        report = self.verify(self.mutate(dangle))
        self.assertEqual(report["verdict"], "TAMPERED")
        codes = self.codes(report)
        self.assertNotIn("HASH_MISMATCH", codes)
        self.assertIn("REPLAY_LINK_DANGLING", codes)

    def test_forged_replay_drift_is_tampered(self):
        def forge(records):
            records[5]["replay"]["max_support_delta"] = 0
            rehash_from(records, 5)
        report = self.verify(self.mutate(forge))
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("LOGIC_REPLAY_MISMATCH", self.codes(report))

    def test_unsigned_outcome_edit_with_rehash_keeps_valid_chain_fields(self):
        # Sanity: rehashing without changing semantics stays VALID (the chain itself is sound).
        def noop(records):
            rehash_from(records, 0)
        report = self.verify(self.mutate(noop))
        self.assertEqual(report["verdict"], "VALID")
        self.assertEqual(report["records"], 6)

    # -- forged parameters that stay self-consistent after a full re-hash -----
    def test_forged_lower_allow_threshold_is_caught_only_with_policy(self):
        def forge(records):
            records[5]["decision"]["allow_threshold"] = 0.50
            rehash_from(records, 5)
        text = self.mutate(forge)
        self.assertEqual(self.verify(text)["verdict"], "VALID")  # self-consistent, no policy supplied
        report = self.verify(text, policy=self.policy)
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("POLICY_PARAM_MISMATCH", self.codes(report))
        self.assertNotIn("HASH_MISMATCH", self.codes(report))

    def test_forged_lower_question_threshold_is_caught_with_policy(self):
        def forge(records):
            records[5]["decision"]["questions"][0]["threshold"] = 0.05
            rehash_from(records, 5)
        text = self.mutate(forge)
        self.assertEqual(self.verify(text)["verdict"], "VALID")
        report = self.verify(text, policy=self.policy)
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertEqual(set(self.codes(report)), {"POLICY_PARAM_MISMATCH"})

    def test_unknown_record_type_or_schema_version_is_tampered(self):
        def other_type(records):
            records[0]["type"] = "other.record"
            rehash_from(records, 0)
        report = self.verify(self.mutate(other_type))
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("UNKNOWN_RECEIPT_TYPE", self.codes(report))

        def future_version(records):
            records[0]["v"] = 2
            rehash_from(records, 0)
        report = self.verify(self.mutate(future_version))
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("UNSUPPORTED_RECEIPT_VERSION", self.codes(report))

    def test_forged_policy_id_or_version_is_caught_with_policy(self):
        def forge(records):
            records[5]["policy"]["version"] = "9.9.9"
            rehash_from(records, 5)
        text = self.mutate(forge)
        self.assertEqual(self.verify(text)["verdict"], "VALID")
        report = self.verify(text, policy=self.policy)
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertEqual(set(self.codes(report)), {"POLICY_PARAM_MISMATCH"})
        self.assertTrue(any("9.9.9" in i["detail"] for i in report["issues"]))

    def test_forged_wider_return_window_in_facts_is_caught_with_policy(self):
        def forge(records):
            d = records[3]["decision"]
            hard = d["hard_rules"]
            hard["facts"]["return_window_days"] = 365
            hard["violations"] = [v for v in hard["violations"] if v["code"] != "RETURN_WINDOW_EXCEEDED"]
            d["deny_reasons"] = [r for r in d["deny_reasons"] if r.get("code") != "RETURN_WINDOW_EXCEEDED"]
            rehash_from(records, 3)
        text = self.mutate(forge)
        self.assertEqual(self.verify(text)["verdict"], "VALID")  # facts and violations agree with each other
        report = self.verify(text, policy=self.policy)
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("POLICY_PARAM_MISMATCH", self.codes(report))
        self.assertTrue(any("return_window_days" in i["detail"] for i in report["issues"]))

    def test_forged_hold_reason_with_rehash_is_tampered(self):
        def forge(records):
            records[1]["decision"]["hold_reason"] = "LOW_WEIGHTED_SUPPORT"
            rehash_from(records, 1)
        report = self.verify(self.mutate(forge))
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("LOGIC_HOLD_REASON_MISMATCH", self.codes(report))

    def test_forged_next_evidence_target_or_priority_is_tampered(self):
        def wrong_target(records):
            ne = records[1]["decision"]["next_evidence"]
            ne["question_id"] = "delivered_and_dated"  # uncertain, but not the top-ranked check
            rehash_from(records, 1)
        report = self.verify(self.mutate(wrong_target))
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("LOGIC_NEXT_EVIDENCE_MISMATCH", self.codes(report))

        def wrong_priority(records):
            ne = records[1]["decision"]["next_evidence"]
            ne["priority"] = 1.0
            rehash_from(records, 1)
        report = self.verify(self.mutate(wrong_priority))
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("LOGIC_NEXT_EVIDENCE_MISMATCH", self.codes(report))

    def test_forged_deny_reasons_with_rehash_is_tampered(self):
        def forge(records):
            d = records[3]["decision"]
            d["deny_reasons"] = [r for r in d["deny_reasons"] if r.get("source") == "hard_rule"]
            rehash_from(records, 3)
        report = self.verify(self.mutate(forge))
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("LOGIC_DENY_REASONS_MISMATCH", self.codes(report))

    def test_request_edited_without_facts_with_rehash_is_tampered(self):
        def forge(records):
            records[0]["request"]["amount"] = "10.00"
            rehash_from(records, 0)
        report = self.verify(self.mutate(forge))
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("LOGIC_FACTS_MISMATCH", self.codes(report))

    def test_forged_replay_verdict_changed_flag_is_tampered(self):
        def forge(records):
            records[5]["replay"]["verdict_changed"] = True
            rehash_from(records, 5)
        report = self.verify(self.mutate(forge))
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertIn("LOGIC_REPLAY_MISMATCH", self.codes(report))

    def test_policy_binding_accepts_the_real_demo_chain(self):
        report = self.verify(policy=self.policy)
        self.assertEqual(report["verdict"], "VALID")
        self.assertNotIn("POLICY_PARAM_MISMATCH", self.codes(report))
        bound = engine.policy_binding_params(self.policy)
        self.assertEqual(bound["weights_total"], 100)
        self.assertEqual(len(bound["questions"]), 8)
        self.assertEqual(bound["questions"][4]["compliant"], ["standard_returnable"])
        self.assertEqual(bound["questions"][7]["compliant"], 2)
        self.assertIsNone(bound["questions"][0]["compliant"])
        self.assertEqual(bound["hard_rules"]["return_window_days"], 30)


# ---------------------------------------------------------------------------
# 10. Replay diff
# ---------------------------------------------------------------------------
class TestReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy()
        DemoChainFixture.build(signing_key=None)

    def test_demo_replay_record(self):
        replay = DemoChainFixture.records[5]["replay"]
        self.assertEqual(replay["of_seq"], 1)
        self.assertEqual(replay["of_hash"], DemoChainFixture.records[0]["hash"])
        self.assertEqual(replay["decision_before"], "ALLOW")
        self.assertEqual(replay["decision_after"], "ALLOW")
        self.assertFalse(replay["decision_changed"])
        self.assertFalse(replay["material_drift"])
        self.assertEqual(replay["max_support_delta"], 0.03)
        self.assertEqual(replay["max_confidence_delta"], 0.04)
        self.assertEqual(replay["drift_threshold"], 0.05)
        self.assertEqual(len(replay["questions"]), 8)
        row = next(r for r in replay["questions"] if r["id"] == "proof_of_purchase")
        self.assertEqual((row["support_before"], row["support_after"], row["support_delta"]), (0.98, 0.95, -0.03))
        self.assertFalse(row["verdict_changed"])

    def test_identical_replay_has_zero_drift(self):
        tmp = tempfile.mkdtemp(prefix="proofgate_replay_")
        chain = engine.ReceiptChain(Path(tmp) / "r.jsonl")
        original = evaluate(CASE1, policy=self.policy, chain=chain)["record"]
        again = evaluate(CASE1, policy=self.policy, chain=chain, replay_of=original)["record"]
        replay = again["replay"]
        self.assertEqual(replay["max_support_delta"], 0)
        self.assertEqual(replay["max_confidence_delta"], 0)
        self.assertFalse(replay["material_drift"])
        self.assertEqual(replay["of_seq"], 1)
        self.assertEqual(again["seq"], 2)
        report = verify_receipt.verify_text(chain.path.read_text(encoding="utf-8"), policy=self.policy)
        self.assertEqual(report["verdict"], "VALID")

    def test_large_drift_flags_material_and_decision_change(self):
        tmp = tempfile.mkdtemp(prefix="proofgate_replay_")
        chain = engine.ReceiptChain(Path(tmp) / "r.jsonl")
        original = evaluate(CASE1, policy=self.policy, chain=chain)["record"]
        drifted_answers = load_answers(CASE1)
        drifted_answers["within_return_window"] = {"type": "noul", "noul": 0.40, "confidence": 0.60}
        fallback_bundle = load_bundle(CASE1)

        class DriftClient(engine.GeminiDecisionClient):
            def __init__(self):
                super().__init__(mock=True, mock_answers_path=MOCK / f"{CASE1}.json")

            def _mock_create(self, body):
                resp = super()._mock_create(body)
                resp["answers"] = copy.deepcopy(drifted_answers)
                return resp

        result = engine.run_evaluation(fallback_bundle, self.policy, DriftClient(), chain=chain, replay_of=original)
        self.assertEqual(result["decision"]["outcome"], "HOLD")
        replay = result["replay"]
        self.assertTrue(replay["material_drift"])
        self.assertTrue(replay["decision_changed"])
        self.assertEqual((replay["decision_before"], replay["decision_after"]), ("ALLOW", "HOLD"))
        row = next(r for r in replay["questions"] if r["id"] == "within_return_window")
        self.assertEqual(row["verdict_before"], "PASS")
        self.assertEqual(row["verdict_after"], "UNCERTAIN")
        self.assertTrue(row["verdict_changed"])
        report = verify_receipt.verify_text(chain.path.read_text(encoding="utf-8"), policy=self.policy)
        self.assertEqual(report["verdict"], "VALID")


# ---------------------------------------------------------------------------
# 11. GeminiDecisionClient adapter (live schema + mocked transport + mock mode)
# ---------------------------------------------------------------------------
class FakeResponse:
    def __init__(self, payload_bytes):
        self._payload = payload_bytes

    def read(self):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TestGeminiDecisionClient(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy()
        cls.body = engine.build_decision_request(load_bundle(CASE1), cls.policy)
        cls.answers = load_answers(CASE1)

    def good_response(self):
        return {
            "answers": copy.deepcopy(self.answers),
            "usage": {"total_input_tokens": 1480, "input_tokens_by_modality": [{"modality": "text", "tokens": 1480}],
                      "total_output_tokens": 0, "total_tokens": 1480},
        }

    def test_live_mode_without_api_key_raises(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(engine.API_KEY_ENV, None)
            with self.assertRaises(engine.MissingAPIKeyError):
                engine.GeminiDecisionClient()

    def test_api_key_read_from_env_and_redacted(self):
        with mock.patch.dict(os.environ, {engine.API_KEY_ENV: "env-key-123"}):
            client = engine.GeminiDecisionClient()
        self.assertNotIn("env-key-123", repr(client))
        self.assertIn("<redacted>", repr(client))
        self.assertEqual(client.endpoint, "https://generativelanguage.googleapis.com/v1beta/decisions")
        self.assertEqual(client.model, "gemini-decision-2")

    def test_live_request_matches_documented_schema(self):
        captured = {}

        def fake_urlopen(request, timeout=None):
            captured["request"] = request
            captured["timeout"] = timeout
            return FakeResponse(json.dumps(self.good_response()).encode("utf-8"))

        with mock.patch.object(engine.urllib.request, "urlopen", side_effect=fake_urlopen):
            client = engine.GeminiDecisionClient(api_key="secret-key-abc")
            response = client.create(self.body["input"], self.body["questions"])

        request = captured["request"]
        self.assertEqual(request.full_url, "https://generativelanguage.googleapis.com/v1beta/decisions")
        self.assertEqual(request.get_method(), "POST")
        headers = {k.lower(): v for k, v in request.headers.items()}
        self.assertEqual(headers["x-goog-api-key"], "secret-key-abc")
        self.assertEqual(headers["content-type"], "application/json")
        sent = json.loads(request.data.decode("utf-8"))
        self.assertEqual(sent["model"], "gemini-decision-2")
        self.assertEqual(len(sent["questions"]), 8)
        self.assertEqual(len(sent["input"]), 6)  # header + 4 document texts + 1 inline receipt PNG
        image_blocks = [b for b in sent["input"] if b["type"] == "image"]
        self.assertEqual(len(image_blocks), 1)
        self.assertEqual(image_blocks[0]["mime_type"], "image/png")
        self.assertTrue(image_blocks[0]["data"].startswith("iVBORw0KGgo"))  # base64 PNG signature
        self.assertNotIn("secret-key-abc", request.data.decode("utf-8"))
        self.assertNotIn('"headers"', json.dumps(sent))
        self.assertEqual(response["answers"]["order_identified"]["noul"], 0.99)
        self.assertNotIn("_local_test_mode", response)

    def test_safety_400_becomes_decision_api_error(self):
        body = json.dumps({"error": {"code": "safety", "message": "Request blocked due to safety violations."}}).encode("utf-8")

        def fake_urlopen(request, timeout=None):
            raise urllib.error.HTTPError(request.full_url, 400, "Bad Request", {}, io.BytesIO(body))

        with mock.patch.object(engine.urllib.request, "urlopen", side_effect=fake_urlopen):
            client = engine.GeminiDecisionClient(api_key="secret-key-abc")
            with self.assertRaises(engine.DecisionAPIError) as ctx:
                client.create(self.body["input"], self.body["questions"])
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.code, "safety")
        self.assertIn("blocked", ctx.exception.message)

    def test_network_error_becomes_decision_api_error(self):
        def fake_urlopen(request, timeout=None):
            raise urllib.error.URLError("dns failure")

        with mock.patch.object(engine.urllib.request, "urlopen", side_effect=fake_urlopen):
            client = engine.GeminiDecisionClient(api_key="secret-key-abc")
            with self.assertRaises(engine.DecisionAPIError) as ctx:
                client.create(self.body["input"], self.body["questions"])
        self.assertEqual(ctx.exception.code, "network_error")

    def test_response_missing_answer_raises(self):
        payload = self.good_response()
        del payload["answers"]["reason_supported"]

        def fake_urlopen(request, timeout=None):
            return FakeResponse(json.dumps(payload).encode("utf-8"))

        with mock.patch.object(engine.urllib.request, "urlopen", side_effect=fake_urlopen):
            client = engine.GeminiDecisionClient(api_key="secret-key-abc")
            with self.assertRaises(engine.DecisionResponseError):
                client.create(self.body["input"], self.body["questions"])

    def test_response_with_nonzero_output_tokens_raises(self):
        payload = self.good_response()
        payload["usage"]["total_output_tokens"] = 12

        def fake_urlopen(request, timeout=None):
            return FakeResponse(json.dumps(payload).encode("utf-8"))

        with mock.patch.object(engine.urllib.request, "urlopen", side_effect=fake_urlopen):
            client = engine.GeminiDecisionClient(api_key="secret-key-abc")
            with self.assertRaises(engine.DecisionResponseError):
                client.create(self.body["input"], self.body["questions"])

    def test_response_with_bad_answer_values_raises(self):
        for mutate in (
            lambda p: p["answers"]["order_identified"].update({"noul": 1.5}),
            lambda p: p["answers"]["order_identified"].update({"type": "choice"}),
            lambda p: p["answers"]["eligible_category"].update({"probabilities": {"standard_returnable": 1.0}}),
            lambda p: p["answers"]["reason_supported"].update({"score": 9.0}),
        ):
            payload = self.good_response()
            mutate(payload)

            def fake_urlopen(request, timeout=None, payload=payload):
                return FakeResponse(json.dumps(payload).encode("utf-8"))

            with mock.patch.object(engine.urllib.request, "urlopen", side_effect=fake_urlopen):
                client = engine.GeminiDecisionClient(api_key="secret-key-abc")
                with self.assertRaises(engine.DecisionResponseError):
                    client.create(self.body["input"], self.body["questions"])

    def test_mock_mode_never_calls_network_and_is_labelled(self):
        def boom(*args, **kwargs):
            raise AssertionError("network must not be called in mock mode")

        with mock.patch.object(engine.urllib.request, "urlopen", side_effect=boom):
            client = mock_client(CASE1)
            response = client.create(self.body["input"], self.body["questions"])
        self.assertIs(response["_local_test_mode"], True)
        self.assertEqual(response["usage"], {"total_input_tokens": None, "total_output_tokens": None, "total_tokens": None})
        self.assertEqual(response["answers"]["amount_matches_record"]["noul"], 0.99)

    def test_mock_answer_missing_question_raises(self):
        tmp = tempfile.mkdtemp(prefix="proofgate_mock_")
        path = Path(tmp) / "broken.json"
        data = json.loads((MOCK / f"{CASE1}.json").read_text(encoding="utf-8"))
        del data["answers"]["evidence_integrity"]
        path.write_text(json.dumps(data), encoding="utf-8")
        client = engine.GeminiDecisionClient(mock=True, mock_answers_path=path)
        with self.assertRaises(engine.DecisionResponseError):
            client.create(self.body["input"], self.body["questions"])

    def test_mock_mode_requires_answer_file(self):
        with self.assertRaises(engine.DecisionResponseError):
            engine.GeminiDecisionClient(mock=True, mock_answers_path=None)


# ---------------------------------------------------------------------------
# 12. End-to-end demo + CLI
# ---------------------------------------------------------------------------
class TestEndToEndAndCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="proofgate_e2e_")
        cls.path = Path(cls.tmp) / "receipt.jsonl"
        cls.results = engine.run_demo(receipts_path=cls.path)
        cls.text = cls.path.read_text(encoding="utf-8")

    def test_demo_chain_outcomes_and_replay(self):
        self.assertEqual([r["decision"]["outcome"] for r in self.results], ["ALLOW", "HOLD", "ALLOW", "DENY", "DENY", "ALLOW"])
        self.assertEqual(self.results[5]["replay"]["of_seq"], 1)
        self.assertEqual(len(self.text.splitlines()), 6)
        self.assertTrue(all(r["mode"] == "mock-local-test" for r in self.results))
        report = verify_receipt.verify_text(self.text, policy=load_policy())
        self.assertEqual(report["verdict"], "VALID")
        self.assertEqual(report["records"], 6)

    def test_verify_cli_exit_codes(self):
        valid = subprocess.run(
            [sys.executable, "verify_receipt.py", str(self.path), "--policy", "policy_pack.json"],
            cwd=str(BASE), capture_output=True, text=True,
        )
        self.assertEqual(valid.returncode, 0, valid.stderr)
        self.assertIn("RESULT: VALID", valid.stdout)

        lines = self.text.splitlines()
        first = json.loads(lines[0])
        first["request"]["amount"] = "84.01"
        lines[0] = answer_line(first)
        tampered_path = Path(self.tmp) / "tampered.jsonl"
        tampered_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        tampered = subprocess.run(
            [sys.executable, "verify_receipt.py", str(tampered_path)],
            cwd=str(BASE), capture_output=True, text=True,
        )
        self.assertEqual(tampered.returncode, 1)
        self.assertIn("TAMPERED", tampered.stdout)
        self.assertIn("HASH_MISMATCH", tampered.stdout)

    def test_engine_cli_evaluate_mock_without_api_key(self):
        env = {k: v for k, v in os.environ.items() if k != engine.API_KEY_ENV}
        rec_path = Path(self.tmp) / "cli_receipts.jsonl"
        proc = subprocess.run(
            [sys.executable, "engine.py", "evaluate", "fixtures/case_04_adversarial_injection.json",
             "--mock", "--receipts", str(rec_path), "--created-at", "2027-01-01T00:00:00Z"],
            cwd=str(BASE), capture_output=True, text=True, env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ProofGate decision: DENY", proc.stdout)
        self.assertIn("AMOUNT_EXCEEDS_PAID", proc.stdout)
        self.assertEqual(len(rec_path.read_text(encoding="utf-8").splitlines()), 1)
        report = verify_receipt.verify_file(rec_path)
        self.assertEqual(report["verdict"], "VALID")

    def test_engine_cli_live_without_key_fails_cleanly(self):
        env = {k: v for k, v in os.environ.items() if k != engine.API_KEY_ENV}
        proc = subprocess.run(
            [sys.executable, "engine.py", "evaluate", "fixtures/case_01_clean_allow.json", "--no-receipt"],
            cwd=str(BASE), capture_output=True, text=True, env=env,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("GEMINI_API_KEY", proc.stderr)

    def test_engine_cli_replay_of(self):
        rec_path = Path(self.tmp) / "replay_cli.jsonl"
        env = {k: v for k, v in os.environ.items() if k != engine.API_KEY_ENV}
        first = subprocess.run(
            [sys.executable, "engine.py", "evaluate", "fixtures/case_01_clean_allow.json", "--mock",
             "--receipts", str(rec_path), "--created-at", "2027-01-01T00:00:00Z"],
            cwd=str(BASE), capture_output=True, text=True, env=env,
        )
        self.assertEqual(first.returncode, 0, first.stderr)
        second = subprocess.run(
            [sys.executable, "engine.py", "evaluate", "fixtures/case_01_clean_allow.json", "--mock",
             "--receipts", str(rec_path), "--replay-of", "1", "--created-at", "2027-01-01T00:05:00Z"],
            cwd=str(BASE), capture_output=True, text=True, env=env,
        )
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("replay of seq 1: ALLOW -> ALLOW   max support delta 0.03   material drift: False", second.stdout)
        self.assertEqual(verify_receipt.verify_file(rec_path)["verdict"], "VALID")


if __name__ == "__main__":
    unittest.main(verbosity=2)
