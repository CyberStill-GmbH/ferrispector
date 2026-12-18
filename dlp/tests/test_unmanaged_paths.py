#!/usr/bin/env python3
"""Pruebas locales del adaptador ICAP y del milter de Postfix.

Usan simuladores en 127.0.0.1. No despliegan Squid, c-icap ni Postfix.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
UNMANAGED = REPO / "dlp" / "integrations" / "unmanaged"
sys.path.insert(0, str(UNMANAGED))

import classifier  # noqa: E402
import gateway  # noqa: E402
import icap_service  # noqa: E402
import postfix_milter  # noqa: E402

SYNTHETIC_TOKEN = "ghp_" + ("A" * 36)
CLEAN_BODY = b"informe trimestral sin secretos\n"
SECRET_BODY = f"token={SYNTHETIC_TOKEN}\n".encode("ascii")
UPLOAD_PATH = "/var/tmp/upload-sintetico-no-debe-aparecer.bin"
MAIL_SENDER = "alice@example.invalid"
MAIL_RECIPIENT = "bob@outside.invalid"
MAIL_SUBJECT = "asunto-sintetico-no-debe-aparecer"


def load_events(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def assert_private(test: unittest.TestCase, events: list[dict], blob: str) -> None:
    banned = (
        SYNTHETIC_TOKEN,
        UPLOAD_PATH,
        MAIL_SENDER,
        MAIL_RECIPIENT,
        MAIL_SUBJECT,
        "uploads.example.invalid",
        "upload-sintetico",
    )
    for event in events:
        gateway.assert_event_private(event, banned=banned)
        lowered = {key.lower() for key in event}
        test.assertFalse(lowered & gateway.FORBIDDEN_EVENT_KEYS)
        test.assertNotIn("path", lowered)
        test.assertNotIn("content", lowered)
    for token in banned:
        test.assertNotIn(token, blob)


class ClassifierTests(unittest.TestCase):
    def test_default_github_token_is_classified(self):
        found = classifier.classify(SECRET_BODY, yr_path="")
        self.assertIn("B89_CRED_GITHUB_TOKEN", found)

    def test_clean_bytes_are_not_classified(self):
        self.assertEqual(classifier.classify(CLEAN_BODY, yr_path=""), [])

    def test_yr_matches_default_patterns_when_engine_exists(self):
        engine = classifier.find_yr()
        if not engine:
            self.skipTest("yr is not built in this environment")
        with_yr = classifier.classify_with_yr(SECRET_BODY, engine)
        self.assertIsNotNone(with_yr)
        self.assertEqual(with_yr, classifier.classify_with_patterns(SECRET_BODY))
        self.assertEqual(classifier.classify_with_yr(CLEAN_BODY, engine), [])


class ModeTests(unittest.TestCase):
    def test_default_mode_is_audit(self):
        policy = gateway.default_policy()
        self.assertEqual(gateway.channel_mode(policy, "icap"), "audit")
        self.assertEqual(gateway.channel_mode(policy, "postfix_milter"), "audit")

    def test_block_off_and_rollback(self):
        policy = gateway.default_policy()
        policy = gateway.set_mode(policy, "icap", "block")
        self.assertEqual(gateway.channel_mode(policy, "icap"), "block")
        policy = gateway.set_mode(policy, "icap", "off")
        self.assertEqual(gateway.channel_mode(policy, "icap"), "off")
        policy = gateway.rollback_mode(policy, "icap")
        self.assertEqual(gateway.channel_mode(policy, "icap"), "block")
        policy = gateway.rollback_mode(policy, "icap")
        self.assertEqual(gateway.channel_mode(policy, "icap"), "off")

    def test_audit_detects_and_allows(self):
        verdict = gateway.decide(SECRET_BODY, channel="icap", mode="audit", yr_path="")
        self.assertTrue(verdict["allow"])
        self.assertEqual(verdict["disposition"], "detected")

    def test_block_denies_classified_bytes(self):
        verdict = gateway.decide(SECRET_BODY, channel="postfix_milter", mode="block", yr_path="")
        self.assertFalse(verdict["allow"])
        self.assertEqual(verdict["disposition"], "blocked")

    def test_off_does_not_classify(self):
        verdict = gateway.decide(SECRET_BODY, channel="icap", mode="off", yr_path="")
        self.assertTrue(verdict["allow"])
        self.assertIsNone(verdict["disposition"])
        self.assertEqual(verdict["rule_ids"], [])


class IcapSimulatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.events = self.root / "events.jsonl"
        self.policy = self.root / "policy.json"
        gateway.save_policy(gateway.default_policy(), self.policy)
        self.server = icap_service.IcapServer(
            ("127.0.0.1", 0),
            policy_path=self.policy,
            events_path=self.events,
            yr_path="",
            endpoint="gw-unmanaged-01",
        )
        icap_service.serve_in_thread(self.server)
        self.address = self.server.server_address

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.temp.cleanup()

    def _reqmod(self, body: bytes) -> bytes:
        payload = icap_service.build_reqmod(body)
        self.assertIn(b"REQMOD icap://", payload)
        self.assertIn(b"Encapsulated: req-hdr=0, req-body=", payload)
        return icap_service.icap_exchange(self.address, payload)

    def test_options_advertises_reqmod(self):
        request = (
            b"OPTIONS icap://127.0.0.1:1344/rabbitdlp ICAP/1.0\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Encapsulated: null-body=0\r\n"
            b"\r\n"
        )
        response = icap_service.icap_exchange(self.address, request)
        self.assertIn(b"ICAP/1.0 200 OK", response)
        self.assertIn(b"Methods: REQMOD", response)

    def test_audit_allows_synthetic_upload_and_records_detected(self):
        response = self._reqmod(SECRET_BODY)
        self.assertIn(b"ICAP/1.0 204", response)
        events = load_events(self.events)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["disposition"], "detected")
        self.assertEqual(events[0]["channel"], "icap")
        self.assertEqual(gateway.wazuh_id_for(events[0]), "101156")
        assert_private(self, events, self.events.read_text(encoding="utf-8"))

    def test_block_denies_synthetic_upload(self):
        policy = gateway.set_mode(gateway.load_policy(self.policy), "icap", "block")
        gateway.save_policy(policy, self.policy)
        response = self._reqmod(SECRET_BODY)
        self.assertIn(b"ICAP/1.0 200 OK", response)
        self.assertIn(b"HTTP/1.1 403 Forbidden", response)
        self.assertNotIn(SECRET_BODY, response)
        events = load_events(self.events)
        self.assertEqual(events[0]["disposition"], "blocked")
        self.assertEqual(gateway.wazuh_id_for(events[0]), "101157")
        assert_private(self, events, self.events.read_text(encoding="utf-8"))

    def test_clean_upload_is_allowed_without_event(self):
        policy = gateway.set_mode(gateway.load_policy(self.policy), "icap", "block")
        gateway.save_policy(policy, self.policy)
        response = self._reqmod(CLEAN_BODY)
        self.assertIn(b"ICAP/1.0 204", response)
        self.assertEqual(load_events(self.events), [])

    def test_off_and_rollback_change_enforcement(self):
        policy = gateway.set_mode(gateway.load_policy(self.policy), "icap", "block")
        gateway.save_policy(policy, self.policy)
        denied = self._reqmod(SECRET_BODY)
        self.assertIn(b"403 Forbidden", denied)
        policy = gateway.set_mode(gateway.load_policy(self.policy), "icap", "off")
        gateway.save_policy(policy, self.policy)
        allowed = self._reqmod(SECRET_BODY)
        self.assertIn(b"ICAP/1.0 204", allowed)
        policy = gateway.rollback_mode(gateway.load_policy(self.policy), "icap")
        gateway.save_policy(policy, self.policy)
        denied_again = self._reqmod(SECRET_BODY)
        self.assertIn(b"403 Forbidden", denied_again)


class MilterSimulatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.events = self.root / "events.jsonl"
        self.policy = self.root / "policy.json"
        gateway.save_policy(gateway.default_policy(), self.policy)
        self.server = postfix_milter.MilterServer(
            ("127.0.0.1", 0),
            policy_path=self.policy,
            events_path=self.events,
            yr_path="",
            endpoint="gw-unmanaged-01",
        )
        postfix_milter.serve_in_thread(self.server)
        self.address = self.server.server_address

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.temp.cleanup()

    def _send(self, body: bytes) -> bytes:
        client = postfix_milter.MilterSimulator(self.address)
        try:
            client.negotiate()
            return client.send_message(
                sender=MAIL_SENDER,
                recipient=MAIL_RECIPIENT,
                subject=MAIL_SUBJECT,
                body=body,
            )
        finally:
            client.close()

    def test_audit_accepts_synthetic_message_and_records_detected(self):
        reply = self._send(SECRET_BODY)
        self.assertEqual(reply, postfix_milter.RSP_ACCEPT)
        events = load_events(self.events)
        self.assertEqual(events[0]["disposition"], "detected")
        self.assertEqual(events[0]["channel"], "postfix_milter")
        self.assertEqual(gateway.wazuh_id_for(events[0]), "101158")
        assert_private(self, events, self.events.read_text(encoding="utf-8"))

    def test_block_rejects_synthetic_message(self):
        policy = gateway.set_mode(gateway.load_policy(self.policy), "postfix_milter", "block")
        gateway.save_policy(policy, self.policy)
        reply = self._send(SECRET_BODY)
        self.assertEqual(reply, postfix_milter.RSP_REJECT)
        events = load_events(self.events)
        self.assertEqual(events[0]["disposition"], "blocked")
        self.assertEqual(gateway.wazuh_id_for(events[0]), "101159")
        blob = self.events.read_text(encoding="utf-8")
        self.assertNotIn(SYNTHETIC_TOKEN, blob)
        assert_private(self, events, blob)

    def test_clean_message_is_accepted_without_event(self):
        policy = gateway.set_mode(gateway.load_policy(self.policy), "postfix_milter", "block")
        gateway.save_policy(policy, self.policy)
        reply = self._send(CLEAN_BODY)
        self.assertEqual(reply, postfix_milter.RSP_ACCEPT)
        self.assertEqual(load_events(self.events), [])

    def test_off_and_rollback_change_enforcement(self):
        policy = gateway.set_mode(gateway.load_policy(self.policy), "postfix_milter", "block")
        gateway.save_policy(policy, self.policy)
        self.assertEqual(self._send(SECRET_BODY), postfix_milter.RSP_REJECT)
        policy = gateway.set_mode(gateway.load_policy(self.policy), "postfix_milter", "off")
        gateway.save_policy(policy, self.policy)
        self.assertEqual(self._send(SECRET_BODY), postfix_milter.RSP_ACCEPT)
        policy = gateway.rollback_mode(gateway.load_policy(self.policy), "postfix_milter")
        gateway.save_policy(policy, self.policy)
        self.assertEqual(self._send(SECRET_BODY), postfix_milter.RSP_REJECT)


if __name__ == "__main__":
    unittest.main()
