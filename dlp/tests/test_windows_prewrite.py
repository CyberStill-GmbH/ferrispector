#!/usr/bin/env python3
"""Pruebas del canal previo a la escritura en Windows.

No cargan un minifiltro firmado. El simulador y el puente cubren modos,
rollback, eventos redactados y el respaldo de cifrado.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BRIDGE_DIR = REPO / "dlp" / "windows-prewrite"
sys.path.insert(0, str(BRIDGE_DIR))

import windows_prewrite as wp  # noqa: E402

SECRET = b"token ghp_" + (b"A" * 36) + b"\n"
CLEAN = b"hello from a clean file\n"
RULE = "B89_CRED_GITHUB_TOKEN"
DRIVER_C = BRIDGE_DIR / "driver" / "rabbitdlp_minifilter.c"
DRIVER_H = BRIDGE_DIR / "driver" / "rabbitdlp_minifilter.h"
DRIVER_INF = BRIDGE_DIR / "driver" / "rabbitdlp_minifilter.inf"


def future_expiry():
    return (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def past_expiry():
    return (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


class WindowsPrewriteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.events = self.root / "events.jsonl"
        self.usb = self.root / "usb"
        self.egress = self.root / "egress"
        self.usb.mkdir()
        self.egress.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def bridge(self, **extra):
        config = {
            "mode": "audit",
            "eventsPath": str(self.events),
            "driverLoaded": True,
            "encryptFallback": False,
            "policySha256": "ab" * 32,
        }
        config.update(extra)
        return wp.PolicyBridge(config)

    def sim(self, bridge, folder=None):
        return wp.MinifilterSimulator(bridge, folder or self.usb)

    def read_events(self):
        if not self.events.exists():
            return []
        return [json.loads(line) for line in self.events.read_text(encoding="utf-8").splitlines() if line]

    def assert_redacted(self, events, *forbidden):
        blob = json.dumps(events)
        for item in forbidden:
            self.assertNotIn(item, blob)
        for event in events:
            self.assertEqual(wp.event_leaks(event, forbidden), [])
            for key in wp.FORBIDDEN_EVENT_KEYS:
                self.assertNotIn(key, event)

    def test_default_mode_is_audit(self):
        bridge = wp.PolicyBridge({})
        self.assertEqual(bridge.mode, "audit")
        allow, result = wp.decide("audit", True, driver_loaded=True)
        self.assertTrue(allow)
        self.assertEqual(result, "detected")

    def test_probe_states_attestation_gap(self):
        report = wp.probe()
        self.assertFalse(report["driver_loadable"])
        self.assertEqual(report["reason"], "ATTESTATION_SIGNING_REQUIRED")
        self.assertEqual(report["fallback"], "encrypt-on-egress")
        self.assertEqual(report["default_mode"], "audit")
        joined = " ".join(report["cannot_load"]).lower()
        self.assertIn("attestation", joined)
        self.assertIn("unsigned", joined)
        self.assertIn("test-signed", joined)
        self.assertFalse((BRIDGE_DIR / "driver" / "rabbitdlp_minifilter.sys").exists())

    def test_driver_design_denies_on_prewrite(self):
        source = DRIVER_C.read_text(encoding="utf-8")
        header = DRIVER_H.read_text(encoding="utf-8")
        inf = DRIVER_INF.read_text(encoding="utf-8")
        self.assertIn("IRP_MJ_WRITE", source)
        self.assertIn("RabbitDLPPreWrite", source)
        self.assertIn("STATUS_ACCESS_DENIED", source)
        self.assertIn("RABBITDLP_VERDICT_DENY", header)
        self.assertIn("FSFilter Content Screener", inf)
        self.assertIn("FltMgr", inf)

    def test_audit_allows_write_and_emits_detected(self):
        bridge = self.bridge(mode="audit")
        outcome = self.sim(bridge).copy_bytes("creds.env", SECRET, "removable")
        self.assertTrue(outcome["allow"])
        self.assertEqual(outcome["result"], "detected")
        self.assertEqual((self.usb / "creds.env").read_bytes(), SECRET)
        events = self.read_events()
        self.assertEqual(events[0]["prevention_result"], "detected")
        self.assertEqual(events[0]["event_type"], "windows_prewrite")
        self.assertEqual(events[0]["yara_rule_id"], RULE)
        self.assert_redacted(events, "creds.env", str(self.usb), SECRET.decode())

    def test_block_denies_write_and_destination_holds_no_bytes(self):
        bridge = self.bridge(mode="block", driverLoaded=True)
        outcome = self.sim(bridge).copy_bytes("creds.env", SECRET, "removable")
        self.assertFalse(outcome["allow"])
        self.assertEqual(outcome["result"], "blocked")
        self.assertEqual(outcome["destination_bytes"], b"")
        self.assertFalse((self.usb / "creds.env").exists())
        events = self.read_events()
        self.assertEqual(events[0]["prevention_result"], "blocked")
        self.assert_redacted(events, "creds.env", str(self.usb), SECRET.decode())

    def test_block_on_egress_folder(self):
        bridge = self.bridge(mode="block", driverLoaded=True)
        outcome = self.sim(bridge, self.egress).copy_bytes("notes.txt", SECRET, "egress")
        self.assertFalse(outcome["allow"])
        self.assertFalse((self.egress / "notes.txt").exists())
        self.assertEqual(self.read_events()[0]["protect_channel"], "egress")

    def test_clean_file_is_not_blocked(self):
        bridge = self.bridge(mode="block", driverLoaded=True)
        outcome = self.sim(bridge).copy_bytes("readme.txt", CLEAN, "removable")
        self.assertTrue(outcome["allow"])
        self.assertIsNone(outcome["result"])
        self.assertEqual((self.usb / "readme.txt").read_bytes(), CLEAN)
        self.assertEqual(self.read_events(), [])

    def test_exception_allows_classified_write(self):
        digest = wp.sha256_bytes(SECRET)
        bridge = self.bridge(mode="block", exceptions=[{
            "file_sha256": digest,
            "channel": "removable",
            "expires_at": future_expiry(),
        }])
        outcome = self.sim(bridge).copy_bytes("creds.env", SECRET, "removable")
        self.assertTrue(outcome["allow"])
        self.assertEqual(outcome["result"], "allowed_by_exception")
        self.assertEqual((self.usb / "creds.env").read_bytes(), SECRET)
        self.assertEqual(self.read_events()[0]["prevention_result"], "allowed_by_exception")

    def test_expired_exception_does_not_allow(self):
        digest = wp.sha256_bytes(SECRET)
        bridge = self.bridge(mode="block", exceptions=[{
            "file_sha256": digest,
            "channel": "any",
            "expires_at": past_expiry(),
        }])
        outcome = self.sim(bridge).copy_bytes("creds.env", SECRET, "removable")
        self.assertFalse(outcome["allow"])
        self.assertEqual(outcome["result"], "blocked")

    def test_off_mode_does_not_emit_or_deny(self):
        bridge = self.bridge(mode="off")
        outcome = self.sim(bridge).copy_bytes("creds.env", SECRET, "removable")
        self.assertTrue(outcome["allow"])
        self.assertIsNone(outcome["result"])
        self.assertEqual((self.usb / "creds.env").read_bytes(), SECRET)
        self.assertEqual(self.read_events(), [])

    def test_rollback_restores_previous_mode(self):
        config_path = self.root / "channel.json"
        config_path.write_text(json.dumps({"mode": "audit", "driverLoaded": True}), encoding="utf-8")
        bridge = wp.PolicyBridge(config_path)
        bridge.set_mode("block")
        self.assertEqual(bridge.mode, "block")
        restored = bridge.rollback()
        self.assertEqual(restored, "audit")
        self.assertEqual(bridge.mode, "audit")
        outcome = self.sim(bridge).copy_bytes("creds.env", SECRET, "removable")
        self.assertTrue(outcome["allow"])
        self.assertEqual(outcome["result"], "detected")

    def test_rollback_without_previous_turns_channel_off(self):
        bridge = self.bridge(mode="block")
        self.assertEqual(bridge.rollback(), "off")
        outcome = self.sim(bridge).copy_bytes("creds.env", SECRET, "removable")
        self.assertTrue(outcome["allow"])
        self.assertIsNone(outcome["result"])

    def test_unload_stops_intercepting(self):
        bridge = self.bridge(mode="block")
        simulator = self.sim(bridge)
        simulator.unload()
        outcome = simulator.copy_bytes("creds.env", SECRET, "removable")
        self.assertTrue(outcome["allow"])
        self.assertEqual((self.usb / "creds.env").read_bytes(), SECRET)

    def test_block_without_loaded_driver_cannot_deny(self):
        bridge = self.bridge(mode="block", driverLoaded=False, encryptFallback=False)
        outcome = self.sim(bridge).copy_bytes("creds.env", SECRET, "removable")
        self.assertTrue(outcome["allow"])
        self.assertEqual(outcome["result"], "detected")
        self.assertEqual((self.usb / "creds.env").read_bytes(), SECRET)
        allow, result = wp.decide("block", True, driver_loaded=False)
        self.assertTrue(allow)
        self.assertEqual(result, "detected")

    def test_paging_io_cannot_be_denied(self):
        bridge = self.bridge(mode="block", driverLoaded=True)
        outcome = self.sim(bridge).copy_bytes("creds.env", SECRET, "removable", paging_io=True)
        self.assertTrue(outcome["allow"])
        self.assertEqual((self.usb / "creds.env").read_bytes(), SECRET)

    def test_encrypt_fallback_when_driver_cannot_deny(self):
        stub = self.root / "protect_stub.py"
        stub.write_text(
            "import json, pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "src = pathlib.Path(args[args.index('--in') + 1])\n"
            "out = src.with_name(src.name + '.rabbit')\n"
            "out.write_bytes(b'age-stub')\n"
            "src.unlink()\n"
            "print(json.dumps({'status': 'encrypted', 'protected_sha256': 'cd' * 32}))\n",
            encoding="utf-8",
        )
        bridge = self.bridge(
            mode="block", driverLoaded=False, encryptFallback=True,
            protectPath=str(stub), recipient="age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")
        source = self.root / "creds.env"
        source.write_bytes(SECRET)
        outcome = wp.fallback_watch_copy(bridge, source, self.egress, "egress")
        self.assertEqual(outcome["result"], "encrypted")
        self.assertFalse((self.egress / "creds.env").exists())
        self.assertTrue((self.egress / "creds.env.rabbit").exists())
        results = [event["prevention_result"] for event in self.read_events()]
        self.assertIn("detected", results)
        self.assertIn("encrypted", results)
        self.assert_redacted(self.read_events(), "creds.env", str(self.egress), SECRET.decode())

    def test_unavailable_event_has_no_path(self):
        event = wp.unavailable_event(endpoint="PC-FIN-01")
        self.assertEqual(event["event_type"], "windows_prewrite_unavailable")
        self.assertEqual(event["error_code"], "ATTESTATION_SIGNING_REQUIRED")
        self.assert_redacted([event], str(DRIVER_C))

    def test_cli_probe_and_decide(self):
        from io import StringIO
        from unittest.mock import patch
        with patch("sys.stdout", new=StringIO()) as out:
            self.assertEqual(wp.main(["probe"]), 0)
            report = json.loads(out.getvalue())
        self.assertFalse(report["driver_loadable"])
        with patch("sys.stdout", new=StringIO()) as out:
            self.assertEqual(wp.main(["decide", "--mode", "block", "--classified", "--driver-loaded"]), 0)
            answer = json.loads(out.getvalue())
        self.assertFalse(answer["allow"])
        self.assertEqual(answer["result"], "blocked")


if __name__ == "__main__":
    unittest.main()
