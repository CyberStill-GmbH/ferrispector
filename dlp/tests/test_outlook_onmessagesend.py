#!/usr/bin/env python3
"""Outlook OnMessageSend harness: classification, audit/block/off, rollback, redacted events.

A real Outlook host is not required. The add-in handler runs in Node against a mailbox
double. Classification uses the same ``yr`` binary and starter policy as the endpoint agent.

    cargo build --locked --release --bin yr
    RABBITDLP_FORK_YR=target/release/yr python3 -m unittest dlp.tests.test_outlook_onmessagesend -v
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CLASSIFY_DIR = REPO / "dlp" / "classify"
ADDIN_JS = REPO / "dlp" / "integrations" / "outlook-addin" / "src" / "launchevent.js"
MANIFEST = REPO / "dlp" / "integrations" / "outlook-addin" / "manifest.xml"

sys.path.insert(0, str(CLASSIFY_DIR))
import rabbitdlp_classify as classify  # noqa: E402

# Built at runtime so the repository never stores a credential-shaped literal.
SYNTHETIC_TOKEN = "gh" + "p_" + ("Ab3" * 12)
CLEAN_BODY = "Please review the attached agenda for Thursday."
SUBJECT = "Quarterly notes"
ATTACHMENT_NAME = "notes.txt"


def yr_binary() -> Path | None:
    return classify.find_yr(os.environ.get("RABBITDLP_FORK_YR") or os.environ.get("B89_YR"))


YR = yr_binary()
NODE = shutil.which("node")


class DestinationMailbox:
    """Holds delivered copies. A blocked send must leave this empty of that body."""

    def __init__(self) -> None:
        self.delivered: list[dict] = []

    def deliver(self, message: dict) -> None:
        self.delivered.append({
            "subject": message.get("subject", ""),
            "body": message.get("body", ""),
            "attachments": list(message.get("attachments") or []),
        })

    def bodies(self) -> list[str]:
        texts = []
        for item in self.delivered:
            texts.append(item.get("subject") or "")
            texts.append(item.get("body") or "")
            for attachment in item.get("attachments") or []:
                if isinstance(attachment, dict):
                    texts.append(str(attachment.get("content") or ""))
                else:
                    texts.append(str(attachment))
        return texts


def credential_message() -> dict:
    return {
        "subject": SUBJECT,
        "body": "token " + SYNTHETIC_TOKEN,
        "attachments": [{"name": ATTACHMENT_NAME, "content": "no secret here"}],
    }


def clean_message() -> dict:
    return {"subject": SUBJECT, "body": CLEAN_BODY, "attachments": []}


@unittest.skipUnless(YR, "yr binary not found; build with cargo build --release --bin yr")
class OutlookOnMessageSendTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="rabbitdlp-outlook-")
        root = Path(self.tmp.name)
        self.policy_path = root / "outlook-policy.json"
        self.events_path = root / "events.jsonl"
        classify.write_policy(self.policy_path, classify.default_policy())
        self.state = classify.ClassifyState(
            classifier=classify.Classifier(YR),
            policy_path=self.policy_path,
            events_path=self.events_path,
            endpoint="outlook-harness",
        )
        self.server = classify.serve(self.state, "127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.mailbox = DestinationMailbox()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def request(self, method: str, path: str, payload: dict | None = None) -> dict:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.base + path,
            data=data,
            method=method,
            headers={"Content-Type": "application/json"} if data else {},
        )
        with urllib.request.urlopen(req, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))

    def set_mode(self, mode: str, exceptions: list | None = None) -> dict:
        body: dict = {"mode": mode}
        if exceptions is not None:
            body["exceptions"] = exceptions
        return self.request("PUT", "/v1/outlook/policy", body)

    def send(self, message: dict) -> dict:
        decision = self.request("POST", "/v1/outlook/on-message-send", message)
        if decision.get("allow"):
            self.mailbox.deliver(message)
        return decision

    def events(self) -> list[dict]:
        if not self.events_path.is_file():
            return []
        return [
            json.loads(line)
            for line in self.events_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def event_blob(self) -> str:
        if not self.events_path.is_file():
            return ""
        return self.events_path.read_text(encoding="utf-8")

    def assert_events_redacted(self) -> None:
        blob = self.event_blob()
        for secret in (
            SYNTHETIC_TOKEN,
            SUBJECT,
            CLEAN_BODY,
            ATTACHMENT_NAME,
            "token " + SYNTHETIC_TOKEN,
            str(self.events_path),
            str(self.policy_path),
            "/tmp/",
            "\\\\",
        ):
            self.assertNotIn(secret, blob)
        for event in self.events():
            self.assertEqual(event.get("integration"), "b89_ferrispector")
            for forbidden in ("path", "file_name", "filename", "subject", "body", "content", "recipient"):
                self.assertNotIn(forbidden, event)

    def test_default_mode_is_audit(self) -> None:
        policy = self.request("GET", "/v1/outlook/policy")
        self.assertEqual(policy["mode"], "audit")

    def test_classify_uses_yr_and_starter_policy(self) -> None:
        result = self.request("POST", "/v1/classify", credential_message())
        self.assertTrue(result["matched"])
        self.assertIn("B89_CRED_GITHUB_TOKEN", result["rule_ids"])
        self.assertEqual(len(result["content_sha256"]), 64)
        dumped = json.dumps(result)
        self.assertNotIn(SYNTHETIC_TOKEN, dumped)
        clean = self.request("POST", "/v1/classify", clean_message())
        self.assertFalse(clean["matched"])

    def test_audit_allows_and_records_detected(self) -> None:
        decision = self.send(credential_message())
        self.assertTrue(decision["allow"])
        self.assertEqual(decision["outcome"], "detected")
        self.assertEqual(decision["mode"], "audit")
        self.assertTrue(any(SYNTHETIC_TOKEN in body for body in self.mailbox.bodies()))
        events = self.events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_type"], "channel_decision")
        self.assertEqual(events[0]["outcome"], "detected")
        self.assertEqual(events[0]["channel"], "outlook")
        self.assertEqual(events[0]["yara_rule_id"], "B89_CRED_GITHUB_TOKEN")
        self.assert_events_redacted()

    def test_block_denies_and_destination_holds_no_body(self) -> None:
        self.set_mode("block")
        decision = self.send(credential_message())
        self.assertFalse(decision["allow"])
        self.assertEqual(decision["outcome"], "blocked")
        self.assertEqual(self.mailbox.delivered, [])
        self.assertFalse(any(SYNTHETIC_TOKEN in body for body in self.mailbox.bodies()))
        events = self.events()
        self.assertEqual(events[0]["outcome"], "blocked")
        self.assert_events_redacted()

    def test_off_allows_without_classifying(self) -> None:
        self.set_mode("off")
        decision = self.send(credential_message())
        self.assertTrue(decision["allow"])
        self.assertIsNone(decision["outcome"])
        self.assertTrue(any(SYNTHETIC_TOKEN in body for body in self.mailbox.bodies()))
        self.assertEqual(self.events(), [])

    def test_rollback_from_block_to_audit(self) -> None:
        self.set_mode("block")
        blocked = self.send(credential_message())
        self.assertFalse(blocked["allow"])
        self.assertEqual(self.mailbox.delivered, [])
        self.set_mode("audit")
        rolled = self.send(credential_message())
        self.assertTrue(rolled["allow"])
        self.assertEqual(rolled["outcome"], "detected")
        self.assertEqual(len(self.mailbox.delivered), 1)
        outcomes = [event["outcome"] for event in self.events()]
        self.assertEqual(outcomes, ["blocked", "detected"])
        self.assert_events_redacted()

    def test_rollback_from_block_to_off(self) -> None:
        self.set_mode("block")
        self.assertFalse(self.send(credential_message())["allow"])
        self.set_mode("off")
        decision = self.send(credential_message())
        self.assertTrue(decision["allow"])
        self.assertEqual(len(self.mailbox.delivered), 1)

    def test_exception_allows_in_block_mode(self) -> None:
        classified = self.request("POST", "/v1/classify", credential_message())
        self.set_mode("block", exceptions=[{
            "content_sha256": classified["content_sha256"],
            "channel": "outlook",
            "expires_at": "2099-01-01T00:00:00Z",
        }])
        decision = self.send(credential_message())
        self.assertTrue(decision["allow"])
        self.assertEqual(decision["outcome"], "allowed_by_exception")
        self.assertEqual(len(self.mailbox.delivered), 1)
        self.assertEqual(self.events()[0]["outcome"], "allowed_by_exception")
        self.assert_events_redacted()

    def test_events_distinguish_four_outcomes(self) -> None:
        self.send(credential_message())  # audit -> detected
        self.set_mode("block")
        self.send(credential_message())  # blocked
        classified = self.request("POST", "/v1/classify", credential_message())
        self.set_mode("block", exceptions=[{
            "content_sha256": classified["content_sha256"],
            "channel": "outlook",
        }])
        self.send(credential_message())  # allowed by exception
        self.request("POST", "/v1/events", {
            "outcome": "encrypted",
            "mode": "audit",
            "rule_ids": ["B89_CRED_GITHUB_TOKEN"],
            "content_sha256": classified["content_sha256"],
            "content_size_bytes": classified["content_size_bytes"],
        })
        outcomes = [event["outcome"] for event in self.events()]
        self.assertEqual(
            outcomes,
            ["detected", "blocked", "allowed_by_exception", "encrypted"],
        )
        self.assertEqual(len(set(outcomes)), 4)
        self.assert_events_redacted()

    def test_clean_mail_is_allowed_without_an_event(self) -> None:
        decision = self.send(clean_message())
        self.assertTrue(decision["allow"])
        self.assertIsNone(decision["outcome"])
        self.assertEqual(self.events(), [])
        self.assertEqual(self.mailbox.delivered[0]["body"], CLEAN_BODY)

    def test_manifest_declares_on_message_send(self) -> None:
        text = MANIFEST.read_text(encoding="utf-8")
        self.assertIn('Type="OnMessageSend"', text)
        self.assertIn("onMessageSendHandler", text)
        self.assertIn('SendMode="Block"', text)

    @unittest.skipUnless(NODE, "node is required to run the add-in handler")
    def test_addin_handler_audit_and_block_against_mailbox_double(self) -> None:
        script = r"""
const api = require(process.argv[1]);
const base = process.argv[2];
const token = process.argv[3];
function itemFor(body) {
  return {
    subject: { getAsync: (cb) => cb({ status: "succeeded", value: "Quarterly notes" }) },
    body: { getAsync: (fmt, cb) => cb({ status: "succeeded", value: body }) },
    getAttachmentsAsync: (cb) => cb({ status: "succeeded", value: [] }),
  };
}
async function run(body) {
  const event = { completedPayload: null, completed(payload) { this.completedPayload = payload; } };
  const decision = await api.onMessageSendHandler(event, {
    item: itemFor(body),
    fetch: fetch,
    classifyUrl: base,
  });
  return { decision, completed: event.completedPayload };
}
(async () => {
  const audit = await run("token " + token);
  process.stdout.write(JSON.stringify({ audit }) + "\n");
})().catch((err) => {
  console.error(String(err && err.message ? err.message : err));
  process.exit(1);
});
"""
        env = os.environ.copy()
        env["RABBITDLP_CLASSIFY_URL"] = self.base
        audit_run = subprocess.run(
            [NODE, "-e", script, str(ADDIN_JS), self.base, SYNTHETIC_TOKEN],
            check=False,
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(audit_run.returncode, 0, audit_run.stderr)
        audit_payload = json.loads(audit_run.stdout.strip().splitlines()[-1])
        self.assertTrue(audit_payload["audit"]["decision"]["allow"])
        self.assertEqual(audit_payload["audit"]["decision"]["outcome"], "detected")
        self.assertTrue(audit_payload["audit"]["completed"]["allowEvent"])

        self.set_mode("block")
        block_run = subprocess.run(
            [NODE, "-e", script, str(ADDIN_JS), self.base, SYNTHETIC_TOKEN],
            check=False,
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(block_run.returncode, 0, block_run.stderr)
        block_payload = json.loads(block_run.stdout.strip().splitlines()[-1])
        self.assertFalse(block_payload["audit"]["decision"]["allow"])
        self.assertEqual(block_payload["audit"]["decision"]["outcome"], "blocked")
        self.assertFalse(block_payload["audit"]["completed"]["allowEvent"])
        self.assertNotIn(SYNTHETIC_TOKEN, self.event_blob())
        self.assert_events_redacted()


if __name__ == "__main__":
    unittest.main()
