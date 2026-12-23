#!/usr/bin/env python3
"""Browser channel: decision path, native messaging, modes, rollback, privacy.

Run from the repository root:

    python -m unittest discover -s dlp/tests -p "test_browser_channel.py" -v
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BROWSER = REPO / "dlp" / "browser"
HOST = BROWSER / "native_host" / "rabbitdlp_browser_host.py"
SPEC = importlib.util.spec_from_file_location("rabbitdlp_browser", BROWSER / "rabbitdlp_browser.py")
browser = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(browser)

SITES = {
    "whatsapp_web": "https://web.whatsapp.com/send/secret-chat",
    "telegram_web": "https://web.telegram.org/k/#-123",
    "drive": "https://drive.google.com/drive/folders/abc",
    "dropbox": "https://www.dropbox.com/home/Finance",
}
TOKEN = "ghp_" + ("A" * 36)
SECRET_NAME = "nomina-secreta-whatsapp.txt"
BENIGN = b"hello from the browser channel\n"
CREDENTIAL = f"token {TOKEN}\n".encode("ascii")


def events(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def assert_private(test: unittest.TestCase, path: Path) -> None:
    blob = path.read_text(encoding="utf-8") if path.is_file() else ""
    for leak in (TOKEN, SECRET_NAME, "secret-chat", "Finance", "/home/", "folders/abc", CREDENTIAL.decode()):
        test.assertNotIn(leak, blob)


class DecisionTests(unittest.TestCase):
    def test_site_classes_cover_the_four_upload_destinations(self):
        for expected, url in SITES.items():
            self.assertEqual(browser.site_class(url), expected)
        self.assertEqual(browser.site_class("https://dropbox.com/s/xyz"), "dropbox")
        self.assertIsNone(browser.site_class("https://example.com/upload"))

    def test_default_policy_is_audit(self):
        policy = browser.load_policy(BROWSER / "policy" / "browser-channel.json")
        self.assertEqual(policy["mode"], "audit")

    def test_audit_records_detected_and_block_denies_each_site(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for site_class, url in SITES.items():
                dest_audit = root / f"{site_class}-audit.bin"
                verdict = browser.decide(
                    mode="audit", content=CREDENTIAL, site=url, action="upload", extension=SECRET_NAME
                )
                self.assertTrue(verdict["allow"])
                self.assertEqual(verdict["disposition"], "detected")
                self.assertEqual(verdict["site_class"], site_class)
                self.assertIn("B89_CRED_GITHUB_TOKEN", verdict["rule_ids"])
                written = browser.apply_transfer(dest_audit, CREDENTIAL, verdict)
                self.assertEqual(written, len(CREDENTIAL))

                dest_block = root / f"{site_class}-block.bin"
                blocked = browser.decide(
                    mode="block", content=CREDENTIAL, site=url, action="upload", extension=".txt"
                )
                self.assertFalse(blocked["allow"])
                self.assertEqual(blocked["disposition"], "blocked")
                written = browser.apply_transfer(dest_block, CREDENTIAL, blocked)
                self.assertEqual(written, 0)
                self.assertFalse(dest_block.exists())

    def test_paste_uses_the_same_decision(self):
        verdict = browser.decide(
            mode="block", content=CREDENTIAL, site=SITES["whatsapp_web"], action="paste", extension=".txt"
        )
        self.assertFalse(verdict["allow"])
        self.assertEqual(verdict["disposition"], "blocked")

    def test_off_allows_without_a_disposition(self):
        verdict = browser.decide(mode="off", content=CREDENTIAL, site=SITES["drive"], action="upload")
        self.assertTrue(verdict["allow"])
        self.assertIsNone(verdict["disposition"])
        self.assertEqual(verdict["rule_ids"], [])

    def test_benign_upload_is_allowed_in_block(self):
        verdict = browser.decide(mode="block", content=BENIGN, site=SITES["dropbox"], action="upload")
        self.assertTrue(verdict["allow"])
        self.assertIsNone(verdict["disposition"])

    def test_exception_allows_and_expiry_is_honored(self):
        digest = browser.sha256_bytes(CREDENTIAL)
        future = (datetime.now(timezone.utc) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        allowed = browser.decide(
            mode="block",
            content=CREDENTIAL,
            site=SITES["telegram_web"],
            exceptions=[{"file_sha256": digest, "channel": "browser", "expires_at": future}],
        )
        self.assertTrue(allowed["allow"])
        self.assertEqual(allowed["disposition"], "allowed_by_exception")
        expired = browser.decide(
            mode="block",
            content=CREDENTIAL,
            site=SITES["telegram_web"],
            exceptions=[{"file_sha256": digest, "channel": "browser", "expires_at": past}],
        )
        self.assertFalse(expired["allow"])
        self.assertEqual(expired["disposition"], "blocked")

    def test_encrypted_disposition_is_distinct(self):
        verdict = browser.decide(
            mode="audit",
            content=CREDENTIAL,
            site=SITES["drive"],
            protect_on_allow=True,
        )
        self.assertTrue(verdict["allow"])
        self.assertEqual(verdict["disposition"], "encrypted")
        event = browser.event_from_verdict(verdict, endpoint="PC-TEST")
        self.assertEqual(event["event_type"], "channel_encrypted")
        self.assertEqual(event["disposition"], "encrypted")

    def test_rollback_restores_audit_after_block(self):
        policy = browser.default_policy()
        policy = browser.set_mode(policy, "block")
        self.assertEqual(policy["mode"], "block")
        policy = browser.rollback_mode(policy)
        self.assertEqual(policy["mode"], "audit")
        verdict = browser.decide(mode=policy["mode"], content=CREDENTIAL, site=SITES["whatsapp_web"])
        self.assertTrue(verdict["allow"])
        self.assertEqual(verdict["disposition"], "detected")

    def test_events_distinguish_four_dispositions_without_paths_or_content(self):
        dispositions = []
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            samples = [
                browser.decide(mode="audit", content=CREDENTIAL, site=SITES["whatsapp_web"], extension=SECRET_NAME),
                browser.decide(mode="block", content=CREDENTIAL, site=SITES["drive"], extension=SECRET_NAME),
                browser.decide(
                    mode="block",
                    content=CREDENTIAL,
                    site=SITES["dropbox"],
                    exceptions=[{
                        "file_sha256": browser.sha256_bytes(CREDENTIAL),
                        "channel": "browser",
                        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }],
                ),
                browser.decide(mode="audit", content=CREDENTIAL, site=SITES["telegram_web"], protect_on_allow=True),
            ]
            for verdict in samples:
                event = browser.event_from_verdict(verdict, endpoint="PC-TEST")
                browser.append_event(path, event)
                dispositions.append(event["disposition"])
            self.assertEqual(
                dispositions,
                ["detected", "blocked", "allowed_by_exception", "encrypted"],
            )
            assert_private(self, path)
            for event in events(path):
                self.assertEqual(event["integration"], "b89_ferrispector")
                self.assertNotIn("path", event)
                self.assertNotIn("file_name", event)
                self.assertEqual(event["file_sha256"], hashlib.sha256(CREDENTIAL).hexdigest())


class NativeMessagingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.policy = self.root / "browser-channel.json"
        self.events = self.root / "events.jsonl"
        shutil.copy(BROWSER / "policy" / "browser-channel.json", self.policy)
        self.proc = subprocess.Popen(
            [sys.executable, str(HOST), "--policy", str(self.policy), "--events", str(self.events), "--endpoint", "PC-TEST"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def tearDown(self):
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.kill()
        self.proc.wait(timeout=5)
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()
        self.temp.cleanup()

    def ask(self, payload: dict) -> dict:
        browser.write_native_message(self.proc.stdin, payload)
        reply = browser.read_native_message(self.proc.stdout)
        self.assertIsNotNone(reply)
        return reply

    def classify(self, url: str, content: bytes, action: str = "upload") -> dict:
        return self.ask({
            "type": "classify",
            "site": url,
            "action": action,
            "extension": SECRET_NAME,
            "filename": SECRET_NAME,
            "content_b64": base64.b64encode(content).decode("ascii"),
        })

    def test_host_starts_in_audit_and_records_each_site(self):
        ping = self.ask({"type": "ping"})
        self.assertEqual(ping["mode"], "audit")
        for site_class, url in SITES.items():
            dest = self.root / f"{site_class}-dest.bin"
            reply = self.classify(url, CREDENTIAL)
            self.assertTrue(reply["allow"])
            self.assertEqual(reply["disposition"], "detected")
            self.assertEqual(reply["site_class"], site_class)
            written = browser.apply_transfer(dest, CREDENTIAL, reply)
            self.assertEqual(written, len(CREDENTIAL))
        recorded = events(self.events)
        self.assertEqual(len(recorded), 4)
        self.assertTrue(all(item["disposition"] == "detected" for item in recorded))
        self.assertTrue(all(item["event_type"] == "match" for item in recorded))
        assert_private(self, self.events)

    def test_block_denies_and_destination_holds_no_bytes(self):
        self.ask({"type": "set_mode", "mode": "block"})
        for site_class, url in SITES.items():
            dest = self.root / f"{site_class}-blocked.bin"
            dest.write_bytes(b"stale")
            reply = self.classify(url, CREDENTIAL, action="upload")
            self.assertFalse(reply["allow"])
            self.assertEqual(reply["disposition"], "blocked")
            written = browser.apply_transfer(dest, CREDENTIAL, reply)
            self.assertEqual(written, 0)
            self.assertFalse(dest.exists())
        paste = self.classify(SITES["whatsapp_web"], CREDENTIAL, action="paste")
        self.assertFalse(paste["allow"])
        recorded = events(self.events)
        self.assertTrue(recorded)
        self.assertTrue(all(item["disposition"] == "blocked" for item in recorded))
        self.assertTrue(all(item["event_type"] == "channel_block" for item in recorded))
        assert_private(self, self.events)

    def test_rollback_from_block_to_audit(self):
        self.ask({"type": "set_mode", "mode": "block"})
        denied = self.classify(SITES["drive"], CREDENTIAL)
        self.assertFalse(denied["allow"])
        rolled = self.ask({"type": "rollback"})
        self.assertEqual(rolled["mode"], "audit")
        allowed = self.classify(SITES["drive"], CREDENTIAL)
        self.assertTrue(allowed["allow"])
        self.assertEqual(allowed["disposition"], "detected")
        dest = self.root / "rollback.bin"
        self.assertEqual(browser.apply_transfer(dest, CREDENTIAL, allowed), len(CREDENTIAL))

    def test_off_is_a_rollback_that_stops_inspection(self):
        self.ask({"type": "set_mode", "mode": "off"})
        reply = self.classify(SITES["dropbox"], CREDENTIAL)
        self.assertTrue(reply["allow"])
        self.assertIsNone(reply["disposition"])
        self.assertEqual(events(self.events), [])
        rolled = self.ask({"type": "rollback"})
        self.assertEqual(rolled["mode"], "audit")

    def test_native_frames_round_trip(self):
        frame = browser.encode_native_message({"type": "ping"})
        payload, rest = browser.decode_native_message(frame)
        self.assertEqual(payload["type"], "ping")
        self.assertEqual(rest, b"")


CHROME = shutil.which("google-chrome") or shutil.which("google-chrome-stable") or shutil.which("chromium")
MAPPED_HOSTS = (
    "web.whatsapp.com",
    "web.telegram.org",
    "drive.google.com",
    "www.dropbox.com",
)

UPLOAD_PAGE = b"""<!doctype html>
<html><body>
<input id="f" type="file">
<script>
document.getElementById('f').addEventListener('change', async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  const body = await file.arrayBuffer();
  await fetch('/upload', {method: 'POST', body});
});
</script>
</body></html>
"""


class DestinationHandler(BaseHTTPRequestHandler):
    store: Path
    hits: list

    def log_message(self, format, *args):
        return

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(UPLOAD_PAGE)))
        self.end_headers()
        self.wfile.write(UPLOAD_PAGE)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length)
        self.store.write_bytes(data)
        self.hits.append(len(data))
        self.send_response(204)
        self.end_headers()


def _ws_connect(url: str) -> socket.socket:
    rest = url[5:]
    hostport, path = rest.split("/", 1)
    host, port = hostport.split(":")
    sock = socket.create_connection((host, int(port)), timeout=10)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    request = (
        f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\n"
        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    sock.sendall(request.encode("ascii"))
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    if b"101" not in data.split(b"\r\n", 1)[0]:
        raise RuntimeError("Chrome debugger websocket handshake failed")
    return sock


def _ws_send(sock: socket.socket, payload: str) -> None:
    raw = payload.encode("utf-8")
    header = bytearray([0x81])
    length = len(raw)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    mask = os.urandom(4)
    header.extend(mask)
    sock.sendall(header + bytes(byte ^ mask[index % 4] for index, byte in enumerate(raw)))


def _ws_recv(sock: socket.socket) -> str:
    def recvn(count: int) -> bytes:
        buf = b""
        while len(buf) < count:
            chunk = sock.recv(count - len(buf))
            if not chunk:
                raise RuntimeError("Chrome debugger socket closed")
            buf += chunk
        return buf

    header = recvn(2)
    opcode = header[0] & 0x0F
    length = header[1] & 0x7F
    masked = header[1] & 0x80
    if length == 126:
        length = struct.unpack("!H", recvn(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", recvn(8))[0]
    mask = recvn(4) if masked else b""
    data = recvn(length)
    if masked:
        data = bytes(byte ^ mask[index % 4] for index, byte in enumerate(data))
    if opcode == 0x8:
        raise RuntimeError("Chrome debugger websocket closed")
    if opcode in (0x9, 0xA):
        return _ws_recv(sock)
    return data.decode("utf-8")


class Cdp:
    def __init__(self, url: str) -> None:
        self.sock = _ws_connect(url)
        self.next_id = 0

    def send(self, method: str, params: dict | None = None, session: str | None = None) -> dict:
        self.next_id += 1
        message = {"id": self.next_id, "method": method, "params": params or {}}
        if session:
            message["sessionId"] = session
        _ws_send(self.sock, json.dumps(message))
        while True:
            reply = json.loads(_ws_recv(self.sock))
            if reply.get("id") == self.next_id:
                if "error" in reply:
                    raise RuntimeError(reply["error"])
                return reply.get("result") or {}

    def close(self) -> None:
        self.sock.close()


@unittest.skipUnless(CHROME, "Chrome is not installed")
class ChromeExtensionTests(unittest.TestCase):
    """Load the unpacked extension against local HTTPS pages mapped to the four hosts.

    This is an unmanaged Chrome profile on this machine. It is not a force-installed
    managed browser, and it does not sign in to WhatsApp, Telegram, Drive, or Dropbox.
    """

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.cert = cls.root / "cert.pem"
        cls.key = cls.root / "key.pem"
        subprocess.check_call(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "1", "-nodes",
                "-subj", "/CN=rabbitdlp-browser-test",
                "-addext",
                "subjectAltName=DNS:web.whatsapp.com,DNS:web.telegram.org,DNS:drive.google.com,DNS:www.dropbox.com,DNS:dropbox.com",
                "-keyout", str(cls.key), "-out", str(cls.cert),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.chrome = None
        self.cdp = None
        self.httpd = None
        self.chrome_stderr = None
        self.case = tempfile.TemporaryDirectory()
        self.dir = Path(self.case.name)
        self.store = self.dir / "destination.bin"
        self.hits: list[int] = []
        handler = type("H", (DestinationHandler,), {"store": self.store, "hits": self.hits})
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert, self.key)
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.policy = self.dir / "browser-channel.json"
        self.events = self.dir / "events.jsonl"
        shutil.copy(BROWSER / "policy" / "browser-channel.json", self.policy)
        self.profile = self.dir / "chrome-profile"
        nm_dir = self.profile / "NativeMessagingHosts"
        nm_dir.mkdir(parents=True)
        wrapper = self.dir / "host.sh"
        wrapper.write_text(
            "#!/bin/sh\n"
            f"exec {sys.executable} {HOST} --policy {self.policy} --events {self.events} --endpoint PC-CHROME\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        (nm_dir / "com.rabbitdlp.browser.json").write_text(
            json.dumps({
                "name": "com.rabbitdlp.browser",
                "description": "test",
                "path": str(wrapper),
                "type": "stdio",
                "allowed_origins": [f"chrome-extension://{browser.EXTENSION_ID}/"],
            }),
            encoding="utf-8",
        )
        self.fixture = self.dir / "credential.txt"
        self.fixture.write_bytes(CREDENTIAL)
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        self.debug_port = probe.getsockname()[1]
        probe.close()
        resolver = ", ".join(f"MAP {host} 127.0.0.1" for host in MAPPED_HOSTS)
        chrome_log = self.dir / "chrome.stderr"
        self.chrome_stderr = chrome_log.open("wb")
        self.chrome = subprocess.Popen(
            [
                CHROME,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--no-first-run",
                "--no-default-browser-check",
                "--enable-unsafe-extension-debugging",
                "--ignore-certificate-errors",
                "--remote-debugging-address=127.0.0.1",
                f"--user-data-dir={self.profile}",
                f"--remote-debugging-port={self.debug_port}",
                f"--host-resolver-rules={resolver}",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=self.chrome_stderr,
        )
        version = None
        for _ in range(150):
            if self.chrome.poll() is not None:
                break
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{self.debug_port}/json/version", timeout=0.3
                ) as response:
                    version = json.loads(response.read().decode("utf-8"))
                    break
            except Exception:
                time.sleep(0.1)
        if not version:
            self.chrome_stderr.flush()
            detail = chrome_log.read_text(encoding="utf-8", errors="replace")[-2000:]
            raise AssertionError("Chrome debugger did not start\n" + detail)
        self.cdp = Cdp(version["webSocketDebuggerUrl"])
        loaded = self.cdp.send("Extensions.loadUnpacked", {"path": str(BROWSER / "extension")})
        self.assertEqual(loaded.get("id"), browser.EXTENSION_ID)

    def tearDown(self):
        if self.cdp is not None:
            try:
                self.cdp.close()
            except Exception:
                pass
        if self.chrome is not None:
            self.chrome.terminate()
            try:
                self.chrome.wait(timeout=5)
            except Exception:
                self.chrome.kill()
        if getattr(self, "chrome_stderr", None) is not None:
            try:
                self.chrome_stderr.close()
            except Exception:
                pass
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
        self.case.cleanup()

    def upload(self, host: str) -> None:
        created = self.cdp.send("Target.createTarget", {"url": f"https://{host}:{self.port}/"})
        attached = self.cdp.send(
            "Target.attachToTarget", {"targetId": created["targetId"], "flatten": True}
        )
        session = attached["sessionId"]
        self.cdp.send("Page.enable", session=session)
        self.cdp.send("Runtime.enable", session=session)
        self.cdp.send("DOM.enable", session=session)
        time.sleep(1.0)
        document = self.cdp.send("DOM.getDocument", {"depth": -1}, session=session)
        node = self.cdp.send(
            "DOM.querySelector",
            {"nodeId": document["root"]["nodeId"], "selector": "#f"},
            session=session,
        )
        self.cdp.send(
            "DOM.setFileInputFiles",
            {"nodeId": node["nodeId"], "files": [str(self.fixture)]},
            session=session,
        )
        self.cdp.send(
            "Runtime.evaluate",
            {
                "expression": 'document.getElementById("f").dispatchEvent(new Event("change", {bubbles: true}))'
            },
            session=session,
        )
        deadline = time.time() + 6
        while time.time() < deadline:
            if self.hits or any(
                item.get("disposition") in {"detected", "blocked"} for item in events(self.events)
            ):
                time.sleep(0.4)
                break
            time.sleep(0.2)

    def test_chrome_audit_records_and_block_keeps_destination_empty(self):
        self.upload("web.whatsapp.com")
        self.assertTrue(self.store.is_file(), "audit mode should let the destination receive bytes")
        self.assertEqual(self.store.read_bytes(), CREDENTIAL)
        recorded = events(self.events)
        self.assertTrue(recorded)
        self.assertEqual(recorded[-1]["disposition"], "detected")
        self.assertEqual(recorded[-1]["site_class"], "whatsapp_web")
        assert_private(self, self.events)

        policy = json.loads(self.policy.read_text(encoding="utf-8"))
        policy["previousMode"] = policy["mode"]
        policy["mode"] = "block"
        self.policy.write_text(json.dumps(policy), encoding="utf-8")

        for host, site_class in (
            ("web.whatsapp.com", "whatsapp_web"),
            ("web.telegram.org", "telegram_web"),
            ("drive.google.com", "drive"),
            ("www.dropbox.com", "dropbox"),
        ):
            if self.store.exists():
                self.store.unlink()
            self.hits.clear()
            self.upload(host)
            self.assertFalse(self.store.exists(), host)
            self.assertEqual(self.hits, [], host)
            blocked = [
                item for item in events(self.events)
                if item.get("disposition") == "blocked" and item.get("site_class") == site_class
            ]
            self.assertTrue(blocked, site_class)
        assert_private(self, self.events)


if __name__ == "__main__":
    unittest.main()
