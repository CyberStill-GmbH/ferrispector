#!/usr/bin/env python3
"""RabbitDLP classification API for channel hooks such as the Outlook add-in.

The add-in cannot run ``yr``. This process is the classification path those hooks call:
it writes each part to a private temporary file, scans it with the same ``yr`` binary and
``starter-credentials.yar`` policy the endpoint agent uses, then deletes the temporary
files. The HTTP response and the event line carry rule ids, a SHA-256 and a size. They
never carry the scanned text, a path, or a file name.

Default Outlook mode is ``audit``. ``block`` and ``off`` are switchable. A later write of
``audit`` or ``off`` is the rollback.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
DEFAULT_RULES_PATH = REPO / "dlp" / "endpoint" / "policy" / "starter-credentials.yar"
DEFAULT_POLICY_PATH = HERE / "outlook-policy.default.json"

# Same six credential rules the agents enable by default. Personal-data rules stay off.
DEFAULT_RULES = frozenset({
    "B89_CRED_PRIVATE_KEY_PEM",
    "B89_CRED_GITHUB_TOKEN",
    "B89_CRED_SLACK_TOKEN",
    "B89_CRED_GOOGLE_API_KEY",
    "B89_CRED_AZURE_STORAGE_KEY",
    "B89_CRED_OPENAI_API_KEY",
})
MODES = ("audit", "block", "off")
OUTCOMES = ("detected", "blocked", "allowed_by_exception", "encrypted")
POLICY_SCHEMA = "b89.rabbitdlp.outlook-policy/1"
MAX_PART_BYTES = 8 * 1024 * 1024
MAX_PARTS = 32
BLOCK_MESSAGE = (
    "RabbitDLP blocked this message because it looks like it contains a credential. "
    "Remove the secret and share it through the company vault."
)

_LOCK = threading.Lock()


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def find_yr(explicit: str | None = None) -> Path | None:
    candidates = [
        explicit,
        os.environ.get("RABBITDLP_FORK_YR"),
        os.environ.get("B89_YR"),
        str(REPO / "target" / "release" / "yr"),
        str(REPO / "target" / "debug" / "yr"),
        shutil.which("yr"),
        shutil.which("yr.exe"),
    ]
    for item in candidates:
        if not item:
            continue
        path = Path(item)
        if path.is_file() and os.access(path, os.X_OK):
            return path
    return None


def load_policy(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return default_policy()
    data = json.loads(path.read_text(encoding="utf-8"))
    return normalize_policy(data)


def default_policy() -> dict[str, Any]:
    return {
        "schema": POLICY_SCHEMA,
        "mode": "audit",
        "exceptions": [],
    }


def normalize_policy(data: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(data, Mapping):
        raise ValueError("policy must be an object")
    mode = data.get("mode", "audit")
    if mode not in MODES:
        raise ValueError("mode must be audit, block, or off")
    exceptions = data.get("exceptions") or []
    if not isinstance(exceptions, list):
        raise ValueError("exceptions must be a list")
    cleaned = []
    for item in exceptions:
        if not isinstance(item, Mapping):
            raise ValueError("each exception must be an object")
        digest = str(item.get("content_sha256", "")).lower()
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise ValueError("exception content_sha256 must be 64 hex characters")
        channel = item.get("channel", "outlook")
        if channel != "outlook":
            raise ValueError("exception channel must be outlook")
        expires = item.get("expires_at")
        if expires is not None and not isinstance(expires, str):
            raise ValueError("expires_at must be a string")
        cleaned.append({
            "content_sha256": digest,
            "channel": "outlook",
            "expires_at": expires,
        })
    return {"schema": POLICY_SCHEMA, "mode": mode, "exceptions": cleaned}


def write_policy(path: Path, policy: Mapping[str, Any]) -> dict[str, Any]:
    normalized = normalize_policy(policy)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(normalized, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)
    return normalized


def exception_allows(policy: Mapping[str, Any], digest: str, now: datetime | None = None) -> bool:
    now = now or datetime.now(timezone.utc)
    for item in policy.get("exceptions") or []:
        if item.get("content_sha256") != digest:
            continue
        expires = item.get("expires_at")
        if not expires:
            return True
        try:
            stamp = datetime.fromisoformat(expires.replace("Z", "+00:00"))
        except ValueError:
            continue
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        if stamp > now:
            return True
    return False


def _as_bytes(value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    raise ValueError("part content must be text")


def message_parts(payload: Mapping[str, Any]) -> list[bytes]:
    parts: list[bytes] = []
    if "subject" in payload:
        parts.append(_as_bytes(payload.get("subject")))
    if "body" in payload:
        parts.append(_as_bytes(payload.get("body")))
    attachments = payload.get("attachments") or []
    if not isinstance(attachments, list):
        raise ValueError("attachments must be a list")
    for item in attachments:
        if isinstance(item, Mapping):
            # Names stay in the request only. They are never copied into events.
            if "content" in item:
                parts.append(_as_bytes(item.get("content")))
            elif "text" in item:
                parts.append(_as_bytes(item.get("text")))
            else:
                raise ValueError("attachment needs content")
        else:
            parts.append(_as_bytes(item))
    if not parts:
        parts.append(b"")
    if len(parts) > MAX_PARTS:
        raise ValueError("too many parts")
    for part in parts:
        if len(part) > MAX_PART_BYTES:
            raise ValueError("part exceeds size limit")
    return parts


def content_digest(parts: Iterable[bytes]) -> tuple[str, int]:
    hasher = hashlib.sha256()
    size = 0
    for part in parts:
        hasher.update(len(part).to_bytes(8, "big"))
        hasher.update(part)
        size += len(part)
    return hasher.hexdigest(), size


def parse_yr_matches(stdout: str) -> set[str]:
    found: set[str] = set()
    for line in stdout.splitlines():
        text = line.strip()
        if not text:
            continue
        if text.startswith("{"):
            try:
                record = json.loads(text)
            except json.JSONDecodeError:
                continue
            for rule in record.get("rules") or []:
                identifier = rule.get("identifier")
                if identifier:
                    found.add(identifier)
            continue
        token = text.split()[0]
        if token.startswith("B89_"):
            found.add(token)
    return found


class Classifier:
    """Scan bytes with ``yr`` and the starter credential policy."""

    def __init__(self, yr_path: Path, rules_path: Path | None = None):
        self.yr_path = Path(yr_path)
        self.rules_path = Path(rules_path or DEFAULT_RULES_PATH)

    def scan_bytes(self, data: bytes) -> set[str]:
        with tempfile.TemporaryDirectory(prefix="rabbitdlp-classify-") as tmp:
            sample = Path(tmp) / "part.bin"
            sample.write_bytes(data)
            command = [
                str(self.yr_path),
                "scan",
                "--output-format=ndjson",
                str(self.rules_path),
                str(sample),
            ]
            result = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            if result.returncode not in (0, 1):
                # Some yr builds exit 1 when rules match. Anything else is a scan failure.
                if result.returncode != 0 and not result.stdout.strip():
                    raise RuntimeError("YARA_X_SCAN_FAILED")
            found = parse_yr_matches(result.stdout)
            if not found and result.returncode not in (0, 1) and result.stderr:
                raise RuntimeError("YARA_X_SCAN_FAILED")
            return found & set(DEFAULT_RULES)

    def classify_parts(self, parts: list[bytes]) -> dict[str, Any]:
        matched: set[str] = set()
        for part in parts:
            matched |= self.scan_bytes(part)
        digest, size = content_digest(parts)
        rule_ids = sorted(matched)
        return {
            "matched": bool(rule_ids),
            "rule_ids": rule_ids,
            "content_sha256": digest,
            "content_size_bytes": size,
        }


def event_line(
    *,
    outcome: str,
    mode: str,
    classification: Mapping[str, Any],
    endpoint: str | None = None,
) -> dict[str, Any]:
    if outcome not in OUTCOMES:
        raise ValueError("unknown outcome")
    rule_ids = list(classification.get("rule_ids") or [])
    event = {
        "integration": "b89_ferrispector",
        "event_type": "channel_decision",
        "endpoint": endpoint or platform.node(),
        "channel": "outlook",
        "mode": mode,
        "outcome": outcome,
        "yara_rule_id": rule_ids[0] if rule_ids else "",
        "matched_rule_ids": ",".join(rule_ids),
        "content_sha256": classification.get("content_sha256", ""),
        "content_size_bytes": classification.get("content_size_bytes", 0),
        "observed_at": utc_now(),
    }
    return event


def append_event(path: Path, event: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, separators=(",", ":")) + "\n")


def decide_outlook_send(
    payload: Mapping[str, Any],
    *,
    policy: Mapping[str, Any],
    classifier: Classifier,
    events_path: Path | None = None,
    endpoint: str | None = None,
) -> dict[str, Any]:
    """Return the OnMessageSend decision. Destination write is the caller's job."""
    mode = policy.get("mode", "audit")
    if mode not in MODES:
        raise ValueError("mode must be audit, block, or off")
    if mode == "off":
        return {
            "allow": True,
            "mode": "off",
            "outcome": None,
            "matched": False,
            "rule_ids": [],
        }

    parts = message_parts(payload)
    try:
        classification = classifier.classify_parts(parts)
    except (OSError, RuntimeError, ValueError):
        allow = mode != "block"
        if events_path is not None:
            append_event(events_path, {
                "integration": "b89_ferrispector",
                "event_type": "scan_error",
                "endpoint": endpoint or platform.node(),
                "channel": "outlook",
                "error_code": "YARA_X_SCAN_FAILED",
                "observed_at": utc_now(),
            })
        return {
            "allow": allow,
            "mode": mode,
            "outcome": None,
            "matched": False,
            "rule_ids": [],
            "error_code": "YARA_X_SCAN_FAILED",
        }

    if not classification["matched"]:
        return {
            "allow": True,
            "mode": mode,
            "outcome": None,
            "matched": False,
            "rule_ids": [],
            "content_sha256": classification["content_sha256"],
            "content_size_bytes": classification["content_size_bytes"],
        }

    if exception_allows(policy, classification["content_sha256"]):
        outcome = "allowed_by_exception"
        allow = True
    elif mode == "block":
        outcome = "blocked"
        allow = False
    else:
        outcome = "detected"
        allow = True

    if events_path is not None:
        append_event(
            events_path,
            event_line(
                outcome=outcome,
                mode=mode,
                classification=classification,
                endpoint=endpoint,
            ),
        )
    result = {
        "allow": allow,
        "mode": mode,
        "outcome": outcome,
        "matched": True,
        "rule_ids": classification["rule_ids"],
        "content_sha256": classification["content_sha256"],
        "content_size_bytes": classification["content_size_bytes"],
    }
    if not allow:
        result["error_message"] = BLOCK_MESSAGE
    return result


class ClassifyState:
    def __init__(
        self,
        *,
        classifier: Classifier,
        policy_path: Path,
        events_path: Path,
        endpoint: str | None = None,
    ):
        self.classifier = classifier
        self.policy_path = policy_path
        self.events_path = events_path
        self.endpoint = endpoint
        if not self.policy_path.is_file():
            write_policy(self.policy_path, default_policy())

    def policy(self) -> dict[str, Any]:
        with _LOCK:
            return load_policy(self.policy_path)

    def set_policy(self, data: Mapping[str, Any]) -> dict[str, Any]:
        with _LOCK:
            current = load_policy(self.policy_path)
            merged = dict(current)
            merged.update(data)
            if "exceptions" not in data:
                merged["exceptions"] = current.get("exceptions") or []
            return write_policy(self.policy_path, merged)


def make_handler(state: ClassifyState):
    class Handler(BaseHTTPRequestHandler):
        server_version = "RabbitDLPClassify/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            # Do not write request bodies or URLs that might carry content.
            return

        def _cors(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, PUT, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")

        def _json(self, code: int, payload: Mapping[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self._cors()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> Any:
            length = int(self.headers.get("Content-Length") or "0")
            if length > MAX_PART_BYTES * MAX_PARTS:
                raise ValueError("request too large")
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(204)
            self._cors()
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/v1/health":
                self._json(200, {"ok": True, "engine": "yr"})
                return
            if path == "/v1/outlook/policy":
                self._json(200, state.policy())
                return
            self._json(404, {"error": "not_found"})

        def do_PUT(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path != "/v1/outlook/policy":
                self._json(404, {"error": "not_found"})
                return
            try:
                payload = self._read_json()
                policy = state.set_policy(payload)
            except (ValueError, json.JSONDecodeError) as exc:
                self._json(400, {"error": "invalid_policy", "code": type(exc).__name__})
                return
            self._json(200, policy)

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            try:
                payload = self._read_json()
            except (ValueError, json.JSONDecodeError):
                self._json(400, {"error": "invalid_json"})
                return
            if path == "/v1/classify":
                try:
                    parts = message_parts(payload if isinstance(payload, Mapping) else {})
                    result = state.classifier.classify_parts(parts)
                except (ValueError, RuntimeError, OSError):
                    self._json(400, {"error": "classify_failed"})
                    return
                self._json(200, result)
                return
            if path == "/v1/outlook/on-message-send":
                if not isinstance(payload, Mapping):
                    self._json(400, {"error": "invalid_json"})
                    return
                try:
                    decision = decide_outlook_send(
                        payload,
                        policy=state.policy(),
                        classifier=state.classifier,
                        events_path=state.events_path,
                        endpoint=state.endpoint,
                    )
                except ValueError:
                    self._json(400, {"error": "invalid_message"})
                    return
                self._json(200, decision)
                return
            if path == "/v1/events":
                # Schema probe used by tests to record an encrypted outcome.
                if not isinstance(payload, Mapping) or payload.get("outcome") not in OUTCOMES:
                    self._json(400, {"error": "invalid_event"})
                    return
                classification = {
                    "rule_ids": payload.get("rule_ids") or [],
                    "content_sha256": payload.get("content_sha256") or "",
                    "content_size_bytes": payload.get("content_size_bytes") or 0,
                }
                event = event_line(
                    outcome=payload["outcome"],
                    mode=payload.get("mode") or state.policy()["mode"],
                    classification=classification,
                    endpoint=state.endpoint,
                )
                append_event(state.events_path, event)
                self._json(200, {"recorded": True, "outcome": event["outcome"]})
                return
            self._json(404, {"error": "not_found"})

    return Handler


def serve(state: ClassifyState, host: str, port: int) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), make_handler(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    server.thread = thread  # type: ignore[attr-defined]
    return server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--yr", help="path to the yr binary")
    parser.add_argument("--rules", default=str(DEFAULT_RULES_PATH))
    parser.add_argument("--policy", default=str(HERE / "outlook-policy.json"))
    parser.add_argument("--events", default=str(HERE / "events.jsonl"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--endpoint", default=platform.node())
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    yr_path = find_yr(args.yr)
    if yr_path is None:
        print("yr binary not found; set --yr or RABBITDLP_FORK_YR", file=sys.stderr)
        return 2
    state = ClassifyState(
        classifier=Classifier(yr_path, Path(args.rules)),
        policy_path=Path(args.policy),
        events_path=Path(args.events),
        endpoint=args.endpoint,
    )
    server = ThreadingHTTPServer((args.host, args.port), make_handler(state))
    print(f"classification API on http://{args.host}:{args.port} mode={state.policy()['mode']}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
