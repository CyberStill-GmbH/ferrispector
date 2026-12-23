#!/usr/bin/env python3
"""Browser-channel decision, classification, events, and native-messaging frames.

The Edge/Chrome extension talks to this library through the native host. The
endpoint agents (`ferrispector.ps1`, `ferrispector.py`) are not imported: this
component classifies the six default credential rules itself and writes the same
redacted `events.jsonl` shape (`integration = b89_ferrispector`, no path, no
file name, no content).

Default mode is ``audit``. ``block`` denies a matching upload or paste so the
destination receives no bytes. ``off`` is the rollback that stops inspection.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import re
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import urlparse

SCHEMA = "b89.rabbitdlp.browser-channel/1"
INTEGRATION = "b89_ferrispector"
HOST_NAME = "com.rabbitdlp.browser"
EXTENSION_ID = "fafdekccakbdpcalmcnppjpfaaocaeab"
DEFAULT_MODE = "audit"
MODES = ("audit", "block", "off")
ACTIONS = ("upload", "paste")
DISPOSITIONS = ("detected", "blocked", "allowed_by_exception", "encrypted")
MAX_CONTENT_BYTES = 512 * 1024
NATIVE_MESSAGE_LIMIT = 1024 * 1024

# Host only. Paths, query strings, and document ids never enter an event.
SITE_HOSTS = {
    "whatsapp_web": ("web.whatsapp.com",),
    "telegram_web": ("web.telegram.org",),
    "drive": ("drive.google.com",),
    "dropbox": ("dropbox.com", "www.dropbox.com"),
}
SITE_CLASSES = tuple(SITE_HOSTS)

# Same six default credential shapes as starter-credentials.yar / DEFAULT_RULES.
CREDENTIAL_RULES: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("B89_CRED_PRIVATE_KEY_PEM", re.compile(rb"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("B89_CRED_GITHUB_TOKEN", re.compile(rb"gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{22,255}")),
    ("B89_CRED_SLACK_TOKEN", re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,150}")),
    ("B89_CRED_GOOGLE_API_KEY", re.compile(rb"AIza[0-9A-Za-z_-]{35}")),
    ("B89_CRED_AZURE_STORAGE_KEY", re.compile(rb"AccountKey=[A-Za-z0-9+/=]{40,128}", re.IGNORECASE)),
    ("B89_CRED_OPENAI_API_KEY", re.compile(rb"sk-proj-[A-Za-z0-9_-]{20,256}|sk-[A-Za-z0-9]{32,256}")),
)

EVENT_TYPES = {
    "detected": "match",
    "blocked": "channel_block",
    "allowed_by_exception": "channel_exception",
    "encrypted": "channel_encrypted",
}

FORBIDDEN_EVENT_KEYS = {
    "path", "file_path", "file_name", "filename", "content", "url", "href",
    "page_url", "original_path", "matched", "secret",
}

HERE = Path(__file__).resolve().parent
DEFAULT_POLICY_PATH = HERE / "policy" / "browser-channel.json"


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def default_policy() -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "mode": DEFAULT_MODE,
        "previousMode": None,
        "channel": "browser",
        "sites": {name: list(hosts) for name, hosts in SITE_HOSTS.items()},
        "exceptions": [],
        "protectOnAllow": False,
    }


def load_policy(path: Path | str | None = None) -> dict[str, Any]:
    policy_path = Path(path) if path else DEFAULT_POLICY_PATH
    if not policy_path.is_file():
        return default_policy()
    data = json.loads(policy_path.read_text(encoding="utf-8"))
    return normalize_policy(data)


def normalize_policy(data: Mapping[str, Any]) -> dict[str, Any]:
    policy = default_policy()
    mode = str(data.get("mode") or DEFAULT_MODE)
    if mode not in MODES:
        raise ValueError("BROWSER_MODE_INVALID")
    previous = data.get("previousMode")
    if previous is not None and previous not in MODES:
        raise ValueError("BROWSER_MODE_INVALID")
    policy["mode"] = mode
    policy["previousMode"] = previous
    policy["protectOnAllow"] = bool(data.get("protectOnAllow"))
    exceptions = data.get("exceptions") or []
    if not isinstance(exceptions, list):
        raise ValueError("BROWSER_EXCEPTIONS_INVALID")
    policy["exceptions"] = [normalize_exception(item) for item in exceptions]
    return policy


def normalize_exception(item: Mapping[str, Any]) -> dict[str, Any]:
    digest = str(item.get("file_sha256") or "").lower()
    if not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("BROWSER_EXCEPTION_HASH_INVALID")
    channel = str(item.get("channel") or "browser")
    if channel != "browser":
        raise ValueError("BROWSER_EXCEPTION_CHANNEL_INVALID")
    expires = str(item.get("expires_at") or "")
    if not expires:
        raise ValueError("BROWSER_EXCEPTION_EXPIRY_INVALID")
    rule_id = item.get("rule_id")
    return {
        "file_sha256": digest,
        "channel": channel,
        "expires_at": expires,
        "rule_id": str(rule_id) if rule_id else None,
    }


def save_policy(policy: Mapping[str, Any], path: Path | str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(json.dumps(dict(policy), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(target)


def set_mode(policy: dict[str, Any], mode: str) -> dict[str, Any]:
    if mode not in MODES:
        raise ValueError("BROWSER_MODE_INVALID")
    updated = dict(policy)
    if updated.get("mode") != mode:
        updated["previousMode"] = updated.get("mode")
        updated["mode"] = mode
    return updated


def rollback_mode(policy: dict[str, Any]) -> dict[str, Any]:
    """Restore the previous mode. If none was stored, return to audit."""
    updated = dict(policy)
    previous = updated.get("previousMode") or DEFAULT_MODE
    if previous not in MODES:
        previous = DEFAULT_MODE
    updated["previousMode"] = updated.get("mode")
    updated["mode"] = previous
    return updated


def host_of(value: str) -> str:
    text = (value or "").strip().lower()
    if not text:
        return ""
    if "://" not in text:
        text = "https://" + text
    parsed = urlparse(text)
    host = (parsed.hostname or "").rstrip(".")
    return host


def site_class(value: str) -> str | None:
    host = host_of(value)
    if not host:
        return None
    for name, hosts in SITE_HOSTS.items():
        if host in hosts:
            return name
        if name == "dropbox" and host.endswith(".dropbox.com"):
            return name
    return None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extension_of(value: str | None) -> str:
    text = (value or "").strip().lower()
    if not text:
        return ""
    if "/" in text or "\\" in text or text.startswith("."):
        suffix = Path(text.replace("\\", "/")).suffix.lower()
    else:
        suffix = "." + text.lstrip(".")
    if not re.fullmatch(r"\.[a-z0-9]{1,16}", suffix or ""):
        return ""
    return suffix[:24]


def classify(content: bytes) -> list[str]:
    found: list[str] = []
    for rule_id, pattern in CREDENTIAL_RULES:
        if pattern.search(content):
            found.append(rule_id)
    return found


def parse_expiry(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    stamp = datetime.fromisoformat(text)
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc)


def matching_exception(
    exceptions: Iterable[Mapping[str, Any]],
    file_sha256: str,
    rule_ids: Iterable[str],
    now: datetime | None = None,
) -> Mapping[str, Any] | None:
    current = now or datetime.now(timezone.utc)
    rules = set(rule_ids)
    for item in exceptions:
        if item.get("file_sha256") != file_sha256:
            continue
        if item.get("channel") != "browser":
            continue
        rule_id = item.get("rule_id")
        if rule_id and rule_id not in rules:
            continue
        try:
            if parse_expiry(str(item.get("expires_at"))) <= current:
                continue
        except ValueError:
            continue
        return item
    return None


def decide(
    *,
    mode: str,
    content: bytes,
    site: str,
    action: str = "upload",
    extension: str = "",
    exceptions: Iterable[Mapping[str, Any]] | None = None,
    protect_on_allow: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return the verdict for one upload or paste.

    ``allow`` is whether the destination may receive the bytes. ``disposition``
    is one of detected, blocked, allowed_by_exception, encrypted, or None when
    nothing matched or the channel is off / the site is out of scope.
    """
    if mode not in MODES:
        raise ValueError("BROWSER_MODE_INVALID")
    if action not in ACTIONS:
        raise ValueError("BROWSER_ACTION_INVALID")
    covered = site_class(site)
    digest = sha256_bytes(content)
    ext = extension_of(extension)
    base = {
        "allow": True,
        "disposition": None,
        "mode": mode,
        "site_class": covered,
        "action": action,
        "file_sha256": digest,
        "file_extension": ext,
        "file_size_bytes": len(content),
        "rule_ids": [],
        "error_code": None,
    }
    if mode == "off" or covered is None:
        return base
    if len(content) > MAX_CONTENT_BYTES:
        base["error_code"] = "CONTENT_TOO_LARGE"
        if mode == "block":
            base["allow"] = False
            base["disposition"] = "blocked"
        return base
    rule_ids = classify(content)
    base["rule_ids"] = rule_ids
    if not rule_ids:
        return base
    granted = matching_exception(exceptions or [], digest, rule_ids, now=now)
    if granted is not None:
        base["disposition"] = "allowed_by_exception"
        return base
    if mode == "block":
        base["allow"] = False
        base["disposition"] = "blocked"
        return base
    if protect_on_allow:
        base["disposition"] = "encrypted"
        return base
    base["disposition"] = "detected"
    return base


def event_from_verdict(verdict: Mapping[str, Any], *, endpoint: str | None = None) -> dict[str, Any] | None:
    disposition = verdict.get("disposition")
    if disposition not in DISPOSITIONS:
        if verdict.get("error_code"):
            event = {
                "event_type": "scan_error",
                "error_code": verdict["error_code"],
                "channel": "browser",
                "browser_action": verdict.get("action"),
                "site_class": verdict.get("site_class"),
                "file_sha256": verdict.get("file_sha256"),
                "file_extension": verdict.get("file_extension") or "",
                "file_size_bytes": verdict.get("file_size_bytes"),
            }
        else:
            return None
    else:
        rule_ids = list(verdict.get("rule_ids") or [])
        event = {
            "event_type": EVENT_TYPES[disposition],
            "disposition": disposition,
            "channel": "browser",
            "browser_action": verdict.get("action"),
            "site_class": verdict.get("site_class"),
            "file_sha256": verdict.get("file_sha256"),
            "file_extension": verdict.get("file_extension") or "",
            "file_size_bytes": verdict.get("file_size_bytes"),
            "yara_rule_id": rule_ids[0] if rule_ids else "",
            "matched_rule_ids": ",".join(rule_ids),
        }
        if disposition == "encrypted":
            event["protect_status"] = "encrypted"
            event["protect_channel"] = "browser"
    event["endpoint"] = endpoint or platform.node()
    event["integration"] = INTEGRATION
    event["observed_at"] = utc_now()
    assert_event_private(event)
    return event


def assert_event_private(event: Mapping[str, Any], banned: Iterable[str] = ()) -> None:
    lowered = {str(key).lower() for key in event}
    leaked = sorted(lowered & FORBIDDEN_EVENT_KEYS)
    if leaked:
        raise ValueError("EVENT_FORBIDDEN_FIELD:" + ",".join(leaked))
    blob = json.dumps(event, ensure_ascii=True)
    for token in banned:
        if token and token in blob:
            raise ValueError("EVENT_LEAKED_VALUE")
    if event.get("integration") != INTEGRATION:
        raise ValueError("EVENT_INTEGRATION_INVALID")


def append_event(path: Path | str, event: Mapping[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(event, separators=(",", ":"), ensure_ascii=True) + "\n")


def apply_transfer(destination: Path, content: bytes, verdict: Mapping[str, Any]) -> int:
    """Write ``content`` to ``destination`` only when the verdict allows it.

    Returns the number of bytes the destination holds afterwards.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    if verdict.get("allow"):
        destination.write_bytes(content)
    elif destination.exists():
        destination.unlink()
    if not destination.exists():
        return 0
    return destination.stat().st_size


def encode_native_message(payload: Mapping[str, Any]) -> bytes:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if len(body) > NATIVE_MESSAGE_LIMIT:
        raise ValueError("NATIVE_MESSAGE_TOO_LARGE")
    return struct.pack("<I", len(body)) + body


def decode_native_message(buffer: bytes) -> tuple[dict[str, Any], bytes]:
    if len(buffer) < 4:
        raise ValueError("NATIVE_FRAME_SHORT")
    (length,) = struct.unpack("<I", buffer[:4])
    if length > NATIVE_MESSAGE_LIMIT:
        raise ValueError("NATIVE_MESSAGE_TOO_LARGE")
    if len(buffer) < 4 + length:
        raise ValueError("NATIVE_FRAME_SHORT")
    payload = json.loads(buffer[4 : 4 + length].decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("NATIVE_PAYLOAD_INVALID")
    return payload, buffer[4 + length :]


def read_native_message(stream) -> dict[str, Any] | None:
    header = stream.read(4)
    if not header:
        return None
    if len(header) < 4:
        raise ValueError("NATIVE_FRAME_SHORT")
    (length,) = struct.unpack("<I", header)
    if length > NATIVE_MESSAGE_LIMIT:
        raise ValueError("NATIVE_MESSAGE_TOO_LARGE")
    body = stream.read(length)
    if len(body) < length:
        raise ValueError("NATIVE_FRAME_SHORT")
    payload = json.loads(body.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("NATIVE_PAYLOAD_INVALID")
    return payload


def write_native_message(stream, payload: Mapping[str, Any]) -> None:
    stream.write(encode_native_message(payload))
    stream.flush()


def decode_content(message: Mapping[str, Any]) -> bytes:
    if "content_b64" in message:
        return base64.b64decode(message.get("content_b64") or "", validate=True)
    text = message.get("text")
    if isinstance(text, str):
        return text.encode("utf-8")
    raise ValueError("CONTENT_MISSING")


class BrowserChannel:
    """Stateful host: policy on disk, redacted events, native-message handler."""

    def __init__(
        self,
        *,
        policy_path: Path | str,
        events_path: Path | str,
        endpoint: str | None = None,
    ) -> None:
        self.policy_path = Path(policy_path)
        self.events_path = Path(events_path)
        self.endpoint = endpoint or platform.node()
        if self.policy_path.is_file():
            self.policy = load_policy(self.policy_path)
        else:
            self.policy = default_policy()
            save_policy(self.policy, self.policy_path)

    def reload(self) -> None:
        self.policy = load_policy(self.policy_path)

    def persist(self) -> None:
        save_policy(self.policy, self.policy_path)

    def set_mode(self, mode: str) -> dict[str, Any]:
        self.policy = set_mode(self.policy, mode)
        self.persist()
        return {"mode": self.policy["mode"], "previousMode": self.policy.get("previousMode")}

    def rollback(self) -> dict[str, Any]:
        self.policy = rollback_mode(self.policy)
        self.persist()
        return {"mode": self.policy["mode"], "previousMode": self.policy.get("previousMode")}

    def classify_message(self, message: Mapping[str, Any]) -> dict[str, Any]:
        self.reload()
        content = decode_content(message)
        verdict = decide(
            mode=self.policy["mode"],
            content=content,
            site=str(message.get("site") or message.get("host") or ""),
            action=str(message.get("action") or "upload"),
            extension=str(message.get("extension") or ""),
            exceptions=self.policy.get("exceptions") or [],
            protect_on_allow=bool(self.policy.get("protectOnAllow")),
        )
        event = event_from_verdict(verdict, endpoint=self.endpoint)
        if event is not None:
            banned = []
            try:
                banned.append(content.decode("utf-8", errors="ignore"))
            except Exception:
                pass
            site = str(message.get("site") or "")
            if site:
                banned.append(site)
            filename = str(message.get("filename") or message.get("file_name") or "")
            if filename:
                banned.append(filename)
            assert_event_private(event, banned=[item for item in banned if len(item) >= 8])
            append_event(self.events_path, event)
        return {
            "allow": bool(verdict["allow"]),
            "disposition": verdict["disposition"],
            "mode": verdict["mode"],
            "site_class": verdict["site_class"],
            "rule_ids": verdict["rule_ids"],
            "error_code": verdict["error_code"],
            "file_sha256": verdict["file_sha256"],
        }

    def handle(self, message: Mapping[str, Any]) -> dict[str, Any]:
        kind = str(message.get("type") or "")
        if kind == "ping":
            self.reload()
            return {"ok": True, "mode": self.policy["mode"], "schema": SCHEMA}
        if kind == "get_mode":
            self.reload()
            return {
                "mode": self.policy["mode"],
                "previousMode": self.policy.get("previousMode"),
            }
        if kind == "set_mode":
            return self.set_mode(str(message.get("mode") or ""))
        if kind == "rollback":
            return self.rollback()
        if kind == "classify":
            return self.classify_message(message)
        return {"ok": False, "error_code": "UNKNOWN_MESSAGE"}


def default_data_dir() -> Path:
    override = os.environ.get("RABBITDLP_BROWSER_DATA")
    if override:
        return Path(override)
    if os.name == "nt":
        root = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
        return root / "B89" / "Ferrispector" / "browser"
    return Path("/var/lib/b89/ferrispector/browser")
