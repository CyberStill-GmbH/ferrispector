#!/usr/bin/env python3
"""Modo, veredicto y eventos para ICAP y el milter de Postfix.

El modo por defecto es ``audit``. ``block`` niega la transferencia.
``off`` deja pasar sin clasificar. El rollback restaura el modo anterior.
Los eventos no llevan rutas, nombres, URL, destinatarios ni contenido.
"""

from __future__ import annotations

import hashlib
import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from classifier import classify

INTEGRATION = "b89_ferrispector"
EVENT_TYPE = "unmanaged_path"
DEFAULT_MODE = "audit"
MODES = ("audit", "block", "off")
CHANNELS = ("icap", "postfix_milter")
DISPOSITIONS = ("detected", "blocked")
SCHEMA = "b89.rabbitdlp.unmanaged-paths/1"

FORBIDDEN_EVENT_KEYS = {
    "path", "file_path", "file_name", "filename", "content", "url", "uri",
    "host", "recipient", "sender", "subject", "body", "matched", "secret",
    "original_path", "upload_path", "mail_from", "rcpt_to",
}

# Identificadores Wazuh asignados a esta fase. No usar otros.
WAZUH_IDS = {
    ("icap", "detected"): "101156",
    ("icap", "blocked"): "101157",
    ("postfix_milter", "detected"): "101158",
    ("postfix_milter", "blocked"): "101159",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def default_policy() -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "icap": {"mode": DEFAULT_MODE, "previousMode": None},
        "postfix_milter": {"mode": DEFAULT_MODE, "previousMode": None},
    }


def _channel_state(data: Mapping[str, Any] | None, channel: str) -> dict[str, Any]:
    raw = {}
    if isinstance(data, Mapping):
        nested = data.get(channel)
        if isinstance(nested, Mapping):
            raw = dict(nested)
        elif "mode" in data and data.get("channel") in (None, channel):
            raw = {"mode": data.get("mode"), "previousMode": data.get("previousMode")}
    mode = str(raw.get("mode") or DEFAULT_MODE)
    if mode not in MODES:
        raise ValueError("UNMANAGED_MODE_INVALID")
    previous = raw.get("previousMode")
    if previous is not None and previous not in MODES:
        raise ValueError("UNMANAGED_MODE_INVALID")
    return {"mode": mode, "previousMode": previous}


def normalize_policy(data: Mapping[str, Any] | None) -> dict[str, Any]:
    policy = default_policy()
    source = data or {}
    for channel in CHANNELS:
        policy[channel] = _channel_state(source, channel)
    return policy


def load_policy(path: Path | str | None) -> dict[str, Any]:
    if not path:
        return default_policy()
    policy_path = Path(path)
    if not policy_path.is_file():
        return default_policy()
    return normalize_policy(json.loads(policy_path.read_text(encoding="utf-8")))


def save_policy(policy: Mapping[str, Any], path: Path | str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(json.dumps(dict(policy), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(target)


def channel_mode(policy: Mapping[str, Any], channel: str) -> str:
    if channel not in CHANNELS:
        raise ValueError("UNMANAGED_CHANNEL_INVALID")
    return str(policy[channel]["mode"])


def set_mode(policy: dict[str, Any], channel: str, mode: str) -> dict[str, Any]:
    if channel not in CHANNELS:
        raise ValueError("UNMANAGED_CHANNEL_INVALID")
    if mode not in MODES:
        raise ValueError("UNMANAGED_MODE_INVALID")
    updated = normalize_policy(policy)
    current = updated[channel]["mode"]
    if current != mode:
        updated[channel]["previousMode"] = current
        updated[channel]["mode"] = mode
    return updated


def rollback_mode(policy: dict[str, Any], channel: str) -> dict[str, Any]:
    """Restaura el modo anterior del canal. Sin historial, vuelve a audit."""
    if channel not in CHANNELS:
        raise ValueError("UNMANAGED_CHANNEL_INVALID")
    updated = normalize_policy(policy)
    previous = updated[channel].get("previousMode") or DEFAULT_MODE
    if previous not in MODES:
        previous = DEFAULT_MODE
    updated[channel]["previousMode"] = updated[channel]["mode"]
    updated[channel]["mode"] = previous
    return updated


def decide(
    content: bytes,
    *,
    channel: str,
    mode: str,
    yr_path: str | None = None,
) -> dict[str, Any]:
    """Veredicto de una carga o un mensaje. ``allow`` indica si puede salir."""
    if channel not in CHANNELS:
        raise ValueError("UNMANAGED_CHANNEL_INVALID")
    if mode not in MODES:
        raise ValueError("UNMANAGED_MODE_INVALID")
    digest = sha256_bytes(content)
    verdict = {
        "allow": True,
        "disposition": None,
        "mode": mode,
        "channel": channel,
        "file_sha256": digest,
        "file_size_bytes": len(content),
        "rule_ids": [],
    }
    if mode == "off":
        return verdict
    rule_ids = classify(content, yr_path=yr_path)
    verdict["rule_ids"] = rule_ids
    if not rule_ids:
        return verdict
    if mode == "block":
        verdict["allow"] = False
        verdict["disposition"] = "blocked"
        return verdict
    verdict["disposition"] = "detected"
    return verdict


def event_from_verdict(verdict: Mapping[str, Any], *, endpoint: str | None = None) -> dict[str, Any] | None:
    disposition = verdict.get("disposition")
    channel = verdict.get("channel")
    if disposition not in DISPOSITIONS or channel not in CHANNELS:
        return None
    rule_ids = list(verdict.get("rule_ids") or [])
    event = {
        "integration": INTEGRATION,
        "event_type": EVENT_TYPE,
        "disposition": disposition,
        "channel": channel,
        "endpoint": endpoint or platform.node(),
        "file_sha256": verdict.get("file_sha256"),
        "file_size_bytes": verdict.get("file_size_bytes"),
        "yara_rule_id": rule_ids[0] if rule_ids else "",
        "matched_rule_ids": ",".join(rule_ids),
        "mode": verdict.get("mode"),
        "observed_at": utc_now(),
    }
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


def append_event(path: Path | str | None, event: Mapping[str, Any] | None) -> None:
    if not path or event is None:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(dict(event), separators=(",", ":"), ensure_ascii=True) + "\n")


def wazuh_id_for(event: Mapping[str, Any]) -> str:
    return WAZUH_IDS.get((str(event.get("channel")), str(event.get("disposition"))), "")
