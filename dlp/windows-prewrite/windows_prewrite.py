#!/usr/bin/env python3
"""Puente de política y simulador del minifiltro de Windows.

El .sys de producción no se carga sin firma de atestación. Este proceso aplica
audit/block/off, habla el mismo veredicto que el diseño del driver y, si el
driver no está cargado, deja el cifrado posterior a la escritura como respaldo.
Los eventos no llevan ruta, nombre ni contenido.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

MODES = ("audit", "block", "off")
RESULTS = ("detected", "blocked", "allowed_by_exception", "encrypted")
CHANNELS = ("removable", "egress")
DETECT_ONLY_RULE = "B89_SECRET_SHORT_PASSWORD"
DEFAULT_RULES = (
    "B89_CRED_PRIVATE_KEY_PEM", "B89_CRED_GITHUB_TOKEN", "B89_CRED_SLACK_TOKEN",
    "B89_CRED_GOOGLE_API_KEY", "B89_CRED_AZURE_STORAGE_KEY", "B89_CRED_OPENAI_API_KEY",
)
BUILTIN_PATTERNS = (
    ("B89_CRED_PRIVATE_KEY_PEM", re.compile(rb"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("B89_CRED_GITHUB_TOKEN", re.compile(rb"gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{22,255}")),
    ("B89_CRED_SLACK_TOKEN", re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,150}")),
    ("B89_CRED_GOOGLE_API_KEY", re.compile(rb"AIza[0-9A-Za-z_-]{35}")),
    ("B89_CRED_AZURE_STORAGE_KEY", re.compile(rb"AccountKey=[A-Za-z0-9+/=]{40,128}", re.I)),
    ("B89_CRED_OPENAI_API_KEY", re.compile(rb"sk-proj-[A-Za-z0-9_-]{20,256}|sk-[A-Za-z0-9]{32,256}")),
)
MAX_CLASSIFY_BYTES = 8 * 1024 * 1024
FORBIDDEN_EVENT_KEYS = (
    "path", "file_path", "filepath", "filename", "file_name", "full_path",
    "content", "body", "destination", "source_path",
)
DRIVER_DIR = Path(__file__).resolve().parent / "driver"
CANNOT_LOAD_WITHOUT_ATTESTATION = (
    "rabbitdlp_minifilter.sys without a Microsoft attestation or WHCP signature",
    "an unsigned driver, or a driver signed only with an Authenticode certificate",
    "a test-signed driver on a Secure Boot or HVCI production host",
    "an attestation-signed driver published to Windows Update for retail audiences",
)


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def builtin_rule_ids(data: bytes):
    return [rule for rule, pattern in BUILTIN_PATTERNS if pattern.search(data)]


def classify_bytes(data: bytes, enabled=None):
    enabled_set = set(enabled or DEFAULT_RULES)
    found = [rule for rule in builtin_rule_ids(data) if rule in enabled_set and rule != DETECT_ONLY_RULE]
    sample = data[:MAX_CLASSIFY_BYTES]
    return {
        "sha256": sha256_bytes(data if len(data) <= MAX_CLASSIFY_BYTES else sample),
        "size": len(data),
        "extension": "",
        "rules": found,
        "classified": bool(found),
    }


def classify_path(path, enabled=None, yr_path=None, rules_path=None):
    path = Path(path)
    try:
        data = path.read_bytes()
    except OSError:
        return None
    info = classify_bytes(data, enabled)
    info["extension"] = path.suffix.lower()[:24]
    if yr_path and rules_path and Path(yr_path).is_file() and Path(rules_path).is_file():
        result = subprocess.run(
            [str(yr_path), "scan", "--compiled-rules", "--output-format=ndjson",
             "-m", "-g", str(rules_path), str(path)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, check=False)
        if result.returncode == 0:
            found = [item["identifier"] for line in result.stdout.splitlines() if line.strip()
                     for item in json.loads(line).get("rules", [])]
            enabled_set = set(enabled or DEFAULT_RULES)
            found = [rule for rule in found if rule in enabled_set and rule != DETECT_ONLY_RULE]
            if found:
                info["rules"] = found
                info["classified"] = True
    return info


def parse_expiry(value):
    if not value:
        return None
    text = str(value).replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def exception_allows(exceptions, file_hash, channel, now=None):
    """Una concesión vigente cubre hash y canal. No se consulta ninguna ruta."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    for item in exceptions or ():
        if not isinstance(item, dict):
            continue
        if item.get("file_sha256") != file_hash:
            continue
        granted = item.get("channel") or "any"
        if granted not in ("any", channel, "windows_usb", "windows_egress"):
            continue
        if granted == "windows_usb" and channel != "removable":
            continue
        if granted == "windows_egress" and channel != "egress":
            continue
        expiry = parse_expiry(item.get("expires_at"))
        if expiry is None:
            continue
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if expiry > now:
            return True
    return False


def decide(mode, classified, exception=False, driver_loaded=True, hook_can_deny=True):
    """Decisión pura. El cifrado es un respaldo posterior, no un veredicto de escritura."""
    if mode not in MODES:
        mode = "audit"
    if mode == "off" or not classified:
        return True, None
    if exception:
        return True, "allowed_by_exception"
    if mode == "audit":
        return True, "detected"
    if mode == "block" and driver_loaded and hook_can_deny:
        return False, "blocked"
    return True, "detected"


def event_payload(result, classification, channel, endpoint=None, policy_sha256=""):
    event = {
        "integration": "b89_ferrispector",
        "event_type": "windows_prewrite",
        "prevention_result": result,
        "protect_channel": channel,
        "endpoint": endpoint or platform.node(),
        "observed_at": utc_now(),
        "policy_sha256": policy_sha256,
    }
    if classification:
        event["file_sha256"] = classification.get("sha256", "")
        event["file_extension"] = classification.get("extension", "")
        event["file_size_bytes"] = classification.get("size", 0)
        rules = classification.get("rules") or []
        if rules:
            event["yara_rule_id"] = rules[0]
            event["matched_rule_ids"] = ",".join(rules)
    if result == "encrypted":
        event["protect_status"] = "encrypted"
        event["action_code"] = "ENCRYPTED"
    return event


def unavailable_event(endpoint=None, error_code="ATTESTATION_SIGNING_REQUIRED"):
    return {
        "integration": "b89_ferrispector",
        "event_type": "windows_prewrite_unavailable",
        "endpoint": endpoint or platform.node(),
        "error_code": error_code,
        "observed_at": utc_now(),
        "driver_loadable": False,
    }


def event_leaks(event, forbidden):
    blob = json.dumps(event, ensure_ascii=True)
    leaks = [item for item in forbidden if item and item in blob]
    leaks.extend(key for key in FORBIDDEN_EVENT_KEYS if key in event)
    return leaks


def write_event(path, event):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(event, separators=(",", ":"), ensure_ascii=True) + "\n")


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def probe(driver_sys=None):
    """Informa qué no se puede cargar. No intenta instalar un driver."""
    sys_path = Path(driver_sys) if driver_sys else DRIVER_DIR / "rabbitdlp_minifilter.sys"
    source = DRIVER_DIR / "rabbitdlp_minifilter.c"
    inf = DRIVER_DIR / "rabbitdlp_minifilter.inf"
    windows = platform.system() == "Windows"
    return {
        "os": platform.system(),
        "windows_host": windows,
        "driver_source_present": source.is_file() and inf.is_file(),
        "driver_binary_present": sys_path.is_file(),
        "driver_installed": False,
        "driver_loadable": False,
        "reason": "ATTESTATION_SIGNING_REQUIRED",
        "cannot_load": list(CANNOT_LOAD_WITHOUT_ATTESTATION),
        "fallback": "encrypt-on-egress",
        "default_mode": "audit",
        "modes": list(MODES),
    }


class PolicyBridge:
    """Puente de usuario: modos, excepciones, rollback y eventos redactados."""

    def __init__(self, config=None):
        self.config_path = None
        if isinstance(config, (str, Path)):
            self.config_path = Path(config)
            self.config = load_json(config, {})
        else:
            self.config = dict(config or {})
        self.previous_mode = None
        self.events = []

    @property
    def mode(self):
        mode = str(self.config.get("mode") or "audit")
        return mode if mode in MODES else "audit"

    @property
    def driver_loaded(self):
        return bool(self.config.get("driverLoaded"))

    def events_path(self):
        return self.config.get("eventsPath")

    def emit(self, event):
        self.events.append(event)
        path = self.events_path()
        if path:
            write_event(path, event)

    def enabled_rules(self):
        return self.config.get("enabledRuleIds") or list(DEFAULT_RULES)

    def exceptions(self):
        path = self.config.get("exceptionsPath")
        if path:
            data = load_json(path, [])
            return data if isinstance(data, list) else data.get("exceptions") or []
        return self.config.get("exceptions") or []

    def set_mode(self, mode):
        if mode not in MODES:
            raise ValueError(mode)
        self.previous_mode = self.mode
        self.config["mode"] = mode
        self._persist()

    def rollback(self):
        """Vuelve al modo anterior. Si no hay anterior, apaga el canal."""
        target = self.previous_mode if self.previous_mode in MODES else "off"
        self.config["mode"] = target
        self.previous_mode = None
        self._persist()
        return target

    def _persist(self):
        if self.config_path:
            self.config_path.write_text(json.dumps(self.config, indent=2) + "\n", encoding="utf-8")

    def handle_write(self, buffer, channel, extension="", hook_can_deny=True):
        if channel not in CHANNELS:
            return True, None, None
        classification = classify_bytes(buffer, self.enabled_rules())
        classification["extension"] = (extension or "")[:24]
        allowed_exception = exception_allows(
            self.exceptions(), classification["sha256"], channel)
        allow, result = decide(
            self.mode, classification["classified"], allowed_exception,
            self.driver_loaded, hook_can_deny)
        if result:
            self.emit(event_payload(
                result, classification, channel,
                policy_sha256=self.config.get("policySha256", "")))
        return allow, result, classification

    def encrypt_fallback(self, path, classification, channel):
        """Cifrado posterior: el destino ya recibió bytes porque el driver no negó."""
        path = Path(path)
        protect = self.config.get("protectPath")
        recipient = self.config.get("recipient")
        if not classification or not classification.get("classified"):
            return None
        if exception_allows(self.exceptions(), classification["sha256"], channel):
            return "allowed_by_exception"
        if not protect or not recipient or not Path(protect).is_file():
            return None
        arguments = [str(protect), "protect", "--recipient", recipient,
                     "--expect-sha256", classification["sha256"], "--in", str(path)]
        if channel == "removable":
            arguments.append("--wipe")
        if str(protect).endswith(".py"):
            arguments = [sys.executable, *arguments]
        result = subprocess.run(
            arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, check=False)
        status = "failed"
        answer = {}
        try:
            answer = json.loads(result.stdout.strip().splitlines()[-1])
            status = answer.get("status") or status
        except (ValueError, IndexError):
            answer = {}
        if status in ("encrypted", "ok"):
            payload = event_payload(
                "encrypted", classification, channel,
                policy_sha256=self.config.get("policySha256", ""))
            payload["protected_sha256"] = answer.get("protected_sha256", "")
            self.emit(payload)
            return "encrypted"
        return "failed"


class MinifilterSimulator:
    """Modelo en usuario de IRP_MJ_CREATE + IRP_MJ_WRITE. No carga un driver."""

    def __init__(self, bridge, root):
        self.bridge = bridge
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.attached = True

    def dest(self, name):
        return self.root / name

    def copy_bytes(self, name, data, channel="removable", paging_io=False):
        """CREATE vacío y WRITE. En block con driver simulado, WRITE denegado no deja bytes."""
        if self.bridge.mode == "off" or not self.attached:
            self.dest(name).write_bytes(data)
            return {"allow": True, "result": None, "destination_bytes": data}

        path = self.dest(name)
        path.write_bytes(b"")
        hook_can_deny = not paging_io
        allow, result, classification = self.bridge.handle_write(
            data, channel, Path(name).suffix.lower(), hook_can_deny=hook_can_deny)
        if not allow:
            # El IRP se completa con ACCESS_DENIED: el destino no recibe el búfer.
            if path.exists() and path.stat().st_size == 0:
                path.unlink()
            return {
                "allow": False,
                "result": result,
                "classification": classification,
                "destination_bytes": b"",
            }
        path.write_bytes(data)
        stored = path.read_bytes()
        if (result == "detected" and self.bridge.config.get("encryptFallback", True)
                and not self.bridge.driver_loaded):
            fallback = self.bridge.encrypt_fallback(path, classification, channel)
            if fallback == "encrypted":
                result = "encrypted"
                stored = path.read_bytes() if path.exists() else b""
        return {
            "allow": True,
            "result": result,
            "classification": classification,
            "destination_bytes": stored,
        }

    def unload(self):
        self.attached = False


def fallback_watch_copy(bridge, source, dest_dir, channel="egress"):
    """Sin driver: la copia ocurre y el puente clasifica después, con cifrado de respaldo."""
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / Path(source).name
    shutil.copy2(source, dest)
    classification = classify_path(dest, bridge.enabled_rules(),
                                   bridge.config.get("yrPath"), bridge.config.get("rulesPath"))
    if not classification or not classification.get("classified") or bridge.mode == "off":
        return {"allow": True, "result": None, "path": dest}
    if exception_allows(bridge.exceptions(), classification["sha256"], channel):
        bridge.emit(event_payload("allowed_by_exception", classification, channel,
                                  policy_sha256=bridge.config.get("policySha256", "")))
        return {"allow": True, "result": "allowed_by_exception", "path": dest}
    if bridge.mode == "audit" or not bridge.driver_loaded:
        bridge.emit(event_payload("detected", classification, channel,
                                  policy_sha256=bridge.config.get("policySha256", "")))
        fallback = None
        if bridge.config.get("encryptFallback", True):
            fallback = bridge.encrypt_fallback(dest, classification, channel)
        return {"allow": True, "result": fallback or "detected", "path": dest}
    return {"allow": True, "result": "detected", "path": dest}


def main(argv=None):
    parser = argparse.ArgumentParser(description="RabbitDLP Windows pre-write bridge")
    parser.add_argument("command", choices=("probe", "decide", "rollback"))
    parser.add_argument("--config")
    parser.add_argument("--mode", default="audit")
    parser.add_argument("--classified", action="store_true")
    parser.add_argument("--exception", action="store_true")
    parser.add_argument("--driver-loaded", action="store_true")
    parser.add_argument("--hook-can-deny", action="store_true", default=True)
    args = parser.parse_args(argv)
    if args.command == "probe":
        print(json.dumps(probe(), indent=2))
        return 0
    if args.command == "decide":
        allow, result = decide(
            args.mode, args.classified, args.exception, args.driver_loaded, args.hook_can_deny)
        print(json.dumps({"allow": allow, "result": result, "default_mode": "audit"}))
        return 0
    if not args.config:
        parser.error("rollback needs --config")
    bridge = PolicyBridge(args.config)
    print(json.dumps({"mode": bridge.rollback()}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
