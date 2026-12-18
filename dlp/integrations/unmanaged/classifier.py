#!/usr/bin/env python3
"""Clasificador compartido para las rutas no gestionadas (ICAP y milter).

El agente Unix ya clasifica con ``yr scan`` y la política
``starter-credentials.yar``. Este módulo llama a ese mismo motor cuando el
binario está disponible. Si no lo está, aplica las seis reglas de credencial
activas por defecto de esa política, para que las pruebas locales no dependan
de un motor compilado. Los veredictos no incluyen el contenido coincidente.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
STARTER_POLICY = REPO / "dlp" / "endpoint" / "policy" / "starter-credentials.yar"
MAX_CLASSIFY_BYTES = 8 * 1024 * 1024

# Mismas seis familias que el agente enciende por defecto (DEFAULT_RULES).
DEFAULT_RULES = (
    "B89_CRED_PRIVATE_KEY_PEM",
    "B89_CRED_GITHUB_TOKEN",
    "B89_CRED_SLACK_TOKEN",
    "B89_CRED_GOOGLE_API_KEY",
    "B89_CRED_AZURE_STORAGE_KEY",
    "B89_CRED_OPENAI_API_KEY",
)
DEFAULT_RULE_SET = frozenset(DEFAULT_RULES)

# Patrones de starter-credentials.yar para esas seis reglas.
CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("B89_CRED_PRIVATE_KEY_PEM", re.compile(rb"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("B89_CRED_GITHUB_TOKEN", re.compile(rb"gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{22,255}")),
    ("B89_CRED_SLACK_TOKEN", re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,150}")),
    ("B89_CRED_GOOGLE_API_KEY", re.compile(rb"AIza[0-9A-Za-z_-]{35}")),
    ("B89_CRED_AZURE_STORAGE_KEY", re.compile(rb"AccountKey=[A-Za-z0-9+/=]{40,128}", re.IGNORECASE)),
    ("B89_CRED_OPENAI_API_KEY", re.compile(rb"sk-proj-[A-Za-z0-9_-]{20,256}|sk-[A-Za-z0-9]{32,256}")),
)


def find_yr() -> str | None:
    """Localiza el motor que usa el agente: variable, PATH o el binario del árbol."""
    for candidate in (
        os.environ.get("RABBITDLP_YR", "").strip(),
        os.environ.get("RABBITDLP_FORK_YR", "").strip(),
        shutil.which("yr") or "",
        str(REPO / "target" / "release" / "yr"),
        str(REPO / "target" / "debug" / "yr"),
    ):
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def classify_with_patterns(content: bytes) -> list[str]:
    sample = content[:MAX_CLASSIFY_BYTES]
    found: list[str] = []
    for rule_id, pattern in CREDENTIAL_PATTERNS:
        if pattern.search(sample):
            found.append(rule_id)
    return found


def classify_with_yr(content: bytes, yr_path: str, rules_path: Path | None = None) -> list[str] | None:
    """Escanea con el mismo ``yr`` del agente. None si el motor falla."""
    policy = Path(rules_path) if rules_path else STARTER_POLICY
    sample = content[:MAX_CLASSIFY_BYTES]
    handle = tempfile.NamedTemporaryFile(prefix="rabbitdlp-cls-", suffix=".bin", delete=False)
    scan_path = Path(handle.name)
    try:
        handle.write(sample)
        handle.close()
        result = subprocess.run(
            [yr_path, "scan", "--output-format=ndjson", "-m", "-g", str(policy), str(scan_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        if result.returncode:
            return None
        found: set[str] = set()
        for line in result.stdout.splitlines():
            if not line.strip():
                continue
            payload = json.loads(line)
            for item in payload.get("rules", []):
                identifier = item.get("identifier") or item.get("id")
                if identifier in DEFAULT_RULE_SET:
                    found.add(identifier)
        return [rule_id for rule_id in DEFAULT_RULES if rule_id in found]
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return None
    finally:
        try:
            scan_path.unlink(missing_ok=True)
        except OSError:
            pass


def classify(content: bytes, *, yr_path: str | None = None, rules_path: Path | None = None) -> list[str]:
    """Devuelve los identificadores de regla, nunca el texto coincidente."""
    engine = find_yr() if yr_path is None else yr_path
    if engine:
        found = classify_with_yr(content, engine, rules_path=rules_path)
        if found is not None:
            return found
    return classify_with_patterns(content)
