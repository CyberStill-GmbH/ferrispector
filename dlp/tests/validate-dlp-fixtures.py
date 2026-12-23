#!/usr/bin/env python3
"""Evaluate synthetic Ferrispector JSONL events against the DLP rule fields (101110-101139, 102200-102249).

Frequency rules (101114, 101116, 101118, 101120) need wazuh-logtest; this harness checks the base and child
field matches and the most specific rule each event should reach.
"""

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

here = Path(__file__).resolve().parent
root = ET.parse(here.parent / "integrations" / "wazuh" / "rules" / "rabbitdlp_rules.xml").getroot()


def fields(rule_id: str) -> dict:
    rule = root.find(f"rule[@id='{rule_id}']")
    if rule is None:
        raise SystemExit(f"Missing DLP rule {rule_id}")
    return {field.attrib["name"]: re.compile(field.text or "") for field in rule.findall("field")}


def matches(rule_id: str, event: dict) -> bool:
    return all(pattern.search(str(event.get(name, ""))) for name, pattern in fields(rule_id).items())


def telemetry(event: dict) -> str:
    """Scan summary and local storage health (101123-101125)."""
    if matches("101123", event):
        return "101124" if matches("101124", event) else "101123"
    return "101125" if matches("101125", event) else ""


def classify(event: dict) -> str:
    if telemetry(event):
        return telemetry(event)
    if matches("101110", event):
        for child in ("101130", "101112", "101111"):
            if matches(child, event):
                return child
        return "101110"
    if matches("101126", event):
        return "101127" if matches("101127", event) else "101126"
    for rule_id in (
        "101113", "101115", "101117", "101119", "101121", "101122", "101128", "101129",
        "101131", "101132", "101133", "101134",
        "101135", "101136", "101137", "101138", "101139",
        "102200", "102201", "102202",
        "102203", "102204", "102205",
        "102206", "102207", "102208", "102209",
        "102210", "102211", "102212", "102213",
        "102214", "102215", "102216", "102217",
        "102222", "102223", "102224", "102225",
    ):
        if matches(rule_id, event):
            return rule_id
    if matches("102218", event):
        return "102218"
    if matches("102219", event):
        return "102219"
    if matches("102220", event):
        return "102220"
    if matches("102221", event):
        return "102221"
    return "-"


expected = [line.strip() for line in (here / "dlp-expected-rules.txt").read_text().splitlines() if line.strip()]
events = [json.loads(line) for line in (here / "dlp-cases.jsonl").read_text().splitlines() if line.strip()]
if len(events) != len(expected):
    raise SystemExit(f"Fixture count mismatch: {len(events)} events / {len(expected)} expectations")

failures = 0
for index, (event, wanted) in enumerate(zip(events, expected), start=1):
    got = classify(event)
    if got != wanted:
        failures += 1
        print(f"case {index:02d}: expected {wanted}, got {got}")
if failures:
    sys.exit(1)
print(f"PASS: {len(expected)} synthetic Ferrispector cases reach the expected DLP rule")
