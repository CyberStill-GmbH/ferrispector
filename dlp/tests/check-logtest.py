#!/usr/bin/env python3
"""Compare wazuh-logtest output with the expected rule ID per event.

    python dlp/tests/check-logtest.py LOGTEST_OUTPUT EXPECTED

EXPECTED has one line per event: a rule ID, ``none``/``0`` (no alert or a level-0 rule),
``!ID`` (any rule except ID) or ``ID|ID`` (alternatives).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    text = Path(argv[0]).read_text(encoding="utf-8", errors="replace")
    blocks = text.split("**Phase 1: Completed pre-decoding.")[1:]
    expected = [line.strip() for line in Path(argv[1]).read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(blocks) != len(expected):
        print(text[-3000:])
        print(f"FAIL  logtest processed {len(blocks)} events; expected {len(expected)}")
        return 1
    failures = []
    for index, (block, want) in enumerate(zip(blocks, expected), start=1):
        match = re.search(r"id: '(\d+)'\s+level: '(\d+)'", block)
        got = match.group(1) if match else "none"
        if want in ("none", "0"):
            ok = match is None or match.group(2) == "0"
        elif want.startswith("!"):
            ok = got != want[1:]
        elif "|" in want:
            ok = got in want.split("|")
        else:
            ok = got == want
        if not ok:
            failures.append(f"case {index:02d}: expected {want}, got {got}")
    for failure in failures:
        print(f"FAIL  {failure}")
    print(f"{'OK  ' if not failures else 'FAIL'}  {len(expected) - len(failures)}/{len(expected)} cases")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
