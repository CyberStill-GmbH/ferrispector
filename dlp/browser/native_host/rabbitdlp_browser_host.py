#!/usr/bin/env python3
"""Chrome/Edge native-messaging host for the RabbitDLP browser channel.

Reads length-prefixed JSON from stdin and writes length-prefixed JSON to stdout.
The process does not log paths or content. Policy defaults to audit.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import rabbitdlp_browser as browser  # noqa: E402


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="RabbitDLP browser native messaging host")
    parser.add_argument("--policy", default=os.environ.get("RABBITDLP_BROWSER_POLICY"))
    parser.add_argument("--events", default=os.environ.get("RABBITDLP_BROWSER_EVENTS"))
    parser.add_argument("--endpoint", default=os.environ.get("RABBITDLP_BROWSER_ENDPOINT"))
    return parser.parse_args(argv)


def resolve_paths(args: argparse.Namespace) -> tuple[Path, Path]:
    data = browser.default_data_dir()
    policy = Path(args.policy) if args.policy else data / "browser-channel.json"
    events = Path(args.events) if args.events else data / "events.jsonl"
    return policy, events


def serve(stdin, stdout, channel: browser.BrowserChannel) -> None:
    while True:
        try:
            message = browser.read_native_message(stdin)
        except (ValueError, OSError):
            browser.write_native_message(stdout, {"ok": False, "error_code": "NATIVE_FRAME_INVALID"})
            return
        if message is None:
            return
        try:
            reply = channel.handle(message)
        except ValueError as exc:
            reply = {"ok": False, "allow": channel.policy.get("mode") != "block", "error_code": str(exc)}
        except Exception:
            reply = {
                "ok": False,
                "allow": channel.policy.get("mode") != "block",
                "error_code": "HOST_INTERNAL",
            }
        browser.write_native_message(stdout, reply)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    policy, events = resolve_paths(args)
    channel = browser.BrowserChannel(policy_path=policy, events_path=events, endpoint=args.endpoint)
    serve(sys.stdin.buffer, sys.stdout.buffer, channel)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
