#!/usr/bin/env python3
"""Write the Chrome/Edge native-messaging manifest for this user or machine.

Does not change browser policies and does not force-install the extension.
A managed browser still needs ExtensionInstallForcelist and the native host
registered by the administrator.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rabbitdlp_browser as browser  # noqa: E402


def host_binary() -> Path:
    native = HERE / "native_host"
    if os.name == "nt":
        return native / "rabbitdlp-browser-host.cmd"
    return native / "rabbitdlp-browser-host"


def manifest_dirs(browser_name: str) -> list[Path]:
    home = Path.home()
    if sys.platform == "darwin":
        if browser_name == "edge":
            return [home / "Library/Application Support/Microsoft Edge/NativeMessagingHosts"]
        return [home / "Library/Application Support/Google/Chrome/NativeMessagingHosts"]
    if os.name == "nt":
        return []
    if browser_name == "edge":
        return [home / ".config/microsoft-edge/NativeMessagingHosts"]
    return [
        home / ".config/google-chrome/NativeMessagingHosts",
        home / ".config/chromium/NativeMessagingHosts",
    ]


def write_manifest(directory: Path, host_path: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"{browser.HOST_NAME}.json"
    payload = {
        "name": browser.HOST_NAME,
        "description": "RabbitDLP browser channel native host",
        "path": str(host_path.resolve()),
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{browser.EXTENSION_ID}/"],
    }
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--browser", choices=("chrome", "edge"), default="chrome")
    parser.add_argument("--dir", help="Override the NativeMessagingHosts directory")
    parser.add_argument("--host", help="Absolute path to the native host launcher")
    args = parser.parse_args(argv)
    host_path = Path(args.host) if args.host else host_binary()
    if not host_path.is_file():
        print("HOST_MISSING", file=sys.stderr)
        return 1
    if os.name != "nt":
        host_path.chmod(host_path.stat().st_mode | 0o111)
    directories = [Path(args.dir)] if args.dir else manifest_dirs(args.browser)
    if not directories:
        print("WINDOWS_HKCU_REQUIRED", file=sys.stderr)
        return 2
    for directory in directories:
        written = write_manifest(directory, host_path)
        print(written)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
