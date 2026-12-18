# Browser uploads and paste

Phase 2 channel for Edge and Chrome. A force-installed extension intercepts file
uploads and pastes on WhatsApp Web, Telegram Web, Drive, and Dropbox, then asks
a native-messaging host for a verdict. The host is a separate component: it does
not import or edit `ferrispector.ps1` or `ferrispector.py`.

Purview is not used. Microsoft 365 E5 is not required.

## Modes

The shipped policy is **audit**. A match is recorded and the bytes still leave.

| Mode | Match | Destination |
|---|---|---|
| `audit` (default) | `disposition=detected` | Receives the bytes |
| `block` | `disposition=blocked` | Receives no bytes |
| `off` | No inspection | Receives the bytes |

`rollback` restores the previous mode, or `audit` if none was stored.

A local exception (`file_sha256`, channel `browser`, `expires_at`) allows the
transfer and records `allowed_by_exception`. `protectOnAllow` records
`encrypted` for the shared event vocabulary; this channel does not write a
`.rabbit` file, because the destination is a web service.

## Events

Every line sets `integration` to `b89_ferrispector`. Events carry host, rule id,
SHA-256, extension, size, time, `site_class`, `browser_action`, and
`disposition`. They do not carry a path, a file name, a URL, or content.

| Disposition | `event_type` | Wazuh |
|---|---|---|
| detected | `match` | 101110 / 101111 |
| blocked | `channel_block` | 101131 |
| allowed by exception | `channel_exception` | 101132 |
| encrypted | `channel_encrypted` | 101133 |

Rule 101130 is left free for the text-fingerprint work on another branch.

## Layout

| Path | Role |
|---|---|
| `extension/` | Manifest V3 extension |
| `native_host/` | Native messaging host and launchers |
| `rabbitdlp_browser.py` | Decision, classification, frames, events |
| `policy/browser-channel.json` | Default audit policy |
| `install_native_host.py` | Writes the per-user native-messaging manifest |

## Tests

```sh
python -m unittest discover -s dlp/tests -p "test_browser_channel.py" -v
```

The suite drives the decision path and the native-messaging host for all four
sites. A synthetic GitHub token is recorded in audit and denied in block; the
test destination then holds no bytes. When Chrome is installed, the same file
loads the unpacked extension against local HTTPS pages mapped to those hosts.

## What a managed browser still has to do

- Force-install the extension (`ExtensionInstallForcelist` for Chrome and Edge).
- Register `com.rabbitdlp.browser` as a machine native-messaging host.
- Point `events.jsonl` at the directory the Wazuh agent already reads.
- Prove a real WhatsApp Web, Telegram Web, Drive, or Dropbox upload on that
  managed profile. The local harness is not that field test.
