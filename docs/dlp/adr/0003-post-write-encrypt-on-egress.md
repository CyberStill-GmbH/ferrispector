# 0003. Post-write encrypt-on-egress with age (X25519) as interim prevention

## Status

Accepted

## Date

2026-12-17

## Context

The pilot has to make a credential file unreadable when it reaches a USB drive or a Windows sync folder before a file-system minifilter, an Endpoint Security extension, or a Purview license is available. The endpoint must not be able to decrypt. Operators already need a format they can open with a standard tool if `rabbitdlp-protect` is not installed on the recovery workstation.

## Decision

Prevention in the pilot is encrypt-on-egress, off unless policy or a local install flag turns it on. `rabbitdlp-protect` writes age v1 (X25519, ChaCha20-Poly1305) to `<name>.rabbit` for a public recipient. The agent calls `check`, `protect`, and `extract-text` only. The private identity stays off the endpoint. The first well-formed recipient is pinned; a later different key is `RECIPIENT_PIN_MISMATCH` and does not replace the pin. On a removable drive, `--wipe` overwrites the plaintext before delete. That wipe is best-effort on flash. Windows covers USB, configured egress roots, and local mode `all` (watch roots, with system paths excluded). Linux covers removable filesystems via fanotify `FAN_CLOSE_WRITE`. macOS reports `MACOS_UNSUPPORTED`. Files already present when protection starts are not swept. A password-protected or RAR/7z file is `egress_unreadable`, not a fake ciphertext.

## Consequences

The destination holds plaintext until the close or the watcher runs. A cloud client can upload that plaintext first. Old flash blocks can survive the wipe. This is not a pre-write deny ([ADR 0008](0008-prevention-strategy.md)). Encryption failure must surface as `file_protection` / rule 101127 so the plaintext left behind is visible to the SOC. Mode `all` can encrypt a new file inside a watch root; it is a local Windows switch, not a console mode.

## Alternatives considered

- **Delete the file instead of encrypting.** Rejected. The company could not recover a legitimate copy, and deletion is easy to confuse with a failed copy.
- **A proprietary container.** Rejected. Recovery would depend on this binary. Age is interoperable.
- **Ship only USB read-only or block.** Kept as an additional Windows control, not a replacement. It does not cover a sync folder, and it does not tell the SOC which file was sensitive.
