# 0008. Prevention strategy: Purview Endpoint DLP where licensed, native pre-write hooks otherwise

## Status

Superseded

Superseded by [ADR 0030](0030-native-blocks-instead-of-purview.md). The license-first Purview gate is no longer the prevention path.

## Date

2026-12-17

## Context

Encrypt-on-egress ([ADR 0003](0003-post-write-encrypt-on-egress.md)) runs after the destination has the bytes. Commercial endpoint DLP denies the write. Building a Windows minifilter requires attestation signing and an EV certificate. A macOS Endpoint Security extension needs an Apple entitlement and notarization. Microsoft Purview Endpoint DLP already denies USB, network share, cloud upload, clipboard, and print on Windows and macOS where the tenant has E5, E5 Compliance, or Business Premium with the add-on. Exchange transport rules, which this repo does ship as a script, work on Business Standard and above and do not need that add-on. They are server-side and they do not see a file that never enters Exchange.

## Decision

Ask which license the tenant holds before writing a native hook. If Purview Endpoint DLP is licensed, use it for the Windows and macOS channels it actually blocks, map RabbitDLP rules to its sensitive-information types, and ingest its alerts. If it is not licensed, build native pre-write controls in the order in [ROADMAP.md](../ROADMAP.md) phase 2: Outlook `OnMessageSend`, a browser extension, Linux fanotify permission events plus USBGuard ([ADR 0013](0013-linux-fanotify-and-usbguard.md)), macOS Endpoint Security, and a Windows minifilter last. Encrypt-on-egress remains the fallback for media and for "allow but protect". Every new control ships in audit mode first, with a per-channel off switch. A user-initiated Purview override does not count as a B89 exception ([ADR 0012](0012-managed-exceptions.md)).

## Consequences

Phase 2 starts with a license check, not with a driver. RabbitDLP does not promise to block Outlook, browsers, SMB, clipboard, or print today. Linux coverage is still ours even when Purview is present, because Purview does not cover those agents. Two classifiers must eventually agree; until the shared Rust library exists, a Purview type and a YARA rule can diverge.

## Alternatives considered

- **Build only native hooks and ignore Purview.** Rejected where the license is already paid. The driver work is larger than an ingestion pipeline, and it needs the same signing program Purview already has.
- **Buy Purview and retire RabbitDLP.** Rejected. The SOC queue, custom YARA rules, Linux USB encryption, and the fingerprint catalog are not what that license deploys.
- **Treat encrypt-on-egress as the final control.** Rejected. It does not stop a reader who copies the plaintext in the window before replacement, and it does not cover channels that never write a destination file.
