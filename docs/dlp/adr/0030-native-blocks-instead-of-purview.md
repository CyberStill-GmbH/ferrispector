# 0030. Native channel blocks; Purview is not the prevention path

## Status

Accepted

## Date

2026-12-18

## Context

[ADR 0008](0008-prevention-strategy.md) said to ask which Microsoft license the tenant holds, and to use Purview Endpoint DLP for Windows and macOS channels when that license is present. The shipping controls on this branch do not call Purview. Exchange transport rules inspect mail without a Purview license. The browser script blocks sites through browser policy. USB read-only or block uses the local Windows removable-storage policy. Linux and Windows encrypt-on-egress run after the write ([ADR 0003](0003-post-write-encrypt-on-egress.md)). Phase-2 work that is still on open pull requests builds native hooks: Outlook `OnMessageSend`, a browser extension, Linux fanotify plus USBGuard, macOS Endpoint Security, and a Windows minifilter. Those pull request descriptions say the native path is used and Purview is not. [FR-CHN-015](../requirements/FUNCTIONAL.md) still lists Purview ingestion as Planned. No Purview client, alert ingest, or sensitive-information-type map is in `dlp/`.

## Decision

RabbitDLP prevention uses native controls. It does not wait for a Purview license check, and it does not hand Windows or macOS channels to Purview. The controls that ship on this branch are encrypt-on-egress, Windows USB policy, browser site block, and Exchange transport rules. A later native hook ships in audit mode first, with block and off, and keeps encrypt-on-egress as the fallback when the hook cannot deny. Purview may still exist in a tenant. RabbitDLP does not ingest its alerts and does not map rules onto its types in this tree. This record supersedes the license-first gate in ADR 0008. Encrypt-on-egress remains post-write until a native hook is merged.

## Consequences

A tenant without E5 can still run the shipping controls. Two classifiers do not have to agree with Purview, because Purview is not on the path. Phase-2 native hooks stay on their own pull requests until they merge; this record does not claim those hooks are on `rabbitdlp/consolidate`. Linux coverage stays a RabbitDLP concern, which ADR 0008 already required even when Purview was present.

## Alternatives considered

- **Keep ADR 0008 and integrate Purview where licensed.** Rejected by the phase-2 work. The open channel pull requests implement native blocks and state that Purview is not used.
- **Buy Purview and retire RabbitDLP.** Rejected. The SOC queue, the YARA rules, Linux USB encryption, and the fingerprint catalog are not what that license deploys.
- **Treat encrypt-on-egress as the final control.** Rejected. It leaves plaintext on the destination until the close or the watcher runs.
