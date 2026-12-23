# 0042. Shipping agents stay PowerShell on Windows and Python on Unix

## Status

Accepted

## Date

2026-12-18

## Context

[ADR 0011](0011-unified-rust-agent.md) proposes one Rust service that embeds the engine. That record is Proposed. This branch still ships `ferrispector.ps1` on Windows and `ferrispector.py` on Linux and macOS. Both start `yr` per file and call `rabbitdlp-protect` for extraction and encryption. Windows runs as a scheduled task as SYSTEM. Linux uses systemd. macOS uses launchd.

## Decision

The supported endpoint agents on this branch are the PowerShell script on Windows and the Python script on Linux and macOS. They share the policy document, the event schema, the recipient pin, and the package manifest. A change that edits one agent has to keep the other on the same contract, unless the change is OS-specific. The Rust agent does not replace these scripts until it meets the contract tests named in ADR 0011.

## Consequences

Two implementations can drift. Contract tests and the shared policy fields are the check. A mail add-in or a browser host cannot call an in-process classifier from these scripts. That limit stays until ADR 0011 is implemented.

## Alternatives considered

- **Ship only the Python agent on Windows.** Rejected. The Windows package has no Python runtime requirement today, and the installer already registers PowerShell.
- **Replace both scripts with the Rust skeleton now.** Rejected. ADR 0011 keeps the scripts until the service meets the current contract.
