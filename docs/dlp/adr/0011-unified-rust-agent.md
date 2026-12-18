# 0011. Unified Rust agent embedding the engine

## Status

Proposed

## Date

2026-12-17

## Context

Windows is a PowerShell 5.1 script. macOS and Linux are a Python 3 script. Both start `yr` once per file. A mail add-in or a browser extension cannot reuse that process. The scripts are readable and replaceable by a local administrator, and the only signal is a missing heartbeat ([ADR 0007](0007-wazuh-event-transport.md)). Phase 4 of [ROADMAP.md](../ROADMAP.md) asks for one agent, a watchdog, and protected configuration. `yr scan --scan-archives` exists in this fork and the agent does not call it; extraction is a second binary.

## Decision

Propose one `rabbitdlp-agent` service written in Rust that links the Ferrispector library from this repository instead of spawning `yr` for every file. The same library is the verdict function for the Outlook add-in backend and the browser extension's native host. `rabbitdlp-protect` either folds into that binary or stays a small helper the service starts. The PowerShell and Python agents remain the supported implementation until this service meets the current contract tests: policy ack, redacted events, recipient pin, and the package manifest. No code in this proposal is a commitment to delete the scripts in the same release.

## Consequences

One scan implementation instead of two, at the cost of a Rust runtime on every endpoint and a new packaging layout the contract must accept. Subprocess startup cost goes away; memory use of an embedded compiler does not, and there is no measurement yet (`NFR-PERF-004`). Tamper resistance still needs a design for how a user-mode service detects that its own files changed. Cutting over a fleet means the updater has to replace a script package with a binary package without dropping enrollment.

## Alternatives considered

- **Keep both scripts and add a shared CLI they both call.** Smaller, and it does not give the add-in an in-process library. Rejected as the end state. Acceptable as a stepping stone.
- **Embed upstream YARA-X and shell out for `dlp` rules.** Rejected. [ADR 0001](0001-fork-yara-x-engine.md) put the validators in this fork so there is one scanner.
- **A kernel driver as the only agent.** Rejected. Linux and the add-in would still need a user-mode classifier, and the driver is the largest signing problem in phase 2.
