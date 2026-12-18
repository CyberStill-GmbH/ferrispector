# 0037. Enrollment token comes from a hidden prompt or a root-only file

## Status

Accepted

## Date

2026-12-18

## Context

A one-time enrollment token on a process command line is visible in the process list and in shell history. The Unix agent already reads the token with a hidden prompt or from `--enrollment-token-file`. [FR-FLT-004](../requirements/FUNCTIONAL.md) requires that the token never appear on a command line, and that the control-plane URL is HTTPS with no user, password, query, or fragment.

## Decision

Enrollment reads the token from a hidden prompt or from a root-only file that is deleted after one read. The token is not an argument. The control-plane URL must be HTTPS and must not carry user info, a query, or a fragment. After enrollment the endpoint keeps a per-endpoint credential, not the one-time token. Config schema version 1 (`agent_token`) is refused; the agent runs only with schema version 2.

## Consequences

An installer or MDM wrapper has to write a file or answer a prompt. A script that passes the token on argv is outside this contract. Diagnostics must not print the token or the credential.

## Alternatives considered

- **Accept `--enrollment-token` on the command line for silent install.** Rejected. The process list would hold a live secret. Silent install can use a file.
- **Keep schema version 1 so older configs still start.** Rejected. Version 1 stored `agent_token`, which is the enrollment secret, not the per-endpoint credential.
