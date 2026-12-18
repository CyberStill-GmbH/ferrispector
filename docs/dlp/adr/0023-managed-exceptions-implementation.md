# 0023. Managed exceptions implementation: signed grants verified offline

## Status

Accepted

## Date

2026-12-18

## Context

[ADR 0012](0012-managed-exceptions.md) proposes admin-only, time-bound exceptions that the endpoint can verify without the control plane. [FR-FLT-015](../requirements/FUNCTIONAL.md) requires that grant. The B89 prevention note (`b89-secops` `docs/31-rabbitdlp-plan-prevencion.md`) limits issuance to `b89.platform.admin`, scopes the grant to a device and a document or rule and a channel, proposes a five-minute lifetime, and requires that another device, channel, or file stay blocked. The current PowerShell and Python agents do not read exceptions, and this change does not edit those scripts. Phase 2 channel hooks already distinguish `allowed_by_exception` in their own event streams.

## Decision

Ship an offline verifier in `dlp/endpoint/managed_exceptions.py`. A grant is a JSON object with schema `b89.rabbitdlp.exception/1`. The signed fields are `schema`, `exception_id`, `issuer_role`, `actor`, `device_id`, `document_sha256`, `rule_id`, `channel`, `not_before`, `not_after`, and `revoked`. The signature is Ed25519 over the canonical JSON of those fields (sorted keys, no extra whitespace). The endpoint pins the first well-formed 32-byte public key, the same way it pins an age recipient, and rejects a later different key.

The default decision is enforcement. A grant is honored only when all of the following hold: the shape is valid, the signature matches the pinned key, `issuer_role` is `b89.platform.admin`, the grant is not revoked, the local clock is inside `[not_before, not_after)`, the `device_id` matches, the `channel` matches, and every content scope present on the grant (`document_sha256` and/or `rule_id`) matches the transfer. At least one of document or rule is required. A wildcard device is rejected. Lifetime longer than 24 hours is rejected. The console default remains five minutes (`DEFAULT_LIFETIME_SECONDS = 300`). Expired grants, missing keys, bad signatures, and wrong scope fail closed: the transfer stays under the current policy.

There is no endpoint UI that issues a grant. `issue_grant` exists so tests and a future console can produce objects; the private seed does not belong on the endpoint. Audit events carry `exception_id`, channel, SHA-256, rule id, and a reason code. They do not carry a path, a file name, or document content.

Wazuh ids reserved for this feature, and used only here:

| Id | Event |
|---|---|
| 101148 | `allowed_by_exception` |
| 101149 | `exception_expired` (also revoked) |
| 101150 | `exception_bad_signature` (also missing pin, malformed, non-admin issuer) |
| 101151 | `exception_wrong_scope` |

The PowerShell and Python agents, the package builders, and the control-plane console are unchanged. Channel hooks can call `decide()` when they are wired.

## Consequences

A laptop that cannot reach the API still honors a cached grant until `not_after`, and stops at expiry with no round trip. Offline expiry is only as honest as the endpoint clock, as ADR 0012 already records. A local administrator who replaces the agent can ignore the object; the signature stops a modified grant from being accepted by an intact verifier. The exception signing key is a second custody problem next to the age identity. Until the agents or the phase-2 hooks load this module, a shipped package still enforces with no exception path. `docs/dlp/adr/README.md` is owned by other open pull requests and is not updated here, so the documentation index test will fail until that index lists this file.

## Alternatives considered

- **Honor an unsigned local allow-list.** Rejected. ADR 0012 already rejected that file: it is not time-bound and the SOC cannot see the issuer.
- **Check the control plane on every file.** Rejected. An exception that fails open when the API is down is a bypass; one that fails closed strands the user the grant was for.
- **Put the verifier only in the future Rust agent.** Rejected for this change. The current Unix tests and the phase-2 Python hooks can import a stdlib module now. The Rust agent can call the same grant format later.
- **HMAC with a secret stored on the endpoint.** Rejected. A local administrator could read that secret and forge a grant. Ed25519 lets the endpoint keep only the public key.
