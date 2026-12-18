# 0012. Managed exceptions: admin-only, time-bound, signed, and verifiable offline

## Status

Proposed

## Date

2026-12-17

## Context

People will need to move a file the policy would encrypt or, later, block. The B89 prevention plan (`b89-secops` `docs/31-rabbitdlp-plan-prevencion.md`) requires that only a platform admin grant or revoke that, without changing the endpoint's group. It proposes a short initial lifetime (five minutes in that note), scoped to a device and a document or rule and a channel, with actor, start, end, and revocation stored. A user-clicked "override" in Purview does not meet that rule. The agent must keep working on a laptop that cannot see the API, which is already how the last policy is cached ([FR-POL-002](../requirements/FUNCTIONAL.md)).

## Decision

Propose exceptions as signed objects delivered in the policy channel. The endpoint verifies the signature with a key it already pinned, checks device, scope, channel, and expiry locally, and stops honoring the object when it expires, with no extra round trip. The admin console is the only issuer. There is no endpoint UI that grants an exception. Audit events must be able to say "allowed by exception" without including the document body (`FR-EVT-006`). Nothing in the current agents reads an exception.

## Consequences

Offline expiry is only as honest as the endpoint clock. A local admin who can replace the agent can ignore the object entirely; the signature stops a modified grant from being accepted by an intact agent, not a replaced one. Five minutes is a starting proposal from the control-plane note, not a measured value. The signing key for exceptions is a second custody problem next to the age identity ([FR-ENC-007](../requirements/FUNCTIONAL.md)).

## Alternatives considered

- **A local allow-list file an admin edits on the PC.** Rejected. It is not time-bound once the admin walks away, and the SOC cannot see who wrote it.
- **Purview user override.** Rejected as the B89 exception. It may still exist inside Purview for tenants that use [ADR 0008](0008-prevention-strategy.md). It is not this grant.
- **Online check on every file.** Rejected. The agent already has to enforce the last policy without the network. An exception that fails open when the API is down is a bypass; one that fails closed strands the user the grant was for.
