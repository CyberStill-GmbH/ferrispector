# 0036. The last applied policy stays in force when the control plane is unreachable

## Status

Accepted

## Date

2026-12-18

## Context

A laptop leaves the network. If the agent dropped enforcement until the next successful poll, a USB copy during that gap would be uninspected. [FR-POL-002](../requirements/FUNCTIONAL.md) requires the last stored policy to keep running after a restart, including encrypt-on-egress. The control plane lives in `b89-secops` ([ADR 0002](0002-split-endpoint-and-control-plane.md)).

## Decision

After a policy is applied and acknowledged, the agent stores that document locally. If a later poll fails, or the host restarts without the API, the agent keeps enforcing the last stored policy: enabled rules, fingerprint catalog, USB mode, and encrypt-on-egress. A failed poll emits `policy_sync_error` or `heartbeat_error`. It does not clear the stored policy and it does not fall back to an empty rule set. A body that fails local shape checks is not applied ([FR-POL-004](../requirements/FUNCTIONAL.md)).

## Consequences

A revoked rule stays active on an offline endpoint until a later successful policy replaces it. That is the cost of offline enforcement. The SOC sees the sync or heartbeat error while the endpoint is unreachable.

## Alternatives considered

- **Fail closed and stop scanning when the API is down.** Rejected. The gap is exactly when a laptop is most likely to copy a file to USB.
- **Fail open and disable encryption when the API is down.** Rejected. Offline would become a bypass.
