# 0028. Update channels: stable and beta rings, staged percentages, and health rollback

## Status

Accepted

## Date

2026-12-18

## Context

Phase 4 of [ROADMAP.md](../ROADMAP.md) asks for update channels: stable and beta rings, a staged rollout percentage, and automatic rollback when the heartbeat or acknowledgement rate drops. From product 1.3.0 the enrolled endpoint already pulls `GET /api/dlp/agent/update`, checks the ZIP SHA-256, and upgrades only to a newer version ([FR-FLT-005](../requirements/FUNCTIONAL.md)). That path has one catalog and no ring, no percentage, and no downgrade. The control plane that serves the catalog stays in `b89-secops` ([ADR 0002](0002-split-endpoint-and-control-plane.md)). This repository owns the endpoint updater and the decision rules the catalog must follow. A 200-endpoint MDM rollout is an exit criterion of Phase 4; it is not claimed here.

## Decision

Two rings exist: `stable` (default) and `beta`. The endpoint stores `update_ring` in its local config. A missing or unknown value is `stable`. The updater sends `X-RabbitDLP-Update-Ring` and, when present, `X-RabbitDLP-Agent-Id`. A stable endpoint is offered only a stable package. A beta endpoint is offered the beta package when one is published, otherwise the current stable package.

Each ring has a `current` package, an optional `previous` package, and a `rolloutPercent` from 0 to 100. Membership is a stable bucket: SHA-256 of `ring:version:endpoint_id`, first 32 bits modulo 100, included when the bucket is below the percentage. Raising the percentage only adds endpoints. An endpoint outside the percentage stays on `previous`. Percentage 0 offers no new package. Percentage 100 offers `current` to the whole ring.

The control plane measures heartbeat success and policy-acknowledgement success over a configured window. If either rate falls below that ring's configured threshold, and `previous` is still `accepted`, the ring is marked `rolledBack`. The catalog then offers `previous` with `rollback: true`. The updater installs that older package only when `rollback` is true. A silent downgrade without that flag is refused. SHA-256 of the ZIP is still checked against the catalog. Health rollback does not add a Wazuh rule id; existing heartbeat rules 101117 and 101118 stay the SOC signal for a missing heartbeat ([ADR 0007](0007-wazuh-event-transport.md)).

The reference implementation is `dlp/endpoint/update_channels.py`. `dlp/tests/test_update_channels.py` covers ring selection, percentage rollout, and the rollback trigger. `ferrispector.ps1`, `ferrispector.py`, and `.github/workflows/rabbitdlp-release.yaml` are unchanged.

## Consequences

Until `b89-secops` serves a catalog that applies these rules, a field endpoint still receives whatever single release the current API returns. The updater already sends the ring header and will install a rollback package when the catalog sets `rollback: true`. Operators can keep `previous` accepted so a rollback has a package to restore (`NFR-REL-005`). This change does not measure a fleet, does not run an MDM rollout, and does not prove heartbeat or acknowledgement rates on real hosts.

## Alternatives considered

- **Let each endpoint choose the newest package it can see.** Rejected. A beta build would leak onto the stable ring, and a staged percentage would not be enforceable.
- **Roll back only by publishing a higher version number that contains the old bits.** Rejected. The updater already compares dotted versions, and a fake bump hides which package is actually installed.
- **Add a new Wazuh id for channel rollback.** Rejected for this change. Rollback is a control-plane catalog action. A dedicated SOC event can be designed later inside a reserved range; this change does not take any RabbitDLP id (101110-101139, 102200-102249).
- **Edit the PowerShell and Python agents so they poll the ring themselves.** Rejected. Updates already run in a separate task and timer. The watch loop stays untouched.
