# 0029. RabbitDLP changes merge to rabbitdlp/consolidate

## Status

Accepted

## Date

2026-12-18

## Context

Endpoint code moved out of `b89-secops` onto branch `rabbitdlp/consolidate` so the engine, the agent, and the packages can land together ([ADR 0002](0002-split-endpoint-and-control-plane.md)). `main` is still the YARA-X default branch. Open RabbitDLP work, including the phase-2 and phase-4 pull requests, targets `rabbitdlp/consolidate`. [MIGRATION.md](../MIGRATION.md) still describes a later cut-over onto `main`. [RELEASING.md](../RELEASING.md) still says to merge a product-version bump to `main` before tagging. Those sentences describe the cut-over, not the branch that current RabbitDLP pull requests merge into.

## Decision

RabbitDLP changes merge to `rabbitdlp/consolidate`. A pull request for the agent, the helper, the policy, the integrations, or `docs/dlp` uses that branch as its base. `main` is not the merge target while the cut-over is open. Bringing the tree onto `main` is a separate change, after `rabbitdlp/consolidate` is the intended snapshot. Product tags stay `rabbitdlp-v*`. This record does not publish a release and does not rewrite `main`.

## Consequences

Reviewers look at `rabbitdlp/consolidate`, not at `main`, to see the current RabbitDLP tree. A pull request opened against `main` is the cut-over, not an ordinary feature merge. [RELEASING.md](../RELEASING.md) and [MIGRATION.md](../MIGRATION.md) still mention `main` for the later cut-over; until that cut-over lands, the working merge target is `rabbitdlp/consolidate`.

## Alternatives considered

- **Merge every RabbitDLP change to `main` now.** Rejected while the cut-over pull requests are still open. `main` is the upstream YARA-X line, and the RabbitDLP snapshot under review is `rabbitdlp/consolidate`.
- **Keep a long-lived feature branch per phase.** Rejected. The phases share the agent, the Wazuh file, and the ADR index. One integration branch is the merge target.
