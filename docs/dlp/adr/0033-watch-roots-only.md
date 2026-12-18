# 0033. Scan only administrator-approved watch roots

## Status

Accepted

## Date

2026-12-18

## Context

A DLP agent that walks the whole disk reads files the administrator never approved and follows links into other volumes. Cloud placeholders can hydrate on open. The agents already take an explicit root list at install time and report a missing root as degraded coverage ([FR-DET-001](../requirements/FUNCTIONAL.md), [FR-DET-002](../requirements/FUNCTIONAL.md)).

## Decision

The agent inspects only the watch roots approved at install time, plus removable drives and configured egress folders when encrypt-on-egress is on. It does not walk the rest of the disk. It does not follow symlinks or junctions. On Windows it skips a reparse point that is a link or that would download a cloud-only file, and it may scan a hydrated file in an explicitly selected cloud-files folder. A root it cannot read is degraded coverage, not a silent skip of the whole scan.

## Consequences

A file outside the approved roots is invisible until someone adds that root or the file lands on a covered egress path. Coverage events exist so the SOC can see a missing root. Whole-disk discovery is not a product mode.

## Alternatives considered

- **Walk every fixed volume.** Rejected. That reads personal folders the install never approved, and it makes the scan unbounded.
- **Follow symlinks so a linked project folder is included.** Rejected. A link can leave the approved tree or point at a network path the agent should not enter.
