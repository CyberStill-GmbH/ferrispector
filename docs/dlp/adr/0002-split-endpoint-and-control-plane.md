# 0002. Split endpoint code into Ferrispector and keep the control plane in b89-secops

## Status

Accepted

## Date

2026-12-17

## Context

The agent, the helper, the rules, and the installers were developed inside `b89-secops` and copied here on 2026-12-17 (snapshot `94ca3656` plus that day's uncommitted tree). Endpoint releases need their own tag, SBOM, and attestation. The API, the database, and the console are multi-tenant B89 services and must not ship inside an endpoint ZIP.

## Decision

Anything that runs on an endpoint or is packed into a RabbitDLP package lives in this repository under `dlp/`. The control plane stays in `b89-secops`: `apps/api` DLP routes, `platform/database`, and the `b89_ops` console. The two sides meet only through versioned contracts:

| Contract | Id or range | Produced by |
|---|---|---|
| Package manifest | `b89.rabbitdlp.package-manifest/1` | `dlp/endpoint/package_contract.py` |
| Release manifest | `b89.rabbitdlp.release-manifest/1` | `dlp/endpoint/build-release-packages.py` |
| Event schema | `integration` = `b89_ferrispector` | both agents |
| Wazuh rule ids | 101110-101159 reserved, 101110-101129 shipped, 102206-102209 macOS pre-write | `dlp/integrations/wazuh/rules/rabbitdlp_rules.xml` |

The agent policy API (enroll, policy, ack, heartbeat, update catalog) is defined by the B89 API and consumed by `ferrispector.ps1` and `ferrispector.py`. A contract change merges producer first, then consumer, and the consumer accepts both versions during the overlap. Cut-over steps are in [MIGRATION.md](../MIGRATION.md).

## Consequences

Endpoint CI does not need the B89 database. The optional check that `DLP_RULE_IDS` matches `DEFAULT_RULES` runs only when `B89_SECOPS_ROOT` is set. Group policy, compare-and-swap writes, and token TTL are not proven by this repository's tests. Until the cut-over, the copy under `dlp/` is the canonical endpoint code; the old tree in `b89-secops` is frozen.

## Alternatives considered

- **One repository for agent and console.** Rejected. A console deploy would ship or rebuild endpoint artifacts, and the endpoint supply chain would be tied to the platform release train.
- **Move the API into this fork.** Rejected. Tenant authorization, PostgreSQL, and the SOC queue are B89 platform concerns, not YARA-X concerns.
