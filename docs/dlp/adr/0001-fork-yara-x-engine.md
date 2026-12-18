# 0001. Fork YARA-X as the Ferrispector engine and track upstream releases

## Status

Accepted

## Date

2026-12-17

## Context

RabbitDLP needs a scanner that already compiles YARA-X rules and that can grow DLP checks without a second matching engine. Stock YARA-X 1.24.0 has no `dlp` module and no `yr scan --scan-archives`. The workspace version in this tree is `1.24.0-b89.1`. The `yr` binary name, the BSD-3-Clause license, and the upstream test suite are part of what downstream tooling already calls.

## Decision

Ferrispector is a fork of YARA-X. DLP extensions live in this tree (`lib/src/modules/dlp.rs`, archive scanning in the CLI). Upstream releases stay the base: the fork version tracks the upstream version plus a `-b89.N` suffix. The CLI remains `yr`. Upstream publish jobs (crates.io, PyPI, npm, VS Code Marketplace) stay disabled outside `VirusTotal/yara-x`. Notices ship in `dlp/endpoint/THIRD-PARTY-NOTICES.txt`.

## Consequences

Rules that call `dlp.*` or depend on `--scan-archives` compile only with `yr` from this repository. Packages must say which engine they contain ([ADR 0005](0005-pinned-engines-and-fork-releases.md)). Each upstream release is a merge, not a rewrite. The product version (`1.3.0`) and the engine version are different lines ([RELEASING.md](../RELEASING.md)).

## Alternatives considered

- **Depend on upstream YARA-X as a library and keep DLP outside it.** Rejected. The validators need match offsets inside the scan, and archive scanning belongs next to the scanner.
- **Replace YARA-X with a DLP-specific matcher.** Rejected. The corpus, the rule language, and the SOC's existing rules would be thrown away.
- **Vendor a snapshot and stop merging upstream.** Rejected. Security fixes in the matcher would become a manual port with no schedule.
