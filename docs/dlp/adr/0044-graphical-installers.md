# 0044. Each platform ships a graphical installer around a contract-checked package

## Status

Accepted

## Date

2026-12-18

## Context

A ZIP of scripts is easy to unpack wrong. The release builds six platform packages and six installers: Windows Inno Setup `.exe`, macOS `.pkg`, and Linux `.run` ([FR-FLT-001](../requirements/FUNCTIONAL.md), [FR-PKG-006](../requirements/FUNCTIONAL.md)). The installer checks the package contract before it changes the host.

## Decision

Operators install RabbitDLP with the graphical installer for that OS and architecture. The installer wraps a package ZIP that already passed `b89.rabbitdlp.package-manifest/1`. It rejects a package for another OS or architecture and a package whose pinned hashes do not match. The stable ZIP alias remains for unattended installs and the update catalog. MDM formats (MSI, `.deb`, `.rpm`) are not on this branch.

## Consequences

A release is incomplete without six accepted packages and six installers. Unsigned installers still warn on SmartScreen and Gatekeeper ([ADR 0006](0006-supply-chain-releases.md)).

## Alternatives considered

- **Ship only the ZIP.** Rejected. The pilot install path is the wizard.
- **One universal installer.** Rejected. Windows, macOS, and Linux do not share an installer runtime.
