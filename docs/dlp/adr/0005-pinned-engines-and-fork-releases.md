# 0005. Package contract pins accepted engines and releases bundle the fork-built engine

## Status

Accepted

## Date

2026-12-17

## Context

Installers used to assume one upstream YARA-X CLI build. This fork adds a second `yr` that accepts `dlp.*` rules and `--scan-archives`. A package that does not name its engine can install a binary that cannot compile the policy, or a policy compiled for the wrong binary. Local developers still need a way to pack without a six-platform Rust build.

## Decision

`ACCEPTED_ENGINES` in `dlp/endpoint/package_contract.py` is exactly:

| `engine` | `engineVersion` |
|---|---|
| `YARA-X CLI` | `1.24.0` |
| `Ferrispector CLI` | `1.24.0-b89.1` |

`FORK_ENGINE_VERSION` must equal `[workspace.package].version`. The Windows contract script pins the same pair. Any other pair is a contract error. The manifest also pins SHA-256 of the engine binary, `policy/dlp-rules.yarc`, and `policy/fingerprints.sha256`, plus `rabbitdlp-protect` when that file is present. Tagged releases set `RABBITDLP_ENGINE_DIR` to `yr` built from the tagged commit and record engine name `Ferrispector CLI`. A developer build without that variable may still download the pinned upstream archives.

## Consequences

A rule that imports `dlp` cannot ship in a package whose engine is `YARA-X CLI`. That is why [FR-DET-010](../requirements/FUNCTIONAL.md) is compiled only for Ferrispector CLI. The starter policy does not import `dlp`, so both engines still scan it. Releases from `rabbitdlp-release.yaml` do not use the upstream binary. No such release has been published yet.

## Alternatives considered

- **Accept any `yr` that prints a version.** Rejected. The installer would not know whether `dlp.luhn` exists.
- **Drop the upstream CLI from the allow-list now.** Rejected for this version. Local and older packages still build with the pinned 1.24.0 tarballs, and the hashes are tested. The release path is the fork; the allow-list keeps both until those tarballs are unused.
- **Encode the engine only in the file hash.** Rejected. Operators need the name in `release-manifest.json` without unpacking every ZIP.
