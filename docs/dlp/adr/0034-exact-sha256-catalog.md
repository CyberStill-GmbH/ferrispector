# 0034. Exact-file catalog is SHA-256 only; quarantine is limited to that match

## Status

Accepted

## Date

2026-12-18

## Context

A registered document has to be recognized as a byte-identical copy without putting the document name or path in the policy or the event ([ADR 0004](0004-privacy-preserving-telemetry.md)). Converted copies need `text-v1` ([ADR 0010](0010-text-v1-fingerprint.md)), which the agents do not call yet. Quarantine moves a file off the watched path, so it must not fire on a YARA content match that can be a false positive.

## Decision

`fingerprints.sha256` holds one lowercase hex SHA-256 per line, at most 100,000 entries, with no names, paths, or notes. The agent hashes each regular file and raises `B89_DLP_EXACT_FILE_FINGERPRINT` when the digest is in that catalog. Optional quarantine applies only to that exact match, and only when policy sets `quarantineExactFingerprints`. The store verifies the hash, keeps `original_path` on a root-only directory for restore, and does not delete quarantine objects to free space. A YARA content match alerts. It does not quarantine.

## Consequences

An edited copy of a registered file does not match the SHA-256 catalog. Restore needs the local quarantine record, which is not the event stream. The catalog in the package and in policy is hashes only.

## Alternatives considered

- **Store file names next to the hashes.** Rejected. The policy is copied to every endpoint, and a name can identify a person or a project.
- **Quarantine every YARA match.** Rejected. A credential-shaped false positive would move a legitimate file.
- **Use `text-v1` as the catalog on this branch.** Rejected. ADR 0010 left the agents unwired.
