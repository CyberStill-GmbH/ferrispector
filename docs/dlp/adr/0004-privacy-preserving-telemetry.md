# 0004. Privacy-preserving telemetry: no paths or content in events, personal-data detectors off by default

## Status

Accepted

## Date

2026-12-17

## Context

Events leave the endpoint through the local Wazuh agent and land in a SIEM other people can query. A path or a matched string in that stream is a second copy of the sensitive data. Personal-data rules for Peru DNI, RUC, and bare eight-digit runs match dates and codes as well as identifiers. Privacy has not accepted those false-positive rates.

## Decision

Every event line sets `integration` to `b89_ferrispector` and may carry host name, rule id, SHA-256, extension, size, time, and policy hash. It does not carry a path, a file name, or file content. Diagnostics store a code, an exception type, and an HTTP status, not the exception message. The default rule set is the six credential rules. `B89_PII_*` rules stay out of `DEFAULT_RULES` until a policy explicitly enables them. The eight-digit rule is an extended rule so older agents ignore it and stay pending. `B89_SECRET_SHORT_PASSWORD` may alert and must not encrypt on its own. The fingerprint catalog is hex digests only, capped at 100,000 lines. Quarantine records may store `original_path` on a root-only directory for restore; that file is not the event stream.

## Consequences

An analyst cannot open the file from the alert. Correlation uses hash, extension, host, and time. Tests assert that fixture paths and token strings are absent from `events.jsonl`. Diagnostics are not yet asserted by a test that reads the log. Enabling a personal-data rule is a policy change with a named owner, not a package default.

## Alternatives considered

- **Include the path and redact the content.** Rejected. Paths identify people and projects. The SOC queue would become a catalog of sensitive locations.
- **Ship DNI and RUC on by default.** Rejected. The eight-digit rule matches dates and internal codes. The contextual rules still need a Privacy decision.
- **Send matched strings to the SIEM for tuning.** Rejected. That is the secret itself.
