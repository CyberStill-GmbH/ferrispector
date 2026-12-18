# 0017. Exact data match with salted identifier hashes

## Status

Accepted

## Date

2026-12-18

## Context

Phase 3 of the [roadmap](../ROADMAP.md) asks for exact data match: salted hashes of customer identifiers distributed in the policy. [ADR 0004](0004-privacy-preserving-telemetry.md) forbids paths and content in events, and personal-data detectors stay out of the default policy until Privacy accepts them. The endpoint agents are not changed here. Wiring a match into `ferrispector.py` and `ferrispector.ps1` is a later change.

A catalog of unsalted SHA-256 values of short identifiers can be reversed with a dictionary. The salt travels with the policy, so it does not hide an identifier from someone who already holds that policy. It does stop one precomputed table from matching every tenant.

## Decision

Add scheme `edm-v1`.

The catalog is a JSON object:

```json
{"scheme":"edm-v1","enabled":false,"salt":"<64 lowercase hex>","hashes":["edm-v1:<64 lowercase hex>"]}
```

- `enabled` must be a boolean. The shipped default is `false`. An empty `hashes` list is also off.
- `salt` is 32 bytes, written as 64 lowercase hex digits.
- `hashes` holds at most 100,000 entries.
- When `enabled` is not `true`, or `hashes` is empty, the matcher returns `disabled` and does not read the document.

Normalization of one identifier is Unicode NFKC, then the Unicode 15.0 full casefold already used by `text-v1`. The digest is `edm-v1:` plus the lowercase hex SHA-256 of `edm-v1`, a NUL, the 32 salt bytes, a NUL, and the UTF-8 normalized identifier. The normalized identifier must be 4 to 64 Unicode scalar values. For salt `11` repeated 32 times and identifier `CUST-9f3a`, the digest is `edm-v1:97ef577c06116f1258a4ea013f4481884979a69bc78ce4b8154c08c71d7b4145`.

Candidates in a UTF-8 document are maximal runs of letters, digits, hyphen, and underscore, with leading and trailing hyphens and underscores removed. A second pass keeps each run of ASCII digits and hyphens and drops the hyphens, so `1001-2002` also yields `10012002`. A candidate outside the length bounds is ignored.

Limits: 8 MiB per document, 512,000 characters. A leading UTF-8 BOM is ignored. Bytes that are not UTF-8 are `invalid_document`.

The Python reference is `dlp/endpoint/exact_data_match/edm.py`. The same rules are `rabbitdlp-protect edm-match --in ARCHIVO --catalog CATALOGO`. Success prints one JSON object and no identifier, path, or salt:

```json
{"status":"matched","match_count":1,"matches":["edm-v1:…"]}
```

`status` is `matched`, `clean`, or `disabled`. Failure prints `{"status":"failed","code":"…"}` with `invalid_catalog`, `invalid_document`, `unreadable_document`, `limit_exceeded`, or `USAGE`.

Synthetic cases live in `dlp/tests/dlp-corpus/detection-depth.json`. The agents do not load this catalog, and no new Wazuh rule is added.

## Consequences

- A package built from this change does not start matching customer identifiers. The agents are unchanged.
- A later agent change can call the command only when policy sets `enabled` to true and the hash list is non-empty. The event may carry the matched `edm-v1:` digest. It must not carry the identifier.
- Privacy still has to accept the detector before any policy turns it on.

## Alternatives considered

- **Put raw identifiers in the policy.** Rejected. The policy is copied to every endpoint.
- **Use unsalted SHA-256, like the file catalog.** Rejected. Short identifiers are guessable, and the roadmap asks for a salt.
- **Turn matching on when the hash list is present.** Rejected. Personal-data detectors stay off until Privacy signs off. `enabled` defaults to false.
- **Wire the agents in this change.** Rejected. Those files are a separate change, and this decision is the matcher only.
