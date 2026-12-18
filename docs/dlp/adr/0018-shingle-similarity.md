# 0018. Partial-document similarity by word shingles

## Status

Accepted

## Date

2026-12-18

## Context

Phase 3 of the [roadmap](../ROADMAP.md) asks for partial-document similarity for edited copies, behind a feature flag. [ADR 0010](0010-text-v1-fingerprint.md) records that this is not `text-v1`. A `text-v1` digest changes when any word changes, so it cannot see an edited copy. The agents are not changed here.

## Decision

Add scheme `shingle-v1`. It is not `text-v1`.

1. Normalize the text with the same NFKC, casefold, and whitespace collapse as `text-v1`. The digest that follows is different, so the two schemes cannot collide.
2. Split the normalized text on spaces. Fewer than 5 words is `too_short`.
3. Each shingle is 5 consecutive words joined by one space. Its hash is the lowercase hex SHA-256 of `shingle-v1`, a NUL, and the UTF-8 shingle. The signature is the sorted unique hashes. More than 4096 unique shingles is `limit_exceeded`.
4. Similarity is Jaccard similarity of two signatures, reported as `score_bp`: `(intersection * 10000) / union`, integer division. The copies are similar when `score_bp` is at least 8000.
5. Comparison requires the feature flag. Without it the result is `feature_disabled`, including when the two texts are identical. The flag defaults to off. Computing a signature for registration does not require the flag and does not decide that a file is sensitive.

Limits match the text fingerprint read: 8 MiB, 512,000 characters, UTF-8, optional BOM.

The Python reference is `dlp/endpoint/shingle/shingle.py`.

```text
rabbitdlp-protect shingle --in ARCHIVO
rabbitdlp-protect shingle-compare --in ARCHIVO --catalog FIRMA --enable
```

`shingle` prints `{"scheme":"shingle-v1","shingles":[…]}` and no document text. `shingle-compare` prints `{"status":"compared","similar":true|false,"score_bp":N}`. Failure codes are `feature_disabled`, `too_short`, `invalid_catalog`, `invalid_document`, `unreadable_document`, `limit_exceeded`, and `USAGE`.

A one-word edit is visible only when the document has enough distinct shingles. The corpus case `shingle-edited-pos` is a 60-word synthetic document with one word replaced. A 17-word note with one word replaced stays below the threshold; that is accepted for this scheme.

The agents do not call these commands. No event type is added.

## Consequences

- Edited copies can be compared locally. The score is not an exact `text-v1` match and must not be reported as one.
- The feature flag keeps the comparison off until a later policy change turns it on.
- Shingle hashes are not written to events by this change.

## Alternatives considered

- **Reuse the `text-v1` digest.** Rejected. [ADR 0010](0010-text-v1-fingerprint.md) says partial similarity is a separate scheme.
- **Compare without a flag.** Rejected. The roadmap puts this detector behind a feature flag.
- **Lower the threshold so a short note matches after one edit.** Rejected. A short note that changes one word in five has lost most of its shingles. The threshold stays 8000 basis points.
- **Wire the agents now.** Rejected. The agents are a separate change.
