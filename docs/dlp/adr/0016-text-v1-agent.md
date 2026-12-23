# 0016. text-v1 fingerprint in the endpoint agents

## Status

Accepted

## Date

2026-12-18

## Context

[ADR 0010](0010-text-v1-fingerprint.md) added `rabbitdlp-protect fingerprint` and left the agents, the policy document, and the console unchanged. A converted copy of a registered document (the same text in a PDF and a DOCX) was invisible to the endpoint. The console that would register a document lives in b89-secops and is not part of this change.

pdf-extract 0.9.0, which the Rust command uses, can disagree with pypdf 7.3.0 on some PDF text-positioning operators. The vectors in the manifest do not yet include Word or LibreOffice PDFs. Registration and detection have to share one extractor, or a document registered on one side will not match a copy scanned on the other.

## Decision

Both endpoint agents call `rabbitdlp-protect fingerprint --in` when they classify a file, and only then:

1. The policy field `fingerprintsTextV1` is optional. If the key is absent, the agent keeps the on-disk catalog and does not mention it in the acknowledgement. If it is present, it must be a list of at most 100,000 strings matching `text-v1:` plus 64 hex digits. The agent stores them lowercase in `fingerprints-text-v1.txt` next to the SHA-256 catalog, with a revision comment, mode `0600` on Unix. An empty list clears that file. JSON null, a non-list, or a bad entry makes the policy invalid on the Python agent and is not applied. Windows PowerShell 5.1 cannot tell JSON `null` from `[]`, and it unwraps a one-element array into a string. The Windows agent therefore treats a present null as an empty catalog and a single string as a one-element list. The console omits the field to leave the catalog alone, sends `[]` to clear it, and does not send null.
2. The agent starts the helper only when that catalog is non-empty and the first bytes are `%PDF-` or `PK\x03\x04`. The process is bound at 12 seconds, one second past the helper's own 10 second limit, so the helper can still print `timed_out`. The agent does not pass `--identity`.
3. A match is equality of the full `text-v1:` string. The event is `event_type` `match`, `yara_rule_id` `B89_DLP_TEXT_FINGERPRINT`, plus `text_fingerprint` (the hash only). Wazuh rule 101130, a child of 101110, classifies it. Ids 101131-101139 stay unused. The event carries no path, name, or content.
4. That match is not quarantined. Quarantine stays limited to an exact SHA-256 catalog hit. On an egress or removable channel the match is a reason to encrypt, so saving the same text as PDF or DOCX does not skip encryption.
5. `no_text`, `encrypted_document`, and `unsupported_format` add nothing to the event. The exact SHA-256 catalog still applies. `limit_exceeded`, `invalid_document`, `timed_out`, `extractor_failed`, a missing helper, bad JSON, `USAGE`, and `unreadable_document` use the existing scan-error path (`TEXT_FINGERPRINT_LIMIT`, `TEXT_FINGERPRINT_INVALID`, `TEXT_FINGERPRINT_TIMEOUT`, or `TEXT_FINGERPRINT_FAILED`). A fingerprint failure does not by itself encrypt or quarantine the file. Another match still can.
6. The policy hash gains a `text-v1` section only when the catalog is non-empty, so an empty catalog does not change the hash an older agent already computed. The scan cache is cleared when the catalog contents change. The acknowledgement field `textFingerprintsApplied` is the count, and only when the policy included the key.
7. The console, when it gains "register document", shall compute the digest with `rabbitdlp-protect fingerprint`, not with the Python library, until Word and LibreOffice PDFs are in the vector manifest and agree with this extractor. This decision does not add those vectors.

## Consequences

- An endpoint whose policy has no `fingerprintsTextV1` behaves as before: no extra process, no new acknowledgement field, the same policy hash.
- A catalog match on a watched folder alerts and leaves the file in place. The same match on a channel that already encrypts sensitive files encrypts this one too.
- Operators cannot register a document from this repository. Until b89-secops calls the Rust command, a digest produced by the Python library may not match what the agent computes for some PDFs.
- Rule 101130 has to be installed on the Wazuh manager with the rest of `rabbitdlp_rules.xml`. An older manager classifies the event as 101110.

## Alternatives considered

- **Turn the validators from [ADR 0009](0009-validator-rules-require-ferrispector-engine.md) on by default instead.** Rejected. Privacy has not accepted personal-data detectors, and those rules already ship as opt-in.
- **Quarantine a text-v1 match.** Rejected. Quarantine is for a byte-identical copy the catalog names. A converted document is a different file; encryption on the way out is the control that stops it leaving.
- **Call the helper for every file.** Rejected. The catalog is empty for current policies, and PDF and DOCX are the containers this digest understands.
- **Register with the Python library and detect with Rust.** Rejected. [ADR 0010](0010-text-v1-fingerprint.md) records a PDF spacing gap. Both sides use the Rust command until that gap is closed with Word and LibreOffice vectors.
- **Wait for those vectors before any agent wiring.** Rejected. DOCX already agrees, and a PDF registered with the same command matches. The console work is a separate repository.
