# 0010. text-v1 fingerprint in rabbitdlp-protect

## Status

Accepted

## Date

2026-12-17

## Context

Phase 3 of the [roadmap](../ROADMAP.md) asks for a Rust port of
`dlp/endpoint/document_fingerprint`: a `text-v1` fingerprint of the visible
text of a PDF or DOCX, so a converted copy of a registered document can be
recognized. The Python library is tested and is not called by the agent. The
Windows agent has no Python runtime. `rabbitdlp-protect` already ships on the
endpoint, already reads PDF and Office XML, and already prints one JSON line
of codes and hashes.

This decision covers the command and the algorithm. It does not connect the
command to the agent or the console.

## Decision

Add `rabbitdlp-protect fingerprint --in FILE`.

The fingerprint string is defined by the Python module
`dlp/endpoint/document_fingerprint/fingerprint.py` (pypdf 7.3.0). The Rust
command implements that definition. Shared fixtures in
`dlp/endpoint/document_fingerprint/vectors/manifest.json` are checked by the
Python tests and by `cargo test --locked` in `dlp/protect`. A case passes only
when both implementations emit the same `text-v1:` string or the same error
code.

No new third-party crate is introduced. PDF parsing uses `pdf-extract` 0.9.0
and `lopdf` 0.36.0, DOCX parsing uses `zip` 4.6.1 and `quick-xml` 0.38.4, the
digest uses `sha2` 0.10.9, and NFKC uses `unicode-normalization` 0.1.26. All of
those versions were already in `dlp/protect/Cargo.lock`. `lopdf` and
`unicode-normalization` are now direct dependencies so the fingerprint code
can call them. Release and CI builds stay on `cargo --locked`.

## Algorithm

Constants, also recorded under `limits` in the manifest:

| Limit | Value |
|---|---|
| File read | 8 MiB, plus one byte to detect overflow |
| PDF pages | 100 |
| DOCX body XML, uncompressed | 2 MiB |
| ZIP entries | 2,000 |
| Extracted text | 512,000 Unicode scalar values |
| Time | 10 seconds |

1. If the path is missing, not a regular file, or cannot be read:
   `unreadable_document`. Read at most 8 MiB + 1 byte. Longer input:
   `limit_exceeded`.
2. Bytes starting with `%PDF-` are a PDF. Bytes starting with `PK\x03\x04` are
   a ZIP and are treated as a DOCX candidate. Anything else:
   `unsupported_format`.
3. **PDF.** Load with lopdf. A document that does not parse is
   `invalid_document`. An encrypted document is `encrypted_document` and is not
   decrypted, including with an empty password. More than 100 pages is
   `limit_exceeded`. Otherwise extract each page with pdf-extract and join the
   page strings with `\n`. While joining, each page adds `len(text) + 1` to a
   running character count (the extra one is the separator, and it is counted
   for the last page too). A count above 512,000 is `limit_exceeded`. This is
   the same budget as `join_pages` in the Python module, which is what
   `page.extract_text()` results go through before `"\n".join`.
4. **DOCX.** Open the ZIP. More than 2,000 entries is `limit_exceeded` before
   any format check. There must be exactly one entry named `word/document.xml`
   and an entry named `[Content_Types].xml`; otherwise `unsupported_format`.
   The general-purpose bit 0 on `word/document.xml` is `encrypted_document`.
   Compression other than stored or deflate is `unsupported_format`. An
   uncompressed size above 2 MiB, or a read that yields more than 2 MiB, is
   `limit_exceeded`. A DOCTYPE, a parse error, or a missing `w:body` direct
   child is `invalid_document`. A root that is not `document` in one of the two
   WordprocessingML namespaces below is `unsupported_format`.
   - `http://schemas.openxmlformats.org/wordprocessingml/2006/main`
   - `http://purl.oclc.org/ooxml/wordprocessingml/main`

   The walk matches `xml.etree.ElementTree` on that body, in document order.
   For each `w:t`, emit only that element's direct text (the `.text` property:
   character data before the first child element, with comments ignored and
   entity references expanded). Do not emit the tail after a child, so
   `<w:t>a<w:tab/>b</w:t>` contributes `a` and not `b`. For each `w:p`,
   `w:tab`, `w:br`, and `w:cr`, emit one space. Headers, footers, and other
   parts are not read. Text outside `w:body` is not read.
5. If the extracted string is longer than 512,000 scalar values:
   `limit_exceeded`. The PDF budget above usually trips first.
6. Normalize: Unicode NFKC, then full Unicode casefold (not the Turkic
   mappings), then split on Unicode whitespace and join with a single space.
   An empty result is `no_text`. Punctuation, digits, and interior U+0000 are
   kept. NFKC is `unicode-normalization` 0.1.26. Casefold is the Unicode 15.0
   full mapping, the same mapping as `str.casefold` on Python 3.12, which is
   the interpreter used in CI. The table is `dlp/protect/src/casefold_table.rs`.
7. The fingerprint is `text-v1:` plus the lowercase hex SHA-256 of the UTF-8
   bytes of `text-v1`, a U+0000, and the normalized text. For the normalized
   text `a` that is
   `text-v1:12bb25228f4db9172f30b791482bd1591062a7d6ca13fad51d90f7649c7f8033`.

The whole file computation runs on a worker thread. If it does not finish in
10 seconds the command returns `timed_out`. If the worker panics, the command
returns `extractor_failed`. The process exit ends the worker, as it does for
the PDF timeout in `extract-text`.

## Command

```text
rabbitdlp-protect fingerprint --in ARCHIVO
```

Stdout is one JSON object and nothing else. Success exits 0:

```json
{"fingerprint":"text-v1:…","status":"fingerprinted"}
```

Failure exits 1. Usage mistakes print the usage text on stderr; fingerprint
errors do not:

```json
{"code":"no_text","status":"failed"}
```

`code` is one of `no_text`, `unsupported_format`, `encrypted_document`,
`limit_exceeded`, `invalid_document`, `unreadable_document`, `timed_out`,
`extractor_failed`, or `USAGE`. The Python CLI uses an `error` field and the
same extraction codes, plus `extractor_unavailable` when pypdf is not
installed. The Rust binary links its extractor, so it does not emit
`extractor_unavailable`. Paths, file names, and document text are not printed.

`--out`, `--identity`, `--recipient`, `--expect-sha256`, and `--wipe` are
rejected with `USAGE` so a flag from another subcommand cannot be ignored.

## PDF text and where it can diverge

DOCX extraction is the ElementTree walk above, and the shared DOCX fixtures
cover entities, comments, tails, both namespaces, a default namespace, stored
and deflated entries, the encryption flag, a header that must not affect the
body, and the separators `w:tab`, `w:br`, and `w:cr`.

PDF extraction is pdf-extract's plain-text device, one string per page, joined
with `\n` because that is what pypdf 7.3.0 does with `page.extract_text()`.
pdf-extract by itself concatenates pages, which glues the last word of one
page to the first word of the next. The join is part of the algorithm, not an
extra normalization step. The vectors `two-page.pdf` and `blank-middle.pdf`
lock it.

Whitespace-only differences disappear in step 6. Token boundaries do not.
pdf-extract inserts a space when the next glyph starts more than 0.1 em past
the previous glyph. pypdf 7.3.0 inserts a space for a negative TJ offset of at
least about 0.475 times the font's space width (about 0.132 em for Helvetica).
Measured on a 12 pt Helvetica TJ array of `(Hello)` and `(world)`:

| TJ offset | pypdf 7.3.0 | pdf-extract 0.9.0 |
|---|---|---|
| -80 and -100 | `Helloworld` | `Helloworld` |
| -110, -120, -132 | `Helloworld` | `Hello world` |
| -140 and -200 | `Hello world` | `Hello world` |

`gap-none.pdf` (-80) and `gap-word.pdf` (-200) are in the manifest and agree.
Offsets that fall between the two thresholds can split or merge a token and
change the fingerprint. Literal space characters, line breaks from `T*`, and
adjacent `Tj` operators that do not open a gap agree on the vectors
(`politica.pdf`, `chars.pdf`).

That gap is accepted for this change because the endpoint already depends on
pdf-extract and the lockfile is not getting a second PDF stack. It is not
accepted as the last word before the agent starts matching fingerprints. The
integration step below says when that has to be closed.

## Integration plan

Not done here. The agent, the policy document, and the console stay as they
are.

1. **Endpoint.** When a later change wires this up, the agent runs
   `fingerprint --in` on a file it already decided to classify, with the same
   10 second bound. On success it may store the `text-v1:` string the way it
   already stores a SHA-256: the hash only. On `no_text`, `encrypted_document`,
   or `unsupported_format`, the event stays without a text fingerprint and the
   exact SHA-256 catalog still applies. On `limit_exceeded`, `invalid_document`,
   `timed_out`, or `extractor_failed`, the existing scan-error path applies.
   A fingerprint failure must not by itself encrypt or quarantine the file.
2. **Console and policy.** "Register document" stores the `text-v1:` value next
   to the SHA-256 catalog. The policy distributes the hex strings only, which
   is the rule the architecture already states for fingerprints. A match is
   equality of the full string, prefix included, so a later scheme does not
   collide with `text-v1`.
3. **Before that match is enabled,** extend the manifest with PDFs produced by
   Word and LibreOffice. If those disagree across the gap in the table above,
   either teach the Rust extractor the pypdf space threshold (it needs the
   font's space width, which pdf-extract's plain-text device does not expose)
   or record the disagreement in an addendum to this ADR and keep the Python
   library as the registration tool until they agree. Registration and
   detection have to use the same extractor, or a document registered on one
   will not match a copy scanned on the other.
4. **Privacy.** The value is a hash of normalized text, not the text. Events
   still must not carry paths or content. Partial similarity (shingling) stays
   a separate, flagged design, as the roadmap says. It is not `text-v1`.

## Consequences

- `dlp/protect` gains a subcommand and tests. `cargo test --locked` and the
  release build's `cargo build --locked` keep working; the lockfile only
  records the two direct dependency edges.
- The Python module names `join_pages`, `normalize_text`, and
  `fingerprint_text` so the budget, the normalization, and the hash can be
  checked without a document. Behavior of `content_fingerprint` is unchanged
  for the tests that already existed.
- This decision does not modify the agents. [ADR 0016](0016-text-v1-agent.md)
  is the change that calls the command. Until Word and LibreOffice PDFs are in
  the vector manifest and agree, the console registers a document with this
  command, not with the Python library, so registration and detection share
  one extractor.
- OCR, binary `.doc`, headers and footers, and partial-document similarity stay
  out of scope.

## Alternatives considered

- **Call the Python library from the agent.** Rejected. The Windows agent has no Python runtime, and `rabbitdlp-protect` already ships on the endpoint.
- **Add a second PDF stack to close the spacing gap in this change.** Rejected. The lockfile stays on pdf-extract. The gap is recorded above and has to be closed with Word and LibreOffice vectors before a match is enabled.
- **Wire the command into the agent, the policy, and the console in this change.** Rejected here. Registration and detection have to use the same extractor. The agent wiring is [ADR 0016](0016-text-v1-agent.md). The console stays in b89-secops.
- **Replace `extract-text` with this walk.** Rejected. That command still feeds YARA-X. It reads every Office XML part and keeps line breaks.
