# Text fingerprint of documents

Recognizes a text PDF and a DOCX as the same document when they keep the same text sequence,
for example after a PDF to Word conversion. The extractor identifies the container by its
signature, extracts the body in order, applies Unicode NFKC, normalizes case and whitespace,
and computes SHA-256 with the version prefix `text-v1`. Punctuation and numbers are kept. The
result changes if the conversion alters the extracted text (reordered columns, inserted page
numbers).

**Status:** library with tests, and the same algorithm as
`rabbitdlp-protect fingerprint --in FILE` (`dlp/protect`). The endpoint agents
call that command when the policy catalog `fingerprintsTextV1` is non-empty
([ADR 0016](../../../docs/dlp/adr/0016-text-v1-agent.md)). The console does not
register a document yet; until Word and LibreOffice PDFs agree with this
extractor, registration has to use the Rust command rather than this library.
Shared vectors live in
[`vectors/manifest.json`](vectors/manifest.json); both this suite and
`cargo test --locked` in `dlp/protect` check them. The algorithm is described in
[ADR 0010](../../../docs/dlp/adr/0010-text-v1-fingerprint.md).

Requires Python 3.10+ and the pinned pypdf. From this directory, in a dedicated environment:

```sh
python -m pip install --require-hashes -r requirements.txt
python -B -m unittest discover -s . -v
python fingerprint.py -- /path/to/file.pdf
rabbitdlp-protect fingerprint --in /path/to/file.pdf
```

A fingerprint is printed as JSON on stdout with exit code 0. When extraction is not possible,
the JSON has an `error` property and the exit code is 1: `no_text`, `unsupported_format`,
`encrypted_document`, `limit_exceeded`, `invalid_document`, `unreadable_document`,
`extractor_unavailable`, `extractor_failed` or `timed_out`. Content stays in the local process
memory and parser diagnostics are suppressed. The Rust command uses the same codes, except
`extractor_unavailable` (the extractor is compiled in). Its object has `status` plus either
`fingerprint` (`fingerprinted`) or `code` (`failed`), and it never prints a path or the text.

Limits: 8 MiB per file, 100 PDF pages, 2 MiB of DOCX body XML, 2,000 ZIP entries, 512,000
extracted characters, 10 seconds per run. Not covered yet: OCR, binary `.doc`, DOCX headers
and footers, partial matches.
