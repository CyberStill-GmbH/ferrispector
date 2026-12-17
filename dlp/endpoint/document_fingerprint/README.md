# Text fingerprint of documents

Recognizes a text PDF and a DOCX as the same document when they keep the same text sequence,
for example after a PDF to Word conversion. The extractor identifies the container by its
signature, extracts the body in order, applies Unicode NFKC, normalizes case and whitespace,
and computes SHA-256 with the version prefix `text-v1`. Punctuation and numbers are kept. The
result changes if the conversion alters the extracted text (reordered columns, inserted page
numbers).

**Status:** library with tests; not yet used by the agent or the console (see
[ROADMAP.md](../../../docs/dlp/ROADMAP.md), Phase 3).

Requires Python 3.10+ and the pinned pypdf. From this directory, in a dedicated environment:

```sh
python -m pip install --require-hashes -r requirements.txt
python -B -m unittest discover -s . -v
python fingerprint.py -- /path/to/file.pdf
```

A fingerprint is printed as JSON on stdout with exit code 0. When extraction is not possible,
the JSON has an `error` property and the exit code is 1: `no_text`, `unsupported_format`,
`encrypted_document`, `limit_exceeded`, `invalid_document`, `unreadable_document`,
`extractor_unavailable`, `extractor_failed` or `timed_out`. Content stays in the local process
memory and parser diagnostics are suppressed.

Limits: 8 MiB per file, 100 PDF pages, 2 MiB of DOCX body XML, 2,000 ZIP entries, 512,000
extracted characters, 10 seconds per run. Not covered yet: OCR, binary `.doc`, DOCX headers
and footers, partial matches.
