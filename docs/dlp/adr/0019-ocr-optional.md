# 0019. Optional OCR stays off, and no engine is wired

## Status

Superseded

## Date

2026-12-18

## Context

Phase 3 of the [roadmap](../ROADMAP.md) asks for optional OCR of images and scanned PDFs, off by default because of CPU cost. [ADR 0010](0010-text-v1-fingerprint.md) left OCR out of the text fingerprint. This environment and the RabbitDLP CI jobs have no OCR engine, and adding one that cannot be tested here would let a command claim it read a scan when it did not.

## Decision

OCR is a gate, not a reader.

- The flag defaults to off. `rabbitdlp-protect ocr --in ARCHIVO` returns `ocr_disabled` and does not open the file for recognition.
- `rabbitdlp-protect ocr --in ARCHIVO --enable` returns `ocr_unavailable` when the path is a file. A missing path is `unreadable_document`.
- The command never prints extracted text, a path, or a success status. There is no `text` field.
- The Python reference is `dlp/endpoint/ocr/ocr.py`, with the same codes.

No Tesseract, no cloud OCR, and no other engine is linked. The agents do not call this command. A scanned PDF or image is still not classified from its pixels.

Corpus cases `ocr-flag-off` and `ocr-engine-unwired` in `dlp/tests/dlp-corpus/detection-depth.json` record those two refusals.

## Consequences

- Turning the flag on does not start OCR. The refusal is the behavior until an engine is added and tested.
- A later change that links an engine has to replace `ocr_unavailable` with a tested extraction path, keep the flag off by default, and keep recognized text out of events. [ADR 0029](0029-ocr-tesseract.md) is that change: a missing local Tesseract binary still returns `ocr_unavailable`.

## Alternatives considered

- **Shell out to `tesseract` if it happens to be installed.** Rejected. CI does not install it, so the detector would be untested, and a missing binary would look like a clean scan.
- **Return empty text and status success.** Rejected. That claims the scan was read.
- **Leave the flag unimplemented.** Rejected. The off path and the refusal are the part that can ship with tests now.
