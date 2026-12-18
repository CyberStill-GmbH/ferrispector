# 0029. Optional OCR uses a local Tesseract binary

## Status

Accepted

## Date

2026-12-18

## Context

Phase 3 of the [roadmap](../ROADMAP.md) asks for optional OCR of images and scanned PDFs, off by default because of CPU cost. [ADR 0019](0019-ocr-optional.md) shipped the flag and the refusal: an enabled request returned `ocr_unavailable` because no engine was wired. [ADR 0004](0004-privacy-preserving-telemetry.md) forbids paths, file names, and document text in events. The endpoint agents stay unchanged. [ADR 0009](0009-validator-rules-require-ferrispector-engine.md) keeps classification on the Ferrispector `yr` engine.

A cloud OCR service would send the scan off the host. Linking a native OCR library would make every package carry that engine, including hosts that never turn the flag on. CI may or may not have a local OCR binary. A missing binary must not look like a clean scan.

## Decision

OCR stays off unless the caller passes `--enable`. When it is on, RabbitDLP shells out to a local `tesseract` binary, then scans the recognized text with `yr`.

- `rabbitdlp-protect ocr --in ARCHIVO` returns `ocr_disabled` and does not open the file for recognition.
- `rabbitdlp-protect ocr --in ARCHIVO --enable --rules REGLAS` looks for Tesseract in `RABBITDLP_TESSERACT`, then `PATH`. A missing or non-executable binary is `ocr_unavailable`.
- Images go to `tesseract IMAGE stdout -l eng --psm 6`. A PDF is rasterized with `pdftoppm` (first five pages, 200 dpi) and each page is recognized. A PDF with no `pdftoppm` is `ocr_unavailable`.
- Recognized text is written to a private temporary file and scanned with `yr scan --output-format=ndjson`. The JSON result is `status` (`scanned` or `clean`), `match_count`, and rule identifiers. It has no `text` field, path, or file name.
- If OCR did not run, the command does not print `scanned` or `clean`. If `yr` is missing after OCR, the code is `scan_unavailable`. A failed recognition is `ocr_failed`.
- `--engine YR` or `RABBITDLP_YR` selects the Ferrispector binary. The Python reference is `dlp/endpoint/ocr/ocr.py`, with the same codes.

The agents do not call this command. No Tesseract package is added to the RabbitDLP installer. Tests skip the live recognition case when `tesseract` is absent, and they keep the missing-engine refusal.

## Consequences

- A host without Tesseract still refuses an enabled request. Turning the flag on does not invent text.
- A host with Tesseract and `yr` can classify a synthetic scan locally. The recognized text stays on the host and out of the command output.
- Wiring OCR into `ferrispector.py` and `ferrispector.ps1` is a later change. Events from that change must still omit paths, names, and document text.
- ADR 0019 remains the record of the off-by-default gate. This ADR replaces its "no engine is wired" decision.

## Alternatives considered

- **Keep returning `ocr_unavailable` forever.** Rejected. Phase 3 asked for OCR, and a local binary can be tested when it is present.
- **Link Tesseract into `rabbitdlp-protect`.** Rejected. The flag is optional, and a missing system binary already has a refusal code.
- **Call a cloud OCR API.** Rejected. The scan would leave the host.
- **Return the recognized text to the caller.** Rejected. [ADR 0004](0004-privacy-preserving-telemetry.md) keeps document text out of events, and this command is the scan surface.
- **Treat a missing binary as a clean scan.** Rejected. That claims OCR ran.
