# 0035. Agent archive text comes from rabbitdlp-protect, not yr --scan-archives

## Status

Accepted

## Date

2026-12-18

## Context

This fork adds `yr scan --scan-archives` so a ZIP-based file can be scanned entry by entry ([ADR 0001](0001-fork-yara-x-engine.md), [DLP-MODULE.md](../DLP-MODULE.md)). The shipping agents do not pass that flag. They call `rabbitdlp-protect extract-text`, which reads Office, PDF, and ZIP text, nests ZIP up to three levels, and writes a text file the agent then scans ([FR-DET-007](../requirements/FUNCTIONAL.md), [FR-DET-008](../requirements/FUNCTIONAL.md)). Password-protected files and RAR or 7z stay opaque.

## Decision

The endpoint agents obtain visible text with `rabbitdlp-protect extract-text`. They do not pass `--scan-archives` to `yr`. Archive scanning in the engine remains available to other callers. Moving extraction into the engine is part of the unified-agent work in [ADR 0011](0011-unified-rust-agent.md), which is still Proposed. A file the helper cannot read is reported as unreadable or opaque. It is not treated as a clean scan.

## Consequences

A package needs `rabbitdlp-protect` for Office, PDF, and ZIP text. The engine flag and the helper can disagree on nested depth and on which parts they read; the agent follows the helper. Scanned PDFs and images still have no text path ([ADR 0019](0019-ocr-optional.md)).

## Alternatives considered

- **Switch the agents to `yr scan --scan-archives` now.** Rejected. The agents already depend on the helper, and the helper also feeds encryption decisions for unreadable documents.
- **Scan only the raw container bytes.** Rejected. YARA-X does not see text inside a compressed Office or ZIP file.
