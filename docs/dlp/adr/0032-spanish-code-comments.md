# 0032. Code comments in Spanish, at file start and strategic spots

## Status

Accepted

## Date

2026-12-18

## Context

RabbitDLP endpoint comments, helper comments, and several test docstrings are already in Spanish, including `dlp/protect/src/main.rs`, `dlp/protect/src/extract.rs`, and `dlp/tests/dlp-promotion-gate.py`. Other files still have English comments. The project convention for new comments is Spanish, only at the start of a file and at strategic spots needed to understand it. Line-by-line comments are out. Product documentation under `docs/dlp` stays in English, which is the language of the existing ADRs.

## Decision

New or edited code comments are in Spanish. A file may have a comment at the start that states what the file is for. A further comment is allowed only where a reader would otherwise miss a constraint, a limit, or a reason. Do not comment each line. Do not translate the English ADR text or the English requirement tables as part of this convention. Existing English comments stay until a later edit touches that file.

## Consequences

A reader of a newly edited RabbitDLP source file sees Spanish at the top and at the few places that need a reason. Mixed English comments remain in untouched files. This record does not require a sweep of the tree.

## Alternatives considered

- **English comments everywhere, matching the ADRs.** Rejected. The endpoint and helper sources already use Spanish, and the project convention is Spanish comments.
- **Comment every non-obvious line.** Rejected. The convention is file start and strategic spots only.
- **Rewrite every existing English comment in one change.** Rejected. That would touch runtime files without changing behavior, and this record is the convention, not a translation pass.
