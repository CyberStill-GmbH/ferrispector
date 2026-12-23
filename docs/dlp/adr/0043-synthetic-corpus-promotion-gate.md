# 0043. Detection quality is a synthetic corpus and a promotion gate

## Status

Accepted

## Date

2026-12-18

## Context

Rule changes can raise false positives or drop a true positive. Real credentials and personal data must not enter the repository. The corpus runner and `dlp/tests/dlp-promotion-gate.py` already compare a synthetic matrix with the last accepted matrix. Accepting a new matrix is a SOC decision recorded in the commit. The SOC has not formally accepted the current matrix ([STATUS.md](../STATUS.md)).

## Decision

Detection quality is measured on the synthetic corpus in `dlp/tests/dlp-corpus/`. Fixtures are built at run time from parts so the stored corpus does not hold a live-looking secret. The promotion gate fails on a regression against the accepted matrix, on a new case that misses and is not marked `known_gap`, on a removed accepted case, on a credential-shaped literal in the corpus, and on a default policy that turns DNI or RUC on. An improvement does not fail the gate. `--accept` records a new matrix and is not an automatic CI step.

## Consequences

A rule change needs corpus cases in the same change. The gate does not prove field false-positive rates. Privacy sign-off for personal-data detectors is a separate decision from a green gate.

## Alternatives considered

- **Tune rules on production samples.** Rejected. Those samples are the sensitive data.
- **Let CI accept the matrix when the gate is green.** Rejected. Acceptance is a SOC decision.
