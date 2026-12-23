# 0045. rabbitdlp-protect is its own crate, outside the YARA-X workspace

## Status

Accepted

## Date

2026-12-18

## Context

The encryption helper has its own dependency set: age, PDF and Office extractors, and the fingerprint stack. The YARA-X workspace builds `yr` and the library crates. Mixing those lockfiles would tie a helper bump to an engine bump. `Cargo.toml` excludes `dlp/protect`. The helper keeps `dlp/protect/Cargo.lock`. Release and CI build it with `cargo build --locked` in that directory.

## Decision

`rabbitdlp-protect` stays a separate crate under `dlp/protect`, excluded from the YARA-X workspace, with its own lockfile. Engine releases and product releases can move on different version lines ([ADR 0001](0001-fork-yara-x-engine.md), [RELEASING.md](../RELEASING.md)). A helper dependency change does not rewrite the workspace lockfile.

## Consequences

Two `cargo --locked` builds run in CI. A contributor who builds only the workspace does not build the helper. The agent looks for the helper next to `yr`.

## Alternatives considered

- **Add `dlp/protect` to the workspace.** Rejected. The helper's crates would enter the engine lockfile, and an upstream YARA-X merge would have to carry them.
- **Rewrite the helper in the agent scripts.** Rejected. Age encryption and PDF extraction are the helper's job, and the Windows agent has no Python runtime.
