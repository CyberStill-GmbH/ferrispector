<p align="center">
  <a href="https://www.rust-lang.org/">
    <img src="https://www.rust-lang.org/logos/rust-logo-512x512.png" alt="Rust programming language logo" width="112" />
  </a>
</p>

<h1 align="center">Ferrispector</h1>

<p align="center">
  <strong>Rust-powered content inspection and endpoint data-loss prevention, built on YARA-X.</strong>
</p>

<p align="center">
  <a href="https://github.com/CyberStill-GmbH/ferrispector/actions/workflows/tests.yaml"><img src="https://github.com/CyberStill-GmbH/ferrispector/actions/workflows/tests.yaml/badge.svg?branch=main" alt="Tests" /></a>
  <a href="https://github.com/CyberStill-GmbH/ferrispector/actions/workflows/rabbitdlp.yaml"><img src="https://github.com/CyberStill-GmbH/ferrispector/actions/workflows/rabbitdlp.yaml/badge.svg?branch=main" alt="RabbitDLP" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-BSD--3--Clause-blue.svg" alt="BSD-3-Clause License" /></a>
  <img src="https://img.shields.io/badge/Rust-1.95%2B-CE422B?logo=rust&logoColor=white" alt="Rust 1.95 or newer" />
  <a href="https://github.com/VirusTotal/yara-x"><img src="https://img.shields.io/badge/based%20on-YARA--X-informational" alt="Based on YARA-X" /></a>
</p>

---

## Overview

**Ferrispector** is an **independent fork of [YARA-X](https://github.com/VirusTotal/yara-x)**, the pattern-matching engine developed by VirusTotal, specialized for **data-loss prevention (DLP)** on endpoints. The repository has two parts:

1. **The Ferrispector engine** — YARA-X 1.24.0 plus DLP extensions: a `dlp` module that validates identifiers (payment cards, Peru RUC, AWS key IDs) and `yr scan --scan-archives` for Office and ZIP documents.
2. **RabbitDLP** ([`dlp/`](dlp/README.md)) — an endpoint DLP agent for Windows, macOS and Linux that uses the engine to find credentials, personal data and registered documents, encrypts sensitive files that reach a USB drive or a sync folder, controls USB storage on Windows, and reports redacted events to Wazuh.

> **Project status:** the engine tracks upstream YARA-X releases and runs the upstream test suite in CI. RabbitDLP is a **pilot**: it detects and neutralizes data on some channels but does not yet block every exfiltration path before it happens. Read [docs/dlp/STATUS.md](docs/dlp/STATUS.md) for the evidence and gaps, and [docs/dlp/ROADMAP.md](docs/dlp/ROADMAP.md) for the plan to an enterprise product. The crates, the `yr` executable and parts of the documentation still use YARA-X naming.

## Capabilities

Inherited from YARA-X:

- **Flexible pattern matching** — text strings, binary signatures, regular expressions, and logical conditions.
- **Command-line tooling** — scan targets, compile rules, check syntax, and format rules.
- **Integration surfaces** — Rust library, C API, Python bindings, and WebAssembly.

Added by Ferrispector:

- **`dlp` module** — `dlp.luhn`, `dlp.ruc_valid`, `dlp.aws_key_id`, `dlp.printable_ratio` to confirm that a match is a real identifier. See [docs/dlp/DLP-MODULE.md](docs/dlp/DLP-MODULE.md).
- **Archive scanning** — `yr scan --scan-archives` scans ZIP-based documents entry by entry, with XML converted to text and zip-bomb limits.
- **RabbitDLP endpoint agent** — detection in approved folders, exact-fingerprint quarantine, encrypt-on-egress (age), USB control, auto-update, graphical installers, Wazuh rules. See [dlp/README.md](dlp/README.md).

| RabbitDLP channel | Today |
| --- | --- |
| USB on Windows and Linux | Sensitive copies are encrypted after they land; Windows can also make USB read-only or blocked |
| Cloud sync folders on Windows | Encrypted after they land, if configured |
| Exchange Online mail | Transport rules block credentials server side (not yet in the SOC queue) |
| Browser uploads | Site blocking through browser policies only |
| Outlook attachment on the endpoint, desktop messaging apps, SMB, clipboard, print, macOS egress | **Not covered yet** |

## Downloads

RabbitDLP packages and installers are published on [GitHub Releases](https://github.com/CyberStill-GmbH/ferrispector/releases) under `rabbitdlp-v*` tags (no release has been cut yet), with `SHA256SUMS`, a CycloneDX SBOM and build provenance. Verify before installing:

```bash
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify RabbitDLP-Setup-linux-x64.run -R CyberStill-GmbH/ferrispector
```

Installers are not code-signed yet. See [docs/dlp/RELEASING.md](docs/dlp/RELEASING.md).

## Getting started

### Requirements

- **Rust 1.95.0 or newer**, as specified in the workspace manifest
- Cargo and Git
- An environment with the build dependencies required by the selected workspace components

### Build from source

```bash
git clone https://github.com/CyberStill-GmbH/ferrispector.git
cd ferrispector
cargo build --release -p yara-x-cli
```

The current command-line executable retains its upstream name:

```bash
./target/release/yr --help
```

On Windows, run `./target/release/yr.exe` (or `.\target\release\yr.exe` in PowerShell).

### Your first inspection

Save the following as `example.yar`:

```yara
rule ferrispector_demo : inspection {
    meta:
        description = "Basic demonstration rule"
        category = "example"

    strings:
        $marker = "FerrispectorTestString"
        $hex = { 46 65 72 72 69 73 }

    condition:
        $marker or $hex
}
```

Create a sample file and scan it:

```bash
printf 'FerrispectorTestString\n' > sample.txt
./target/release/yr scan example.yar sample.txt
```

A match indicates that the file contains at least one of the patterns defined in the rule. This example demonstrates signature matching, **not** a determination that a file is malicious.

## Repository layout

| Directory | Purpose |
| --- | --- |
| `lib/` | Core pattern-matching library |
| `cli/` | Command-line interface (`yr`) |
| `parser/` | Rule parsing components |
| `capi/` | C integration layer |
| `py/` | Python bindings |
| `js-wasm/` | JavaScript / WebAssembly integration |
| `dlp/` | RabbitDLP: endpoint agent, encryption helper, tests, Wazuh/M365/browser integrations |
| `docs/dlp/` | RabbitDLP status, architecture, roadmap, releasing and migration |
| `docs/` | Module developer guide |

## Project direction

The goal is an enterprise-grade, auditable endpoint DLP on an open engine: one classifier shared by the endpoint agent, an Outlook add-in and a browser extension; enforcement before the write on each OS (or Microsoft Purview where it is already licensed); managed exceptions; tenant key custody; and signed, attested releases. The phases and exit criteria are in [docs/dlp/ROADMAP.md](docs/dlp/ROADMAP.md). Items there are plans, not shipped features, until [docs/dlp/STATUS.md](docs/dlp/STATUS.md) says otherwise.

## Fork author and maintainer

**[César Adrián Guevara Salcedo (@CyberStill-GmbH)](https://github.com/CyberStill-GmbH)** maintains the Ferrispector fork and its independent development direction.

Ferrispector preserves the original YARA-X contributors' attribution. This maintainer credit refers to the fork, not authorship of the inherited upstream engine.

## Documentation and compatibility

Because Ferrispector is currently based on YARA-X, the upstream documentation remains the primary reference for its inherited engine and rule syntax:

- [Writing YARA-X rules](https://virustotal.github.io/yara-x/docs/writing_rules/anatomy-of-a-rule/)
- [YARA-X versus YARA](https://virustotal.github.io/yara-x/docs/intro/yara-x-vs-yara/)
- [Rule-level differences](https://virustotal.github.io/yara-x/docs/writing_rules/differences-with-yara/)

Not all YARA rules are necessarily compatible with YARA-X without adjustments. Refer to the upstream compatibility documentation when migrating rules.

## Contributing

Bug reports, documentation improvements, and development proposals can be submitted through [Ferrispector Issues](https://github.com/CyberStill-GmbH/ferrispector/issues). For source conventions and build checks, see [CONTRIBUTING.md](CONTRIBUTING.md).

**Note:** The current contribution guide is inherited from YARA-X and references upstream contribution and CLA requirements. Those instructions have not yet been adapted into a separate Ferrispector contributor policy.

## Acknowledgements and license

Ferrispector is derived from **[YARA-X](https://github.com/VirusTotal/yara-x)** by VirusTotal and its contributors. We acknowledge their work and preserve the upstream authorship and license notices. Ferrispector is **not affiliated with or endorsed by VirusTotal, Google, or the Rust Project**.

The source code is distributed under the **[BSD 3-Clause License](LICENSE)**, subject to the notices in the repository. See [AUTHORS](AUTHORS) and [CONTRIBUTORS](CONTRIBUTORS) for inherited attribution.

The Rust logo shown above belongs to the Rust Foundation and is used to indicate the implementation language; it is not a Ferrispector product mark. See the [Rust media guide and logo licensing information](https://rust-lang.org/policies/media-guide).
