# RabbitDLP

Endpoint data-loss prevention built on the Ferrispector engine. This directory holds everything
that runs on an endpoint or ships inside a RabbitDLP package. The control plane (API, database,
console) lives in the B89 platform repository.

**Status: pilot, not production-ready.** Read [STATUS.md](../docs/dlp/STATUS.md) before
deploying.

| Directory | Contents |
|---|---|
| [`endpoint/`](endpoint/README.md) | Windows (PowerShell) and macOS/Linux (Python) agents, installers, package builders, starter policy, macOS pre-write channel, SMB user-session helper |
| [`protect/`](protect/) | `rabbitdlp-protect`, the Rust helper that extracts text from Office/PDF/ZIP and encrypts files with age |
| [`agent/`](agent/) | `rabbitdlp-agent` skeleton: loads policy, scans with the Ferrispector library, emits redacted events. Script agents remain supported. |
| [`tests/`](tests/) | Unit tests, detection corpus and promotion gate, Wazuh fixtures, end-to-end encryption tests |
| [`windows-prewrite/`](windows-prewrite/README.md) | Windows minifilter design and userspace pre-write bridge (driver not loadable without attestation signing) |
| [`integrations/wazuh/`](integrations/wazuh/README.md) | Wazuh rules 101110-101139 and 102200-102249, and agent groups |
| [`integrations/m365-exchange/`](integrations/m365-exchange/README.md) | Exchange Online transport rules for credentials in mail |
| [`integrations/outlook-addin/`](integrations/outlook-addin/README.md) | Outlook `OnMessageSend` add-in (audit first, then block or off) |
| [`classify/`](classify/README.md) | Classification API the Outlook add-in calls (`yr` + starter policy) |
| [`integrations/windows-egress-channels/`](integrations/windows-egress-channels/README.md) | Browser site-block policies |
| [`browser/`](browser/README.md) | Edge/Chrome extension and native-messaging host for uploads and paste |

Documentation:

- [Documentation index](../docs/dlp/README.md) - what each document is for
- [STATUS.md](../docs/dlp/STATUS.md) - what works, what is proven, what is missing
- [ARCHITECTURE.md](../docs/dlp/ARCHITECTURE.md) - components, contracts, event schema, target design
- [C4 model](../docs/dlp/architecture/C4.md) - context, containers, components, deployment
- [Functional requirements](../docs/dlp/requirements/FUNCTIONAL.md) and [non-functional requirements](../docs/dlp/requirements/NON-FUNCTIONAL.md)
- [Threat model](../docs/dlp/security/THREAT-MODEL.md) - STRIDE, trust boundaries, residual risk
- [ADRs](../docs/dlp/adr/README.md) - architecture decisions
- [ROADMAP.md](../docs/dlp/ROADMAP.md) - phased plan to an enterprise product
- [RELEASING.md](../docs/dlp/RELEASING.md) - versions, GitHub Releases, verification, signing
- [MIGRATION.md](../docs/dlp/MIGRATION.md) - what moved from b89-secops and the cut-over
- [DLP-MODULE.md](../docs/dlp/DLP-MODULE.md) - the `dlp` YARA module and `yr scan --scan-archives`

## Develop and test

Requirements: Python 3.10+, PowerShell 5.1+ (Windows tests), Rust stable for `protect/` and the
engine.

```sh
# Agent, package contract, installers, updater, browser channel (Linux root-only tests are skipped)
python -m unittest discover -s dlp/tests -p "test_*.py" -v

# Wazuh rules against synthetic events (offline)
python dlp/tests/validate-dlp-fixtures.py

# Detection corpus with the engine from this repository, then the promotion gate
cargo build --release --bin yr
python dlp/tests/run-dlp-corpus.py --engine yr --yr target/release/yr --out /tmp/corpus
python dlp/tests/dlp-promotion-gate.py --matrix /tmp/corpus/matrix.json

# Encryption helper
cargo test --locked --manifest-path dlp/protect/Cargo.toml

# Outlook OnMessageSend harness (needs yr from this repository)
cargo build --locked --release --bin yr
RABBITDLP_FORK_YR=target/release/yr python3 -m unittest dlp.tests.test_outlook_onmessagesend -v

# Unified Rust agent skeleton
cargo test --locked --manifest-path dlp/agent/Cargo.toml
```

Set `B89_SECOPS_ROOT=/path/to/b89-secops` to also check that the control plane's default rule
list matches the agents'.

CI: [`.github/workflows/rabbitdlp.yaml`](../.github/workflows/rabbitdlp.yaml). Releases:
[`.github/workflows/rabbitdlp-release.yaml`](../.github/workflows/rabbitdlp-release.yaml).
