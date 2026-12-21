# Architecture Decision Records

Records for RabbitDLP.

| Number | Title | Status |
|---|---|---|
| 0001 | [Fork YARA-X as the Ferrispector engine and track upstream releases](0001-fork-yara-x-engine.md) | Accepted |
| 0002 | [Split endpoint code into Ferrispector and keep the control plane in b89-secops](0002-split-endpoint-and-control-plane.md) | Accepted |
| 0003 | [Post-write encrypt-on-egress with age (X25519) as interim prevention](0003-post-write-encrypt-on-egress.md) | Accepted |
| 0004 | [Privacy-preserving telemetry: no paths or content in events, personal-data detectors off by default](0004-privacy-preserving-telemetry.md) | Accepted |
| 0005 | [Package contract pins accepted engines and releases bundle the fork-built engine](0005-pinned-engines-and-fork-releases.md) | Accepted |
| 0006 | [Supply chain: GitHub Releases with checksums, SBOM, provenance, and a signing hook](0006-supply-chain-releases.md) | Accepted |
| 0007 | [Wazuh as event transport and SIEM, with a reserved rule range](0007-wazuh-event-transport.md) | Accepted |
| 0008 | [Prevention strategy: Purview Endpoint DLP where licensed, native pre-write hooks otherwise](0008-prevention-strategy.md) | Accepted |
| 0009 | [Validator rules require the Ferrispector engine](0009-validator-rules-require-ferrispector-engine.md) | Accepted |
| 0010 | [text-v1 fingerprint in rabbitdlp-protect](0010-text-v1-fingerprint.md) | Accepted |
| 0011 | [Unified Rust agent embedding the engine](0011-unified-rust-agent.md) | Proposed |
| 0012 | [Managed exceptions: admin-only, time-bound, signed, and verifiable offline](0012-managed-exceptions.md) | Proposed |
| 0013 | [Linux pre-write control with fanotify permission events and USBGuard](0013-linux-fanotify-and-usbguard.md) | Proposed |
| 0014 | [Windows private ACLs: a fresh DACL by SID via SetAccessControl](0014-windows-private-acls.md) | Accepted |
| 0015 | [Line endings: dlp stored as LF, PowerShell and Inno Setup as CRLF](0015-line-endings.md) | Accepted |
| 0016 | [text-v1 fingerprint in the endpoint agents](0016-text-v1-agent.md) | Accepted |
| 0017 | [Exact data match with salted identifier hashes](0017-exact-data-match.md) | Accepted |
| 0018 | [Partial-document similarity by word shingles](0018-shingle-similarity.md) | Accepted |
| 0019 | [Optional OCR stays off, and no engine is wired](0019-ocr-optional.md) | Superseded |
| 0021 | [Windows pre-write control with a file-system minifilter](0021-windows-minifilter-prewrite.md) | Proposed |
| 0026 | [Default validator policy](0026-default-validator-policy.md) | Accepted |
| 0027 | [Deployment formats for MDM: MSI, native Linux packages, and silent enrollment](0027-deployment-formats.md) | Accepted |
| 0028 | [Update channels: stable and beta rings, staged percentages, and health rollback](0028-update-channels.md) | Accepted |
| 0046 | [Optional OCR uses a local Tesseract binary](0046-ocr-tesseract.md) | Accepted |

Style is MADR: status, date, context, decision, consequences, alternatives. Status is one of Proposed, Accepted, Superseded, Deprecated.
