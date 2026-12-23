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
| 0008 | [Prevention strategy: Purview Endpoint DLP where licensed, native pre-write hooks otherwise](0008-prevention-strategy.md) | Superseded |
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
| 0020 | [macOS pre-write control with Endpoint Security](0020-macos-endpoint-security.md) | Proposed |
| 0021 | [Windows pre-write control with a file-system minifilter](0021-windows-minifilter-prewrite.md) | Proposed |
| 0022 | [SMB shares: user-session helper that sees mapped drives](0022-smb-user-session-helper.md) | Proposed |
| 0023 | [Managed exceptions implementation: signed grants verified offline](0023-managed-exceptions-implementation.md) | Accepted |
| 0024 | [Age key rotation with dual-control recovery](0024-age-key-rotation.md) | Accepted |
| 0025 | [Optional coverage for unmanaged paths with ICAP and a Postfix milter](0025-unmanaged-path-coverage.md) | Proposed |
| 0026 | [Default validator policy](0026-default-validator-policy.md) | Accepted |
| 0027 | [Deployment formats for MDM: MSI, native Linux packages, and silent enrollment](0027-deployment-formats.md) | Accepted |
| 0028 | [Update channels: stable and beta rings, staged percentages, and health rollback](0028-update-channels.md) | Accepted |
| 0029 | [RabbitDLP changes merge to rabbitdlp/consolidate](0029-merge-target-consolidate.md) | Accepted |
| 0030 | [Native channel blocks; Purview is not the prevention path](0030-native-blocks-instead-of-purview.md) | Accepted |
| 0031 | [Default-on detection is six credential rules; other detectors stay off](0031-default-on-credential-rules.md) | Accepted |
| 0032 | [Code comments in Spanish, at file start and strategic spots](0032-spanish-code-comments.md) | Accepted |
| 0033 | [Scan only administrator-approved watch roots](0033-watch-roots-only.md) | Accepted |
| 0034 | [Exact-file catalog is SHA-256 only; quarantine is limited to that match](0034-exact-sha256-catalog.md) | Accepted |
| 0035 | [Agent archive text comes from rabbitdlp-protect, not yr --scan-archives](0035-extract-text-not-scan-archives.md) | Accepted |
| 0036 | [The last applied policy stays in force when the control plane is unreachable](0036-offline-last-policy.md) | Accepted |
| 0037 | [Enrollment token comes from a hidden prompt or a root-only file](0037-enrollment-token-not-on-argv.md) | Accepted |
| 0038 | [Endpoint updates come from the enrollment origin and must match the catalog SHA-256](0038-update-from-enrollment-origin.md) | Accepted |
| 0039 | [Windows USB control uses local removable-storage policy and does not overwrite GPO](0039-windows-usb-local-policy.md) | Accepted |
| 0040 | [Interim browser control is a site block, not content inspection](0040-browser-site-block.md) | Accepted |
| 0041 | [Mail control is Exchange transport rules, audit first, without Purview](0041-exchange-transport-rules.md) | Accepted |
| 0042 | [Shipping agents stay PowerShell on Windows and Python on Unix](0042-script-agents-until-rust.md) | Accepted |
| 0043 | [Detection quality is a synthetic corpus and a promotion gate](0043-synthetic-corpus-promotion-gate.md) | Accepted |
| 0044 | [Each platform ships a graphical installer around a contract-checked package](0044-graphical-installers.md) | Accepted |
| 0045 | [rabbitdlp-protect is its own crate, outside the YARA-X workspace](0045-protect-crate-outside-workspace.md) | Accepted |
| 0046 | [Optional OCR uses a local Tesseract binary](0046-ocr-tesseract.md) | Accepted |

Style is MADR: status, date, context, decision, consequences, alternatives. Status is one of Proposed, Accepted, Superseded, Deprecated.
