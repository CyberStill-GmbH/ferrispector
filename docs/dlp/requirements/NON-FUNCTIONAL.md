# RabbitDLP non-functional requirements

Same status vocabulary as [FUNCTIONAL.md](FUNCTIONAL.md). Each row has a measurable target and either a current value or `not measured`. "Current" is what this repository's code or tests show on 2026-12-17, not a production SLO from a fleet.

Identifiers are `NFR-<area>-<nnn>`: `SEC` security, `PRIV` privacy, `PERF` performance, `REL` reliability, `OPS` operations, `SUP` supply chain, `CMP` compliance, `PORT` portability, `MNT` maintainability.

## NFR-SEC security

| ID | Requirement | Target | Current | Status | Verification |
|---|---|---|---|---|---|
| NFR-SEC-001 | Secret files the installer creates on Windows shall be readable only by SYSTEM and Administrators, addressed by SID, with a DACL that drops inherited and previously explicit ACEs. | Two allow ACEs: `S-1-5-18` and `S-1-5-32-544`. No other ACE remains. | That DACL is what `Set-PrivateAcl` writes. The connectivity test grants an extra user ACE and requires it to be gone. | Implemented | `dlp/tests/test-windows-installer-connectivity.ps1`, `dlp/tests/test_rabbitdlp_installers.py` |
| NFR-SEC-002 | On macOS and Linux the credential, config, and event files shall be mode `0600` and owned by root. | Mode `0600`, uid 0. | Installer sets `chmod 0600`. The token reader refuses a file that is not root-owned or is group/world accessible. No test executes that refusal. | Partial | `dlp/endpoint/install-unix-endpoint.sh`, `dlp/endpoint/ferrispector.py` |
| NFR-SEC-003 | The age identity shall not be stored on the endpoint. The agent shall call `check`, `protect`, `extract-text`, and, when a text-v1 catalog is present, `fingerprint`. It shall not pass `--identity`. | Zero identity files under the agent data directory after a protect cycle. | Windows end-to-end test keeps the identity outside the data directory and opens ciphertext with it. Agent modules do not pass `--identity`. The text-v1 tests assert `fingerprint --in` and the absence of `--identity`. | Implemented | `dlp/tests/test-ferrispector-protection.ps1`, `dlp/tests/test_text_fingerprint_agent.py`, `dlp/endpoint/rabbitdlp-protect.ps1`, `dlp/endpoint/ferrispector.py` |
| NFR-SEC-004 | A compromised console shall not be able to replace an already pinned age recipient. | `RECIPIENT_PIN_MISMATCH`, pin unchanged, later files still open with the original identity. | Demonstrated by the Windows protection test and the Linux unit test. | Implemented | `dlp/tests/test-ferrispector-protection.ps1`, `dlp/tests/test_linux_egress_protection.py` |
| NFR-SEC-005 | An installer shall refuse a package whose pinned engine, rules, fingerprint catalog, or encryption helper hash does not match `manifest.json`. | Mismatch is a contract error before the host is modified. | Unit tests reject a tampered package and a foreign architecture. | Implemented | `dlp/tests/test_package_contract.py`, `dlp/tests/test_rabbitdlp_installers.py` |
| NFR-SEC-006 | An update shall not replace the installation unless the downloaded ZIP matches the catalog SHA-256. | Damaged or non-newer catalogs do not call upgrade. | Covered by `test_agent_update.py`. | Implemented | `dlp/tests/test_agent_update.py` |
| NFR-SEC-007 | Sustained loss of heartbeat shall become a Wazuh alert distinct from a single failure. | Rule 101118 after 10 matches of 101117 in 600 seconds. | The rule and the logtest expectation exist. No test stops a real service and waits for the alert. | Partial | `dlp/integrations/wazuh/rules/rabbitdlp_rules.xml`, `dlp/tests/dlp-logtest-expected.txt`, `dlp/tests/check-logtest.py` |
| NFR-SEC-008 | A local administrator stopping or replacing the agent shall produce a tamper alert that is not only "heartbeat missing". | One alert within one heartbeat interval of the stop, with a dedicated reason code. | `not measured`. No self-protection code. | Planned | `-` |

There is no TLS certificate pin. The agent requires an `https` URL and a bearer credential. A trusted-CA or DNS compromise of the enrollment origin is residual; see [THREAT-MODEL.md](../security/THREAT-MODEL.md).

## NFR-PRIV privacy

| ID | Requirement | Target | Current | Status | Verification |
|---|---|---|---|---|---|
| NFR-PRIV-001 | Telemetry shall not contain a path, a file name, or file content. | Zero occurrences of those values in `events.jsonl` for the fixtures the tests write. | Unix scan summaries and the Windows protection run assert the secret strings are absent. | Implemented | `dlp/tests/test_ferrispector_telemetry.py`, `dlp/tests/test-ferrispector-telemetry.ps1`, `dlp/tests/test-ferrispector-protection.ps1` |
| NFR-PRIV-002 | Diagnostics shall omit exception messages, because those messages can contain paths. | Records contain `code`, optional `error_type`, optional `http_status` only. | Both agents write that shape. No test reads `diagnostics.log`. | Partial | `dlp/endpoint/ferrispector.py`, `dlp/endpoint/ferrispector.ps1` |
| NFR-PRIV-003 | Personal-data detectors shall stay out of the default rule set until Privacy accepts their false-positive rate. | `DEFAULT_RULES` has none of `B89_PII_*`. | The eight-digit rule is tested absent from `DEFAULT_RULES`. DNI and RUC are absent from the same set and are not separately asserted. | Partial | `dlp/tests/test-eight-digit-rule.py`, `dlp/endpoint/ferrispector.py`, `dlp/endpoint/policy/starter-credentials.yar` |
| NFR-PRIV-004 | A quarantine record may store the original path for an administrative restore. That path shall not be copied into the event stream. | Events for a quarantined hash contain no path. The record stays on a root-only directory. | Event redaction is tested. The quarantine record's `original_path` field is not covered by a test that writes a record. | Partial | `dlp/tests/test_ferrispector_telemetry.py`, `dlp/endpoint/ferrispector.py` |
| NFR-PRIV-005 | The fingerprint catalog distributed to endpoints shall be hashes only. | SHA-256 lines match `[a-f0-9]{64}`. Text-v1 lines match `text-v1:[a-f0-9]{64}`. No names. Cap 100,000 entries. | Both agents reject any other line. The policy parser rejects 100,001 text-v1 values. | Partial | `dlp/endpoint/ferrispector.py`, `dlp/tests/test_text_fingerprint_agent.py`, `dlp/tests/run-dlp-corpus.py` |

Quarantine content is the file itself, kept for restore. It is local evidence, not telemetry. It is capped and never auto-deleted (`NFR-PERF-002`).

## NFR-PERF performance

| ID | Requirement | Target | Current | Status | Verification |
|---|---|---|---|---|---|
| NFR-PERF-001 | While the API is reachable, a published revision shall be visible to a running agent within 30 seconds, and liveness shall not depend on the scan loop. | Short poll at most every 5 seconds; full document and heartbeat every 30 seconds. | Those intervals are constants in both agents. Fleet latency is `not measured`. No test fails if the constants change. | Partial | `dlp/endpoint/ferrispector.py`, `dlp/endpoint/ferrispector.ps1` |
| NFR-PERF-002 | Local logs and quarantine shall stay within configured caps, and hitting a cap shall not delete evidence. | Defaults: events 10 MiB times 5, diagnostics 2 MiB times 3, quarantine 1 GiB, at least 512 MiB free. | Rotation and the quarantine refusal are unit-tested. The 1 GiB default is clamped in code; the test uses a lowered cap. | Implemented | `dlp/tests/test_ferrispector_telemetry.py` |
| NFR-PERF-003 | Text extraction shall bound uncompressed bytes, entry count, and ZIP depth so one archive cannot fill the disk. | 64 MiB uncompressed, 10,000 entries, depth 3. | Constants and unit tests in `extract.rs`. | Implemented | `dlp/protect/src/extract.rs` |
| NFR-PERF-004 | CPU, memory, and scan latency shall have SLOs measured in CI on reference hardware. | Budgets recorded in CI and not exceeded on that hardware. | `not measured`. | Planned | `-` |
| NFR-PERF-005 | The text-fingerprint helper shall stay inside its own limits when it is invoked. | 8 MiB file, 100 PDF pages, 2 MiB DOCX body XML, 2,000 ZIP entries, 512,000 characters, 10 seconds inside the helper. | Python and `rabbitdlp-protect fingerprint` enforce the helper limits. The agent calls `fingerprint --in` only when the text-v1 catalog is non-empty and the file starts with `%PDF-` or `PK\x03\x04`, and it bounds that process at 12 seconds. | Partial | `dlp/endpoint/document_fingerprint/test_fingerprint.py`, `dlp/protect/src/fingerprint.rs`, `dlp/tests/test_text_fingerprint_agent.py` |

The engine still runs as a subprocess per scan. An embedded library is [ADR 0011](../adr/0011-unified-rust-agent.md), not a current latency claim.

## NFR-REL reliability

| ID | Requirement | Target | Current | Status | Verification |
|---|---|---|---|---|---|
| NFR-REL-001 | A failure to append an event shall be counted and shall not crash the scan loop. | Process stays up; `events_write_failures` increments. | Unix unit test points the event path at a directory and expects no exception. | Implemented | `dlp/tests/test_ferrispector_telemetry.py` |
| NFR-REL-002 | After a restart with no network, encrypt-on-egress shall follow the last stored policy. | A new sensitive file on an egress path is still encrypted. | Windows protection test. Linux real-drive test starts from a stored state file when the package and root are available. | Implemented | `dlp/tests/test-ferrispector-protection.ps1`, `dlp/tests/test_linux_egress_protection.py` |
| NFR-REL-003 | A missing or invalid encryption helper shall disable encryption and shall leave detection running. | `protection_unavailable` set, watch loop still emits `scan_summary`. | The Windows module returns without `ready` when the tool or recipient is missing. No test deletes the helper and asserts that scanning continues. | Partial | `dlp/endpoint/rabbitdlp-protect.ps1`, `dlp/endpoint/ferrispector.py` |
| NFR-REL-004 | Files that were already in an egress location when protection is turned on shall not be bulk-encrypted. | Byte-identical plaintext remains for pre-existing files; new copies are encrypted. | Asserted for Windows egress folders and for `protect_mode` `all`. | Implemented | `dlp/tests/test-ferrispector-protection.ps1` |
| NFR-REL-005 | A release shall roll back automatically when heartbeat or acknowledgement rates drop after a staged update. | Rollback without an operator, with the previous package still `accepted`. | `not measured`. Not implemented. | Planned | `-` |

Post-write encryption can lose the race with a cloud sync client. That is a residual of the mechanism, not a reliability bug in the retry loop. The Windows agent retries `FILE_BUSY` and `FILE_CHANGED`. See the threat model.

## NFR-OPS operations

| ID | Requirement | Target | Current | Status | Verification |
|---|---|---|---|---|---|
| NFR-OPS-001 | A change under `dlp/` shall run unit tests, offline Wazuh fixtures, a Manager 4.14.8 logtest, the corpus on `yr` built from this tree, and encrypt-on-egress on Windows and on a Linux loop device. | Those jobs are required on the RabbitDLP workflow and fail the branch when they fail. | `.github/workflows/rabbitdlp.yaml` defines them. This row does not claim a particular run was green. | Implemented | `.github/workflows/rabbitdlp.yaml`, `dlp/tests/test_docs.py` |
| NFR-OPS-002 | A supported install shall be shown on physical USB media (FAT32, exFAT, NTFS), on an elevated clean Windows 10 22H2 and Windows 11 install for x64 and arm64, on Ubuntu and Fedora desktops with automount, on a macOS build host, and in an authorized Exchange tenant. | One recorded run per row, with version, command, and redacted output. | `not measured`. | Planned | `-` |
| NFR-OPS-003 | Until installers are signed, the release manifest and the release notes shall say so. | `signing.signed` is false when no hook is configured, and the notes warn about SmartScreen and Gatekeeper. | The builder records that reason. The release workflow prints the warning from the manifest. No published release exists yet. | Partial | `dlp/tests/test_package_contract.py`, `.github/workflows/rabbitdlp-release.yaml` |
| NFR-OPS-004 | Declared minimum OS versions shall stay `verified: false` until a field install on that floor is recorded. | Every package in the release manifest has `minimumOs.verified` false. | The builder writes false. The unit test asserts it. | Implemented | `dlp/tests/test_package_contract.py` |

Declared floors, not yet field-proven: Windows 10 22H2 or Windows Server 2019 with PowerShell 5.1; macOS 12 with Python 3 and a Wazuh agent; a glibc distribution with systemd, Python 3, and a Wazuh agent (`MINIMUM_OS` in `dlp/endpoint/package_contract.py`).

## NFR-SUP supply chain

| ID | Requirement | Target | Current | Status | Verification |
|---|---|---|---|---|---|
| NFR-SUP-001 | GitHub Actions used by the RabbitDLP workflows shall be pinned to a commit SHA, not a floating tag. | Every `uses:` in `rabbitdlp.yaml` and `rabbitdlp-release.yaml` is a 40-character SHA. | Both files pin SHAs with a version comment. | Implemented | `.github/workflows/rabbitdlp.yaml`, `.github/workflows/rabbitdlp-release.yaml`, `dlp/tests/test_docs.py` |
| NFR-SUP-002 | A tagged product release shall publish `SHA256SUMS`, a CycloneDX 1.5 SBOM, and a build-provenance attestation for the packages, installers, release manifest, and SBOM. | `gh attestation verify` succeeds for each attested subject. `sha256sum -c SHA256SUMS` succeeds. | The workflow requests `id-token: write` and `attestations: write` and calls `actions/attest-build-provenance` on tags only. The builder writes the SBOM. No attested release exists, so verification against GitHub is `not measured`. | Partial | `.github/workflows/rabbitdlp-release.yaml`, `dlp/tests/test_package_contract.py` |
| NFR-SUP-003 | Signing keys shall be available only to a GitHub environment that requires reviewers, not as repository-wide secrets. | Hook unset in ordinary CI. A release that signs uses an environment with required reviewers. | Hook behavior is tested. No signing environment is configured. | Planned | `-` |
| NFR-SUP-004 | Product releases shall bundle `yr` and `rabbitdlp-protect` built from the tagged commit of this repository, not the upstream YARA-X binary. | Release manifest engine name is `Ferrispector CLI` and `engine.version` is the workspace version. | The release workflow sets `RABBITDLP_ENGINE_DIR` to the fork artifacts. A local build without that variable still downloads the pinned upstream CLI. The fork path is unit-tested. | Partial | `dlp/tests/test_package_contract.py`, `.github/workflows/rabbitdlp-release.yaml` |

Upstream publish jobs (crates.io, PyPI, npm, VS Code Marketplace) stay disabled outside `VirusTotal/yara-x`. See [RELEASING.md](../RELEASING.md).

## NFR-CMP compliance

| ID | Requirement | Target | Current | Status | Verification |
|---|---|---|---|---|---|
| NFR-CMP-001 | A channel shall be described as prevented only when a test shows the sensitive bytes are unreadable or were never written, and the event for that action is classified. | Channel matrix matches the tests cited on this page and in [FUNCTIONAL.md](FUNCTIONAL.md). | USB and Windows egress folders meet the post-write bar in CI. Outlook OnMessageSend meets the deny bar on a mailbox double. macOS egress, browser content, SMB, clipboard, and print do not. | Partial | `dlp/tests/test-ferrispector-protection.ps1`, `dlp/tests/test_linux_egress_protection.py`, `dlp/tests/test_outlook_onmessagesend.py`, `docs/dlp/STATUS.md` |
| NFR-CMP-002 | Events shall not contain a primary account number or sensitive authentication data. Card detection, when added, shall be opt-in and shall not log the matched digits. | No PAN or SAD substring in `events.jsonl`. Default policy has no card rule. | Event redaction tests use credential fixtures, not PANs. The starter policy has no `dlp.luhn` rule. The opt-in card rule stays off by default (`FR-DET-010`). | Partial | `dlp/tests/test_ferrispector_telemetry.py`, `dlp/endpoint/policy/starter-credentials.yar` |
| NFR-CMP-003 | The threat model and the control mapping below shall be updated in the same change as a new prevention control. | A new channel row in `FR-CHN` has a threat id and a mapping row. | This document is the first mapping. Nothing enforces it beyond review. | Partial | `docs/dlp/security/THREAT-MODEL.md`, `docs/dlp/requirements/NON-FUNCTIONAL.md` |

### Control mapping

Honest reading: RabbitDLP is a pilot. It supports pieces of these controls for specific channels. It does not, by itself, satisfy them for an organization.

| Control | What this repository actually does | Gap |
|---|---|---|
| ISO/IEC 27001:2022 A.8.12 Data leakage prevention | Detects credentials and exact file hashes in approved folders. Makes a sensitive copy unreadable after it lands on Windows USB, Windows egress folders, or Linux USB. Can set Windows removable storage read-only or blocked in code that has no automated apply test. The Outlook add-in can deny a credential send in the harness. | USB and sync-folder prevention is still post-write. Outlook deny is not tenant-proven. Browser content, desktop apps, SMB, clipboard, print, and macOS egress are open. |
| NIST SP 800-53 AC-4 Information flow enforcement | Post-write encryption is a flow control for the channels in `FR-CHN-001` through `FR-CHN-004`. Windows USB policy is an additional flow control when an operator turns it on. Exchange transport rules can block credential mail server-side; only simulated cmdlets have been run. Outlook `OnMessageSend` can deny a send before the mailbox double stores the body. | USB and sync folders still hold plaintext first. Outlook deny is harness-only. Signed managed exceptions (`FR-FLT-015`) do not exist; the Outlook harness honors a content-hash exception list. |
| NIST SP 800-53 SC-7 Boundary protection | The agent speaks HTTPS to the enrollment origin, checks package hashes, and does not accept a non-HTTPS control-plane URL. Browser site-block is a managed deny-list, tested in a temporary registry branch. | No network boundary on the endpoint for arbitrary HTTPS uploads. No certificate pin. USBGuard and fanotify permission events are proposed ([ADR 0013](../adr/0013-linux-fanotify-and-usbguard.md)), not shipped. |
| NIST SP 800-53 SI-4 System monitoring | Wazuh rules 101110-101134 classify the event types, including sustained failures. The corpus and promotion gate track detection quality on synthetic cases. | Monitoring does not see channels the agent and the Outlook add-in do not instrument. Mail reports go to a mailbox, not the SOC queue (`FR-EVT-007`). The corpus has not been formally accepted by the SOC. Outlook events have not been ingested from a tenant. |
| NIST SP 800-53 AU-2 and AU-12 Audit events and generation | The agent generates a defined event set, redacted, and the installer points the local Wazuh agent at `events.jsonl`. Outlook `channel_decision` events distinguish detected, blocked, allowed by exception, and encrypted. Rule fixtures and logtest check the manager side. | Events omit the interactive user and the path. AU-12 record review and retention are platform concerns in `b89-secops`, not this repo. Quarantine paths stay on the endpoint. Outlook events have not been collected from a real client. |
| PCI DSS v4.0 Requirement 3 (stored account data) and Requirement 4 (transmission) | The product does not store PAN in events or in the fingerprint catalog. It has no card rule in the default policy. Egress encryption is age, which protects a file that already landed, not a cardholder-data transmission channel. | Requirement 3 and 4 are not met by deploying RabbitDLP. There is no evidence of PAN discovery in motion, no tested encryption of cardholder data across an open network, and no claim of a PCI-validated application. `FR-DET-010` adds only an opt-in detector, and that rule stays out of the default policy. |

## NFR-PORT portability

| ID | Requirement | Target | Current | Status | Verification |
|---|---|---|---|---|---|
| NFR-PORT-001 | Packages shall be identified only as `windows`, `macos`, or `linux` plus `x64` or `arm64`. | Six ids. Any other pair is a contract error. Upstream triples never appear in the identity fields. | The contract test accepts each of the six and rejects mismatches. | Implemented | `dlp/tests/test_package_contract.py` |
| NFR-PORT-002 | A package built on a Windows runner shall still install on Linux and macOS. | Shell scripts and Python in the ZIP use LF. PowerShell and Inno Setup sources use CRLF. | `.gitattributes` says so. No test unzips a package and rejects CR in a shell script. | Partial | `.gitattributes`, `dlp/tests/test_rabbitdlp_installers.py` |
| NFR-PORT-003 | The Windows agent shall run on Windows PowerShell 5.1, including a host whose Administrators group is localized. | No dependency on the English account name `BUILTIN\Administrators`. Heartbeat code compiles with the .NET Framework C# compiler used by Add-Type. | Installer tests assert SIDs. The heartbeat type is in the agent. A localized-Windows install is `not measured`. | Partial | `dlp/tests/test_rabbitdlp_installers.py`, `dlp/endpoint/ferrispector.ps1` |

## NFR-MNT maintainability

| ID | Requirement | Target | Current | Status | Verification |
|---|---|---|---|---|---|
| NFR-MNT-001 | The Ferrispector CLI version in the package contract shall match `[workspace.package].version`. | Equal strings, or the unit test fails. | `1.24.0-b89.1` on both sides. | Implemented | `dlp/tests/test_package_contract.py`, `Cargo.toml` |
| NFR-MNT-002 | Shared contracts shall be versioned: package manifest `b89.rabbitdlp.package-manifest/1`, release manifest `b89.rabbitdlp.release-manifest/1`, event `integration` `b89_ferrispector`, Wazuh ids 101110-101139. | A second schema is rejected by installers. Rule ids outside the shipped set are not in `rabbitdlp_rules.xml`. | Both schemas are constants and tested. Shipped ids are 101110-101134. 101130 and 101135-101139 stay reserved. Cross-repo review is a process, not a test. | Partial | `dlp/tests/test_package_contract.py`, `dlp/integrations/wazuh/rules/rabbitdlp_rules.xml` |
| NFR-MNT-003 | Documentation under `docs/dlp/` and `dlp/` shall keep relative links, ADR shape, requirement ids, and Mermaid blocks checkable in the unit suite. | `python -m unittest discover -s dlp/tests -p "test_*.py"` fails with a path and a reason when one of those breaks. | `dlp/tests/test_docs.py` implements the checks. | Implemented | `dlp/tests/test_docs.py` |
| NFR-MNT-004 | The fork shall remain able to take an upstream YARA-X release without renaming the `yr` binary or dropping the BSD-3-Clause notices shipped in the package. | `yr` still the CLI name. `THIRD-PARTY-NOTICES.txt` is the manifest's `licenseNotice`. | Both are true in this tree. Tracking the next upstream tag is `not measured`. | Partial | `dlp/endpoint/package_contract.py`, `dlp/endpoint/THIRD-PARTY-NOTICES.txt`, `README.md` |
