# RabbitDLP functional requirements

Scope: RabbitDLP product `1.3.0` on the Ferrispector engine `1.24.0-b89.1`, as implemented in this repository, plus the work in [ROADMAP.md](../ROADMAP.md) phases 1-5. The control plane (enrollment tokens, compare-and-swap policy writes, group resolution, console) lives in `b89-secops` and is not executed by the tests cited here. Where a row depends on that service, the requirement says so and the status covers only what this repository can show.

Identifiers are `FR-<area>-<nnn>`: `DET` detection, `POL` policy, `CHN` channels, `ENC` encryption, `EVT` telemetry, `FLT` fleet operations, `PKG` packaging, `INT` integrations. Priority is MoSCoW. Status is `Implemented` (behavior and a check in this repo), `Partial` (code exists, the check covers only part of the statement, or the proof stops short of a real host or tenant), or `Planned` (not in the tree). Verification lists repo-relative tests or scripts, the literal `field test`, or `-` when nothing in this repo checks it yet.

`FR-DET-010` is the validator-backed rules in [ADR 0009](../adr/0009-validator-rules-require-ferrispector-engine.md). `FR-DET-011` is the text-v1 command in [ADR 0010](../adr/0010-text-v1-fingerprint.md). `FR-DET-017` is that digest in the endpoint agents ([ADR 0016](../adr/0016-text-v1-agent.md)). `FR-DET-018`, `FR-DET-019`, and `FR-DET-020` are the matcher, the shingle comparison, and the OCR refusal in [ADR 0017](../adr/0017-exact-data-match.md), [ADR 0018](../adr/0018-shingle-similarity.md), and [ADR 0019](../adr/0019-ocr-optional.md).

## FR-DET detection

| ID | Requirement | Priority | Status | Verification | Phase |
|---|---|---|---|---|---|
| FR-DET-001 | The agent shall scan only the administrator-approved watch roots, shall report a root it cannot read as degraded coverage, and shall not walk the rest of the disk. | Must | Implemented | `dlp/tests/test_ferrispector_telemetry.py` | 0 |
| FR-DET-002 | The agent shall not follow symlinks or junctions. On Windows it shall skip a reparse point that is a link or that would download a cloud-only file, and it may scan a hydrated file in an explicitly selected cloud-files folder. | Must | Partial | `dlp/endpoint/ferrispector.py`, `dlp/endpoint/ferrispector.ps1` | 0 |
| FR-DET-003 | The agent shall hash each regular file with SHA-256 and shall raise `B89_DLP_EXACT_FILE_FINGERPRINT` when that hash is in the catalog of 64-character hex digests. | Must | Implemented | `dlp/tests/run-dlp-corpus.py`, `dlp/tests/dlp-promotion-gate.py` | 0 |
| FR-DET-004 | The packaged policy shall detect the six default credential shapes (PEM private key, GitHub token, Slack token, Google API key, Azure Storage account key, OpenAI API key) on synthetic corpus cases accepted by the promotion gate. | Must | Implemented | `dlp/tests/run-dlp-corpus.py`, `dlp/tests/dlp-promotion-gate.py`, `dlp/endpoint/policy/starter-credentials.yar` | 0 |
| FR-DET-005 | The agent shall leave `B89_PII_EIGHT_DIGITS` out of the default rule set, shall apply it only from `extendedEnabledRuleIds`, and shall acknowledge `extendedAppliedRuleIds` after installing that policy. | Must | Implemented | `dlp/tests/test-eight-digit-rule.py` | 0 |
| FR-DET-006 | The agent shall alert on `B89_SECRET_SHORT_PASSWORD` and shall not encrypt a file when that rule is the only match. | Must | Implemented | `dlp/tests/test-ferrispector-protection.ps1` | 0 |
| FR-DET-007 | The agent shall extract visible text from Office, PDF, and ZIP documents with `rabbitdlp-protect extract-text` (ZIP nested to three levels) and shall scan that text with the compiled policy. | Must | Implemented | `dlp/tests/test-ferrispector-protection.ps1`, `dlp/protect/src/extract.rs` | 0 |
| FR-DET-008 | The agent shall not pass `--scan-archives` to `yr`. Archive text for the agent comes from `rabbitdlp-protect`. | Must | Partial | `dlp/endpoint/ferrispector.py`, `dlp/endpoint/ferrispector.ps1` | 0 |
| FR-DET-009 | The Ferrispector engine shall expose `dlp.luhn`, `dlp.ruc_valid`, `dlp.aws_key_id`, and `dlp.printable_ratio` to rules compiled by this repository's `yr`. | Must | Implemented | `lib/src/modules/dlp.rs`, `.github/workflows/rabbitdlp.yaml` | 0 |
| FR-DET-010 | The package shall include opt-in rules that call `dlp.luhn` for payment-card numbers, `dlp.ruc_valid` for a Peru RUC check digit, and `dlp.aws_key_id` for an AWS access key ID shape, and those rules shall be compiled only when the package engine is Ferrispector CLI. | Should | Implemented | `dlp/tests/test_validated_detections.py`, `dlp/tests/run-dlp-corpus.py` | 3 |
| FR-DET-011 | `rabbitdlp-protect fingerprint` shall emit a `text-v1` document digest that is bit-exact with the Python reference in `dlp/endpoint/document_fingerprint`. | Should | Implemented | `dlp/protect/tests/fingerprint_cli.rs`, `dlp/endpoint/document_fingerprint/test_fingerprint.py` | 3 |
| FR-DET-012 | A text fingerprint library shall recognize the same normalized text in a text PDF and a DOCX (`text-v1`) without sending document bytes off the host. The endpoint agents compare that digest with an optional catalog. Console registration is not in this repository. | Should | Partial | `dlp/endpoint/document_fingerprint/test_fingerprint.py`, `dlp/protect/tests/fingerprint_cli.rs`, `dlp/tests/test_text_fingerprint_agent.py` | 3 |
| FR-DET-013 | When policy enables it, the agent shall quarantine only an exact SHA-256 catalog match, shall verify the hash before and after the copy, shall refuse when the store or free space is below the configured floor, and shall not delete quarantine evidence to make room. | Must | Partial | `dlp/tests/test_ferrispector_telemetry.py`, `dlp/endpoint/ferrispector.py`, `dlp/endpoint/rabbitdlp-quarantine.ps1` | 0 |
| FR-DET-014 | The agent shall offer exact data match of customer identifiers as salted hashes distributed in policy. The matcher exists. The agents do not call it. | Could | Partial | `dlp/tests/test_exact_data_match.py`, `dlp/protect/tests/detection_depth_cli.rs` | 3 |
| FR-DET-015 | The agent shall offer partial-document similarity for edited copies behind a feature flag. The comparison exists. The agents do not call it. | Could | Partial | `dlp/tests/test_shingle.py`, `dlp/protect/tests/detection_depth_cli.rs` | 3 |
| FR-DET-016 | The agent shall offer optional OCR for images and scanned PDFs, off unless policy turns it on. The flag and the refusal exist. No OCR engine is wired, and the agents do not call the command. | Could | Partial | `dlp/tests/test_ocr.py`, `dlp/protect/tests/detection_depth_cli.rs` | 3 |
| FR-DET-017 | When `fingerprintsTextV1` is present, the agent shall run `rabbitdlp-protect fingerprint` on PDF and DOCX files it already classifies, shall emit `B89_DLP_TEXT_FINGERPRINT` only when the full `text-v1:` string is in that catalog, shall not quarantine that match, and on an egress channel a catalog match shall be a reason to encrypt. A fingerprint failure shall not by itself encrypt or quarantine. Omitting the field shall leave the previous catalog and scan behavior unchanged. | Should | Implemented | `dlp/tests/test_text_fingerprint_agent.py`, `dlp/tests/test-text-fingerprint.ps1` | 3 |
| FR-DET-018 | `edm-v1` shall hash a normalized identifier with the catalog salt, shall match only when the catalog is enabled and the hash list is non-empty, and shall return matched hashes without the identifier. | Could | Implemented | `dlp/tests/test_exact_data_match.py`, `dlp/protect/tests/detection_depth_cli.rs` | 3 |
| FR-DET-019 | `shingle-v1` shall compare word-shingle signatures only when the feature flag is set, shall treat a score of at least 8000 basis points as similar, and shall not use the `text-v1` scheme. | Could | Implemented | `dlp/tests/test_shingle.py`, `dlp/protect/tests/detection_depth_cli.rs` | 3 |
| FR-DET-020 | OCR shall stay off unless enabled, and an enabled request shall return `ocr_unavailable` without extracted text while no engine is wired. | Could | Implemented | `dlp/tests/test_ocr.py`, `dlp/protect/tests/detection_depth_cli.rs` | 3 |

Personal-data rules other than the eight-digit rule (`B89_PII_PERU_DNI_CONTEXTUAL`, `B89_PII_PERU_RUC_CONTEXTUAL`, `B89_PII_PAYMENT_CARD_LUHN`, `B89_PII_PERU_RUC_VALID`) are also absent from `DEFAULT_RULES` in both agents. Only the eight-digit rule has a test that it stays off and is acknowledged when extended (`FR-DET-005`). The starter policy does not call the `dlp` module (`FR-DET-009`). `FR-DET-010` compiles those calls from `validated-identifiers.yar` only for Ferrispector CLI, and the new rules stay off until a policy enables them.

## FR-POL policy

The agent polls `GET /api/dlp/agent/policy` (header `X-RabbitDLP-Policy-Revision` on the short poll), applies one document, and `POST`s `/api/dlp/agent/ack`. A separate heartbeat `POST`s `/api/dlp/agent/heartbeat`. Compare-and-swap on `expectedRevision`, enrollment-token TTL (30 minutes, single use), and per-group resolution are server behavior in `b89-secops` (`apps/api/src/soc/dlp-policy.controller.ts`, `docs/32-rabbitdlp-politicas-por-grupo.md`). This repository does not run those checks. The agent does not choose its group; it applies the document it is given.

| ID | Requirement | Priority | Status | Verification | Phase |
|---|---|---|---|---|---|
| FR-POL-001 | The agent shall apply `enabledRuleIds`, known `extendedEnabledRuleIds`, and known `detectOnlyRuleIds`, shall replace the local fingerprint catalog, and shall acknowledge the revision only after that local update. A changed revision or rule set shall clear the scan cache before the acknowledgement. | Must | Implemented | `dlp/tests/test-eight-digit-rule.py` | 0 |
| FR-POL-002 | The agent shall keep enforcing the last policy it stored when the control plane is unreachable after a restart, including encrypt-on-egress. | Must | Implemented | `dlp/tests/test-ferrispector-protection.ps1`, `dlp/tests/test_linux_egress_protection.py` | 0 |
| FR-POL-003 | The agent shall send policy and heartbeat requests with the endpoint bearer credential and a `RabbitDLP-Agent` User-Agent, and shall record `heartbeat_error` when the heartbeat fails with a status other than 404. | Must | Partial | `dlp/tests/test_rabbitdlp_installers.py`, `dlp/endpoint/ferrispector.ps1`, `dlp/endpoint/ferrispector.py` | 0 |
| FR-POL-004 | The agent shall ignore a policy body that fails its local shape checks (revision, version, rule allow-list, fingerprint hex, `usbControl` types) and shall emit `policy_sync_error` instead of applying it. | Must | Partial | `dlp/endpoint/ferrispector.py`, `dlp/endpoint/ferrispector.ps1` | 0 |
| FR-POL-005 | The console shall switch encrypt-on-egress, including wildcard egress roots, without a reinstall, and a later policy with mode off shall stop encrypting new files. | Must | Implemented | `dlp/tests/test-ferrispector-protection.ps1` | 0 |
| FR-POL-006 | The control plane shall serve one revision per endpoint from base and group publications, and the console shall edit those groups. The agent contract is the single document in `FR-POL-001`. | Should | Planned | `-` | 4 |
| FR-POL-007 | Each new prevention control shall have audit, block, and off modes switchable from the console, with a tested rollback per channel. | Must | Partial | `dlp/tests/test_outlook_onmessagesend.py`, `dlp/classify/rabbitdlp_classify.py` | 2 |

`FR-POL-006` stays `Planned` here because group publication is not tested in this repository. `b89-secops` has schema and API work; its console for groups was still uncommitted on the 2026-12-17 snapshot described in [MIGRATION.md](../MIGRATION.md).

## FR-CHN channel control

Encrypt-on-egress is post-write: the destination holds plaintext until the agent replaces the file. See [ADR 0003](../adr/0003-post-write-encrypt-on-egress.md).

| ID | Requirement | Priority | Status | Verification | Phase |
|---|---|---|---|---|---|
| FR-CHN-001 | On Windows, a sensitive file created, copied, or moved onto a removable drive while the agent is running shall be replaced with an age ciphertext. Files already on the drive when protection starts shall be left as they are. | Must | Implemented | `dlp/tests/test-ferrispector-protection.ps1` | 0 |
| FR-CHN-002 | On Windows, the same post-write replacement shall apply to configured egress folders, including wildcard roots, and shall refuse a pattern that names a whole drive, a user profile, or a system directory. | Must | Implemented | `dlp/tests/test-ferrispector-protection.ps1`, `dlp/endpoint/rabbitdlp-protect.ps1` | 0 |
| FR-CHN-003 | On Windows, local `protect_mode` `all` shall also encrypt a new sensitive file under a watch root, shall not sweep files that were already there, and shall skip system and application directories. | Should | Implemented | `dlp/tests/test-ferrispector-protection.ps1` | 0 |
| FR-CHN-004 | On Linux, the agent shall encrypt a sensitive file closed after a write on a removable filesystem (fanotify `FAN_CLOSE_WRITE`), and shall not walk the drive to encrypt files that were already there. | Must | Implemented | `dlp/tests/test_linux_egress_protection.py` | 0 |
| FR-CHN-005 | On macOS, encrypt-on-egress shall stay off and the acknowledgement shall report `MACOS_UNSUPPORTED`. | Must | Implemented | `dlp/tests/test_linux_egress_protection.py` | 0 |
| FR-CHN-006 | On Windows, USB policy `read-only` or `block` shall be applied through the local Removable Storage Access policy, and an existing GPO or Intune value for that policy shall be reported as a conflict instead of overwritten. | Should | Partial | `dlp/endpoint/rabbitdlp-device-control.ps1` | 0 |
| FR-CHN-007 | The Windows agent shall still accept a SID-scoped Defender Device Control policy when the document asks for that engine. | Could | Partial | `dlp/endpoint/rabbitdlp-device-control.ps1` | 0 |
| FR-CHN-008 | A Windows administrator script shall be able to block a configured set of browser upload sites for Edge, Chrome, Brave, and Firefox, and shall remove only the values it wrote. | Should | Partial | `dlp/integrations/windows-egress-channels/test-browser-egress-block.ps1` | 1 |
| FR-CHN-009 | Exchange Online transport rules shall be generable in audit mode and in block mode for credential patterns in mail to external recipients, without a Purview license. | Should | Partial | `dlp/integrations/m365-exchange/test-exchange-dlp-rules.ps1` | 1 |
| FR-CHN-010 | Linux egress folders (not only removable disks) shall be covered by the same protection decision as Windows egress roots. | Should | Planned | `-` | 2 |
| FR-CHN-011 | The product shall deny an Outlook attachment on the endpoint before the message is sent (`OnMessageSend`), on web, new Outlook, and classic Outlook. | Must | Partial | `dlp/tests/test_outlook_onmessagesend.py`, `dlp/integrations/outlook-addin/manifest.xml` | 2 |
| FR-CHN-012 | A force-installed browser extension shall block file uploads and pastes of classified content via native messaging to the agent. | Should | Planned | `-` | 2 |
| FR-CHN-013 | Desktop messaging apps shall be constrainable by a shipped WDAC or AppLocker pack. | Should | Planned | `-` | 1 |
| FR-CHN-014 | SMB shares, clipboard, printing, Bluetooth, and screen capture shall be in scope for a pre-write or channel control, audit first. | Should | Planned | `-` | 2 |
| FR-CHN-015 | Where Purview Endpoint DLP is licensed, the product shall ingest its alerts and shall map RabbitDLP rules onto Purview sensitive-information types instead of reimplementing those Windows and macOS channels. | Should | Planned | `-` | 2 |
| FR-CHN-016 | For each phase-2 channel, a synthetic transfer shall be denied and the destination shall hold none of its bytes. | Must | Partial | `dlp/tests/test_outlook_onmessagesend.py` | 2 |

`FR-CHN-001` is proven with a `subst` drive and an unprivileged agent, not a physical USB device. `FR-CHN-004` runs against a loop-mounted FAT or ext4 image when the test is root on Linux. `FR-CHN-008` and `FR-CHN-009` are offline simulations (temporary registry branch, fake Exchange cmdlets). `FR-CHN-011` and `FR-CHN-016` for Outlook run against a mailbox double and the add-in handler; they are not a send from Outlook on the web, new Outlook, or classic Outlook.

## FR-ENC encryption

| ID | Requirement | Priority | Status | Verification | Phase |
|---|---|---|---|---|---|
| FR-ENC-001 | Ciphertext shall be age v1 (X25519, ChaCha20-Poly1305) for a recipient public key. The endpoint shall not store the identity file. Recovery shall use `rabbitdlp-protect open` or a standard age implementation off the endpoint. | Must | Implemented | `dlp/protect/src/protect.rs`, `dlp/protect/src/main.rs`, `dlp/tests/test-ferrispector-protection.ps1` | 0 |
| FR-ENC-002 | The endpoint shall pin the first well-formed `age1` recipient it accepts. A different recipient from the console shall be rejected with `RECIPIENT_PIN_MISMATCH` and shall not replace the pin. Encryption shall continue with the pinned key. | Must | Implemented | `dlp/tests/test-ferrispector-protection.ps1`, `dlp/tests/test_linux_egress_protection.py` | 0 |
| FR-ENC-003 | On a removable drive the helper shall overwrite plaintext before deleting it when `--wipe` is set. That wipe is best-effort on flash media. Egress-folder and `all` mode shall not claim a wipe. | Must | Partial | `dlp/protect/src/protect.rs`, `dlp/endpoint/rabbitdlp-protect.ps1` | 0 |
| FR-ENC-004 | A password-protected Office, PDF, or ZIP, and a RAR or 7z, that reaches an egress point shall be reported as `egress_unreadable` and shall not be replaced with ciphertext the company cannot explain. | Must | Implemented | `dlp/tests/test-ferrispector-protection.ps1`, `dlp/tests/validate-dlp-fixtures.py` | 0 |
| FR-ENC-005 | If encryption fails, the agent shall emit `file_protection` with `protect_status` `failed`. Wazuh rule 101127 shall match that event, and 101126 shall match a successful encryption. | Must | Partial | `dlp/tests/validate-dlp-fixtures.py`, `dlp/tests/dlp-cases.jsonl`, `dlp/endpoint/ferrispector.ps1`, `dlp/endpoint/ferrispector.py` | 0 |
| FR-ENC-006 | When encryption is requested but the helper or the recipient is missing or invalid, the agent shall emit `protection_unavailable` and shall keep scanning. | Must | Partial | `dlp/endpoint/rabbitdlp-protect.ps1`, `dlp/endpoint/ferrispector.py`, `dlp/tests/validate-dlp-fixtures.py` | 0 |
| FR-ENC-007 | Each tenant age identity shall be held in a vault with a second custodian, rotation via multi-recipient overlap, dual control for decryption, and an audited recovery of a `.rabbit` file. | Must | Planned | `-` | 1 |

The Windows protection test recovers a file with the identity kept outside the agent data directory (`FR-ENC-001`). It does not prove that a failed protect call leaves the original and raises 101127 on a live agent (`FR-ENC-005` is the rule fixture plus the emit sites).

## FR-EVT telemetry and events

Events are JSON lines with `integration` = `b89_ferrispector`. Shipped rule ids are 101110-101134. Ids 101135-101139 are reserved and unused. The map is in [ARCHITECTURE.md](../ARCHITECTURE.md).

| ID | Requirement | Priority | Status | Verification | Phase |
|---|---|---|---|---|---|
| FR-EVT-001 | An event shall carry host, rule id, SHA-256, extension, size, time, and policy hash as applicable, and shall not carry a path, file name, or file content. | Must | Implemented | `dlp/tests/test_ferrispector_telemetry.py`, `dlp/tests/test-ferrispector-telemetry.ps1`, `dlp/tests/test-ferrispector-protection.ps1` | 0 |
| FR-EVT-002 | Each shipped event type shall be classified by the Wazuh rule in the event table (101110-101134), including frequency rules 101114, 101116, 101118, and 101120. | Must | Implemented | `dlp/tests/validate-dlp-fixtures.py`, `dlp/tests/check-logtest.py`, `dlp/integrations/wazuh/rules/rabbitdlp_rules.xml` | 0 |
| FR-EVT-003 | Each scan cycle shall be able to emit `scan_summary` with counters and coverage, without paths, and periodic summaries shall be throttled by the configured interval. | Must | Implemented | `dlp/tests/test_ferrispector_telemetry.py` | 0 |
| FR-EVT-004 | The agent shall rotate `events.jsonl` and shall report storage health without deleting quarantine objects to free space. | Must | Implemented | `dlp/tests/test_ferrispector_telemetry.py` | 0 |
| FR-EVT-005 | Local diagnostics shall record a code, an exception type, and an HTTP status, and shall not record the exception message. | Must | Partial | `dlp/endpoint/ferrispector.py`, `dlp/endpoint/ferrispector.ps1` | 0 |
| FR-EVT-006 | Events shall distinguish detected, blocked, allowed by exception, and encrypted. | Must | Partial | `dlp/tests/test_outlook_onmessagesend.py`, `dlp/tests/validate-dlp-fixtures.py` | 2 |
| FR-EVT-007 | Mail detections from Exchange shall appear in the SOC queue within 15 minutes of the send, not only as a report in a mailbox. | Must | Planned | `-` | 1 |

`FR-EVT-002` offline fixtures cover the non-frequency rules (`dlp/tests/dlp-expected-rules.txt`). Frequency rules are in `dlp/tests/dlp-logtest-expected.txt` and are executed by CI against Wazuh Manager 4.14.8 (`check-logtest.py`). Quarantine records on disk do store `original_path` for restore; that file is not the event stream (`FR-EVT-001`).

## FR-FLT fleet operations

| ID | Requirement | Priority | Status | Verification | Phase |
|---|---|---|---|---|---|
| FR-FLT-001 | An installer shall exist for Windows, macOS, and Linux on x64 and arm64, shall check the package contract before changing the host, and shall reject a package built for another OS or architecture or a package whose pinned hashes do not match. | Must | Implemented | `dlp/tests/test_package_contract.py`, `dlp/tests/test_rabbitdlp_installers.py` | 0 |
| FR-FLT-002 | A reinstall on an existing endpoint shall upgrade in place and shall keep watch roots, enrollment, events, and quarantine, without asking for a new enrollment token. | Must | Partial | `dlp/tests/test_rabbitdlp_installers.py`, `dlp/endpoint/install-unix-endpoint.sh`, `dlp/endpoint/install-windows-endpoint.ps1` | 0 |
| FR-FLT-003 | Uninstall shall stop the service, remove the agent configuration, credential, and events, leave the Wazuh agent and the watch roots, and keep any quarantine plus a restore tool. | Must | Partial | `dlp/endpoint/remove-windows-endpoint.ps1`, `dlp/endpoint/install-unix-endpoint.sh` | 0 |
| FR-FLT-004 | The enrollment token shall be read from a hidden prompt or from a root-only file that is deleted after one read, and it shall not be placed on a process command line. The control-plane URL shall be HTTPS with no user, password, query, or fragment. | Must | Partial | `dlp/tests/test_rabbitdlp_installers.py`, `dlp/endpoint/ferrispector.py`, `dlp/endpoint/install-windows-endpoint.ps1` | 0 |
| FR-FLT-005 | From product 1.3.0, an enrolled endpoint shall periodically download a newer stable package for its OS and architecture from its enrollment origin over HTTPS, shall upgrade only when the ZIP SHA-256 matches the catalog, and shall keep the installed version if the download is damaged or not newer. | Must | Implemented | `dlp/tests/test_agent_update.py` | 0 |
| FR-FLT-006 | The Windows update task and the Unix update timer shall run about once a minute. | Should | Partial | `dlp/endpoint/install-windows-endpoint.ps1`, `dlp/endpoint/install-unix-endpoint.sh` | 0 |
| FR-FLT-007 | Each platform package shall ship a diagnostic that reports ordered problems and can save a report, without printing secrets. | Should | Partial | `dlp/tests/test_rabbitdlp_installers.py`, `dlp/endpoint/diagnose-windows-endpoint.ps1`, `dlp/endpoint/diagnose-unix-endpoint.py` | 0 |
| FR-FLT-008 | The Windows installer shall restrict new secret files and directories to SYSTEM and Administrators by SID, using a fresh DACL applied with `SetAccessControl`. | Must | Implemented | `dlp/tests/test_rabbitdlp_installers.py`, `dlp/tests/test-windows-installer-connectivity.ps1`, `dlp/endpoint/install-windows-endpoint.ps1` | 0 |
| FR-FLT-009 | Configuration schema version 1 (`agent_token`) shall be refused. The agent shall run only with schema version 2. | Must | Partial | `dlp/endpoint/ferrispector.py`, `dlp/endpoint/ferrispector.ps1` | 0 |
| FR-FLT-010 | The endpoint installer shall add a marked local Wazuh `localfile` for `events.jsonl` and shall not install or edit rules on the Wazuh manager. | Must | Partial | `dlp/endpoint/install-unix-endpoint.sh`, `dlp/endpoint/install-windows-endpoint.ps1`, `dlp/integrations/wazuh/README.md` | 0 |
| FR-FLT-011 | Installers and Windows scripts shall be code-signed (Authenticode, and Apple Developer ID plus notarization for the `.pkg`) so a supported OS installs without a publisher warning. | Must | Planned | `-` | 1 |
| FR-FLT-012 | The product shall ship MDM packages (MSI, configuration profile, `.deb` and `.rpm`) and a silent install that reads the enrollment token from the MDM secret store. | Should | Planned | `-` | 4 |
| FR-FLT-013 | Updates shall support stable and beta rings, a staged percentage, and automatic rollback when heartbeat or acknowledgement rates drop. | Should | Planned | `-` | 4 |
| FR-FLT-014 | The agent shall raise a tamper event when a local administrator stops the service or replaces its files, distinct from heartbeat loss. | Should | Planned | `-` | 4 |
| FR-FLT-015 | A managed exception shall be grantable only by a platform admin, bound to a device and a document or rule and a channel, time-limited, signed, and verifiable without contacting the control plane. | Must | Planned | `-` | 4 |

`FR-FLT-001` builds real `.pkg` and `.run` payloads in unit tests. The Windows `.exe` case runs only when Inno Setup is available. `FR-FLT-008` applies the DACL in `test-windows-installer-connectivity.ps1` on Windows; the cross-platform test checks that the script uses SIDs and not `BUILTIN\Administrators`.

## FR-PKG packaging and release

| ID | Requirement | Priority | Status | Verification | Phase |
|---|---|---|---|---|---|
| FR-PKG-001 | Every package shall carry `manifest.json` schema `b89.rabbitdlp.package-manifest/1`, and installers shall accept only that schema, product `RabbitDLP`, and an engine in the pinned set. | Must | Implemented | `dlp/tests/test_package_contract.py`, `dlp/endpoint/package_contract.py`, `dlp/endpoint/rabbitdlp-package-contract.ps1` | 0 |
| FR-PKG-002 | The pinned engines shall be upstream YARA-X CLI `1.24.0` and Ferrispector CLI `1.24.0-b89.1`. `FORK_ENGINE_VERSION` shall equal the Cargo workspace version. Any other engine name or version shall be rejected. | Must | Implemented | `dlp/tests/test_package_contract.py`, `Cargo.toml` | 0 |
| FR-PKG-003 | A release build that is given engines from this repository shall record engine name `Ferrispector CLI`, the commit, and a release manifest schema `b89.rabbitdlp.release-manifest/1`. | Must | Implemented | `dlp/tests/test_package_contract.py`, `dlp/endpoint/build-release-packages.py` | 0 |
| FR-PKG-004 | The release manifest shall list component hashes, shall mark `minimumOs.verified` false until a field install is recorded, and shall include a CycloneDX 1.5 SBOM. A package that fails the contract shall be `accepted: false` and shall have no stable alias. | Must | Implemented | `dlp/tests/test_package_contract.py` | 0 |
| FR-PKG-005 | When `RABBITDLP_SIGNING_HOOK` is set, the builder shall invoke it as `authenticode` for Windows scripts and `detached` for the release manifest, and the manifest shall say `signed` true only after the hook writes a signature. Without a hook, `signed` shall be false. | Must | Implemented | `dlp/tests/test_package_contract.py` | 0 |
| FR-PKG-006 | A tag `rabbitdlp-v<PRODUCT_VERSION>` shall build `yr` and `rabbitdlp-protect` for all six platforms from that commit, package them on a Windows runner, fail unless six packages are accepted and six installers exist, write `SHA256SUMS`, attest build provenance, and open a draft GitHub Release. | Must | Partial | `.github/workflows/rabbitdlp-release.yaml`, `dlp/endpoint/build-release-packages.py` | 0 |
| FR-PKG-007 | Unix files under `dlp/` shall be stored with LF line endings, and `dlp/**/*.ps1` and `dlp/**/*.iss` with CRLF, so a package built on a Windows runner still runs on Linux and macOS. | Must | Partial | `.gitattributes` | 0 |

`FR-PKG-006` is the workflow as written. No `rabbitdlp-v*` release has been published from this repository, so the draft-release exit criterion in the roadmap is not met. A `workflow_dispatch` run uploads the same artifacts and does not attest or publish.

## FR-INT integrations

| ID | Requirement | Priority | Status | Verification | Phase |
|---|---|---|---|---|---|
| FR-INT-001 | This repository shall ship Wazuh rules for `integration` = `b89_ferrispector` using only ids 101110-101134, inside the reserved range 101110-101139. | Must | Implemented | `dlp/integrations/wazuh/rules/rabbitdlp_rules.xml`, `dlp/tests/validate-dlp-fixtures.py`, `dlp/tests/check-logtest.py` | 0 |
| FR-INT-002 | Wazuh agent groups `dlp-windows`, `dlp-linux`, and `dlp-macos` shall label the platform and shall not add a second log source. | Should | Partial | `dlp/integrations/wazuh/README.md`, `dlp/integrations/wazuh/agent-groups` | 0 |
| FR-INT-003 | The Exchange script shall create, audit, block, list, and remove only its own transport rules, and its offline test shall use simulated cmdlets. | Must | Implemented | `dlp/integrations/m365-exchange/test-exchange-dlp-rules.ps1`, `dlp/integrations/m365-exchange/set-exchange-dlp-rules.ps1` | 0 |
| FR-INT-004 | The browser script shall apply and remove site blocks only in the policies it owns, and its test shall use a temporary registry branch. | Must | Implemented | `dlp/integrations/windows-egress-channels/test-browser-egress-block.ps1` | 0 |
| FR-INT-005 | When `B89_SECOPS_ROOT` is set, the corpus runner shall check that the control plane default rule list matches the agents. | Should | Partial | `dlp/tests/run-dlp-corpus.py` | 0 |
| FR-INT-006 | The B89 API image shall download a pinned `rabbitdlp-v*` release, verify `SHA256SUMS` and the provenance attestation, and serve those installers. It shall fail if any of the six installers is missing. | Must | Planned | `-` | 0 |
| FR-INT-007 | An optional ICAP service and a Postfix milter shall classify with the same library as the agent for hosts that do not run it. | Could | Planned | `-` | 5 |

`FR-INT-003` and `FR-INT-004` being `Implemented` means the scripts and their offline tests exist. It does not mean a tenant or a fleet has run them (`FR-CHN-008`, `FR-CHN-009`).
