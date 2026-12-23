# RabbitDLP roadmap to an enterprise product

This plan takes RabbitDLP from the pilot described in [STATUS.md](STATUS.md) to a product a
company can deploy fleet-wide and defend in an audit. Each phase ends with exit criteria that
must be shown with evidence (commit, command, environment, versions, redacted output), not
with mocks. Durations assume one endpoint engineer, part-time help from the control-plane
owner (`b89-secops`) and the SOC.

## Principles

- **Evidence over claims.** A channel is "covered" only when a synthetic transfer is denied or
  neutralized on a real, managed host and the event reaches the SOC queue.
- **Audit, then block.** Every new control ships in audit mode first, with a per-channel
  rollback.
- **Privacy by design.** Events never carry paths or content. Personal-data detectors stay off
  until Privacy accepts their false-positive rate.
- **Buy where it is cheaper.** If the organization already licenses Microsoft Purview Endpoint
  DLP, use it for Windows/macOS pre-write blocking and integrate its alerts; build only what
  Purview does not cover.

## Phase 0 - Consolidate (this branch)

Goal: one home for everything that ships to endpoints, with reproducible releases.

- Move the endpoint agent, encryption helper, policy, tests and integrations from
  `b89-secops` to `dlp/` here. Done in `rabbitdlp/consolidate`.
- Package the `yr` built from this repository instead of the upstream binary. Done in the
  builder (`RABBITDLP_ENGINE_DIR`) and the release workflow.
- CI for agent, contract, installers, Wazuh logtest, corpus with the fork engine, and
  encrypt-on-egress on Windows and Linux. Done in `.github/workflows/rabbitdlp.yaml`.
- Release workflow publishing a draft GitHub Release with packages, installers, SBOM,
  `SHA256SUMS` and build provenance. Done in `.github/workflows/rabbitdlp-release.yaml`.

**Exit criteria**
1. `rabbitdlp-v1.3.0` draft release exists with 6 packages and 6 installers, all `accepted`.
2. `gh attestation verify` succeeds for every asset.
3. The `b89-secops` API image downloads that release instead of building packages itself
   (see [MIGRATION.md](MIGRATION.md)), and the endpoint copies there are frozen.

## Phase 1 - Pilot hardening (4-6 weeks)

Goal: what exists today works on real hardware and in a real tenant.

| Work item | Owner |
|---|---|
| Code signing: Authenticode for `.exe` and PowerShell scripts (Azure Trusted Signing or an OV/EV certificate) through `RABBITDLP_SIGNING_HOOK`; Apple Developer ID + notarization for the `.pkg` | Endpoint + Platform |
| macOS build and test host (CI runner or a Mac) | Platform |
| Field tests: physical USB (FAT32, exFAT, NTFS), elevated install on clean Windows 10 22H2 / 11 x64 and ARM64, Ubuntu and Fedora desktops with automount | Endpoint |
| Exchange transport rules in an authorized tenant, audit mode for two weeks, then block for credentials | SOC + M365 admin |
| Message trace ingestion (read-only identity) so mail detections reach the SOC queue as alerts | Control plane |
| Browser site-block policy and a WDAC/AppLocker pack for WhatsApp/Telegram desktop on a pilot group | Endpoint + IT |
| SOC acceptance of the detection corpus matrix (`dlp-promotion-gate.py --accept`) | SOC |
| Key ceremony: generate the tenant age identity, store it in the vault with a second custodian, prove recovery of a `.rabbit` file | SOC + Security |

**Exit criteria**
1. A signed installer installs, enrolls, updates and uninstalls on each supported OS/arch
   without warnings.
2. For USB on Windows and Linux: a synthetic credential file copied with Explorer/Finder/
   `cp` and with Office "Save as" ends encrypted on the drive and raises P1 in the SOC queue.
3. A credential sent by mail to an external recipient is rejected by Exchange and appears in
   the SOC queue within 15 minutes.
4. A pilot group of at least 20 users runs two weeks with fewer than an agreed number of
   false positives per user per week.

## Phase 2 - Prevention before write (8-12 weeks)

Goal: deny the transfer instead of cleaning up after it.

**Decision gate (week 1).** Confirm licensing. If Purview Endpoint DLP is available:
integrate it for Windows/macOS USB, network share, cloud upload, clipboard and print; map
RabbitDLP rules to Purview sensitive information types and fingerprints; ingest Purview alerts
through the Office 365 Management Activity API. If not: build the native enforcement points
below in the order listed.

| Channel | Mechanism | Notes |
|---|---|---|
| Outlook (all clients on Microsoft 365) | Outlook add-in, `OnMessageSend` event in block mode, calls the classification API | Works without E5; complements transport rules |
| Browser uploads and paste | Force-installed Edge/Chrome extension, native messaging to the agent | Covers WhatsApp Web, Telegram Web, Drive, Dropbox |
| USB and egress folders, Linux | fanotify permission events + USBGuard | Kernel 5.x+, root service |
| USB and egress folders, macOS | Endpoint Security system extension | Requires Apple ES entitlement |
| USB and egress folders, Windows | File-system minifilter | Requires attestation signing; largest effort, last |
| SMB shares | User-session helper that sees mapped drives, or file screens on the file server | Decide per site |

**Exit criteria**
1. Per channel, a synthetic transfer is denied and the destination holds no bytes of it.
2. Events distinguish *detected*, *blocked*, *allowed by exception* and *encrypted*.
3. Each control has audit, block and off modes switchable from the console, and a tested
   rollback.

## Phase 3 - Detection depth (6-8 weeks, can overlap Phase 2)

- The `dlp` module validators (Luhn for cards, RUC check digit, AWS key ID shape) shipped
  as opt-in rules ([ADR 0009](adr/0009-validator-rules-require-ferrispector-engine.md)).
  They stay off until Privacy accepts personal-data detectors. They are not the default policy.
- `document_fingerprint` (`text-v1`) is `rabbitdlp-protect fingerprint`
  ([ADR 0010](adr/0010-text-v1-fingerprint.md)). The endpoint agents compare that digest
  with the optional `fingerprintsTextV1` catalog
  ([ADR 0016](adr/0016-text-v1-agent.md)). The console "register document" action is still
  in b89-secops. Until Word and LibreOffice PDF vectors agree with the Rust extractor, that
  action must call `rabbitdlp-protect fingerprint`, not the Python library.
- Exact data match (`edm-v1`) hashes identifiers with a policy salt
  ([ADR 0017](adr/0017-exact-data-match.md)). The matcher stays off unless the catalog sets
  `enabled` to true. The agents do not call it yet.
- Partial-document similarity (`shingle-v1`) compares edited copies behind a feature flag
  ([ADR 0018](adr/0018-shingle-similarity.md)). It is not `text-v1`. The agents do not call it yet.
- OCR stays off by default. When enabled, a local Tesseract binary extracts text and
  Ferrispector scans it ([ADR 0046](adr/0046-ocr-tesseract.md)). A missing binary still
  returns `ocr_unavailable`. The agents do not call the command.

**Exit criteria**: corpus grows to cover each new detector; promotion gate shows no
regressions; Privacy signs off thresholds for personal-data detectors.

## Phase 4 - Enterprise operations (8-12 weeks)

- **Unified Rust agent** (`rabbitdlp-agent`) replacing the PowerShell and Python agents,
  embedding the YARA-X library from this repository (no subprocess per scan), with a
  watchdog, tamper alerts and protected configuration.
- **Managed exceptions**: platform-admin-only, time-bound, per device/document or rule/
  channel, signed and verified offline (designed in b89-secops `docs/31`).
- **Deployment formats**: MSI for Intune/GPO, `.pkg` with a configuration profile for Jamf,
  `.deb`/`.rpm` repositories; silent install with an enrollment token from the MDM secret
  store.
- **Update channels**: stable and beta rings, staged rollout percentages, automatic rollback
  when the heartbeat or acknowledgement rate drops.
- **Key management**: tenant age identities in OpenBao/Vault, rotation with multi-recipient
  overlap, dual-control decryption, audited recovery.
- **Performance budget**: CPU, memory and scan-latency SLOs measured in CI on reference
  hardware.
- **Assurance**: external penetration test of agent and control plane; threat model; mapping
  to ISO/IEC 27001:2022 control 8.12 (data leakage prevention) and NIST SP 800-53 AC-4/SC-7.

**Exit criteria**: a 200-endpoint rollout through MDM with staged updates, measured SLOs,
signed releases and a closed pen-test report.

## Phase 5 - Optional coverage for unmanaged paths

- ICAP service (Squid + c-icap) using the same classifier for web uploads from devices
  without the agent.
- Postfix milter with the same classifier for organizations not on Exchange Online.

## Decision log

Decisions are Architecture Decision Records. The index, including status, is
[adr/README.md](adr/README.md).

| ADR | Summary |
|---|---|
| [0001](adr/0001-fork-yara-x-engine.md) | Keep the YARA-X fork and track upstream releases. |
| [0002](adr/0002-split-endpoint-and-control-plane.md) | Endpoint code here, control plane in `b89-secops`, versioned contracts. |
| [0003](adr/0003-post-write-encrypt-on-egress.md) | Age encryption after the write, until a pre-write hook exists. |
| [0004](adr/0004-privacy-preserving-telemetry.md) | No paths or content in events; personal-data rules off by default. |
| [0005](adr/0005-pinned-engines-and-fork-releases.md) | Contract pins YARA-X CLI 1.24.0 and Ferrispector CLI 1.24.0-b89.1; releases build the fork. |
| [0006](adr/0006-supply-chain-releases.md) | SHA256SUMS, CycloneDX SBOM, provenance attestation, SHA-pinned actions; signing hook, signing pending. |
| [0007](adr/0007-wazuh-event-transport.md) | Wazuh ships events; rule ids 101110-101139 and 102200-102249 are reserved. |
| [0008](adr/0008-prevention-strategy.md) | Purview where licensed, native hooks otherwise, encrypt-on-egress as fallback. |
| [0011](adr/0011-unified-rust-agent.md) | Proposed: one Rust agent embedding the engine. |
| [0012](adr/0012-managed-exceptions.md) | Proposed: admin-only, time-bound, signed, offline-verifiable exceptions. |
| [0013](adr/0013-linux-fanotify-and-usbguard.md) | Proposed: what fanotify can and cannot deny before a write. |
| [0014](adr/0014-windows-private-acls.md) | Fresh DACL by SID via `SetAccessControl`. |
| [0015](adr/0015-line-endings.md) | `dlp/**` is LF; `.ps1` and `.iss` are CRLF. |
| [0016](adr/0016-text-v1-agent.md) | Endpoint agents match an optional text-v1 catalog. The console does not register one yet. |
| [0017](adr/0017-exact-data-match.md) | Salted `edm-v1` hashes. Off until the catalog enables them. Agents unwired. |
| [0018](adr/0018-shingle-similarity.md) | `shingle-v1` similarity behind a feature flag. Not `text-v1`. |
| [0019](adr/0019-ocr-optional.md) | OCR flag defaults off. Superseded on the engine by 0046. |
| [0020](adr/0020-macos-endpoint-security.md) | Proposed: what Endpoint Security can deny before a write, the entitlement gap, encrypt-on-egress as fallback, and Wazuh ids 102206-102209. |
| [0021](adr/0021-windows-minifilter-prewrite.md) | Proposed: Windows minifilter deny-before-write, attestation signing gap, encrypt-on-egress fallback. |
| [0022](adr/0022-smb-user-session-helper.md) | Proposed: SMB uses a user-session helper that sees mapped drives; file-server screens stay a later option. |
| [0046](adr/0046-ocr-tesseract.md) | Optional OCR shells out to local Tesseract, then scans with `yr`. |
