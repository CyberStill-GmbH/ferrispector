# RabbitDLP: capability status and production readiness

Assessment date: 2026-12-17. Source: `b89-secops` at `94ca3656` plus its uncommitted working
tree of that day, and this repository at branch `rabbitdlp/consolidate`.

## Verdict

**RabbitDLP is not a finished DLP product.** It is a working, well-tested *pilot* of an endpoint
DLP agent that:

- detects credentials, optional personal identifiers and exact copies of registered documents
  in folders an administrator approved;
- makes a sensitive file **unreadable after it lands** on a USB drive (Windows and Linux) or in
  a configured egress folder such as a OneDrive sync folder (Windows), by replacing it with an
  [age](https://age-encryption.org)-encrypted copy only the company can open;
- can make removable storage read-only or blocked on Windows;
- reports everything to Wazuh with redacted events (no paths, no content).

It does **not** yet stop a file *before* it leaves through every channel. The Outlook
`OnMessageSend` add-in can deny a credential send in the harness; that path has not been
run in a real Microsoft 365 tenant. Browser uploads and pastes can be audited or blocked by
the extension in `dlp/browser/`; that path is not yet force-installed on a managed fleet.
Desktop messaging apps, SMB shares, printing and the clipboard are still open. USB and
sync-folder enforcement has not been proven on physical hardware, and the installers are unsigned.

The rest of this page is the evidence for that verdict.

## What "complete" means here

An enterprise endpoint DLP is usually judged on six capabilities. RabbitDLP today:

| Capability | Status | Notes |
|---|---|---|
| Content classification | **Partial** | YARA-X rules (6 credential detectors on by default, 8 opt-in), exact SHA-256 fingerprints, and text-v1 fingerprints when `fingerprintsTextV1` is in the policy. Salted EDM, shingle similarity, and optional OCR exist as commands. The agents do not call them. OCR uses a local Tesseract binary when one is installed. The console does not register a text-v1 digest yet. |
| Channel coverage | **Partial** | USB and sync folders only; see the channel matrix. |
| Prevention mode | **Post-write** | The file is encrypted seconds after it is written to the destination. A commercial agent with a file-system filter driver denies the write instead. |
| Central policy | **Done (control plane in b89-secops)** | Revisioned policy with compare-and-swap, acknowledgement per endpoint, per-group policy (migration ready, UI uncommitted). |
| Incident workflow | **Done for SIEM** | Wazuh rules 101110-101139 and 102200-102249, B89 SOC queue, P1 for encrypt/failed-to-encrypt. Mail alerts go to a mailbox, not the SOC queue. |
| Fleet operations | **Mostly done** | Graphical installers, enrollment tokens, per-endpoint credential, auto-update, diagnostics, uninstall with quarantine preservation. Unsigned, no MDM packages. |

## Channel matrix

| Channel | Detects | Keeps the data unreadable or blocked | Alert | Proven where |
|---|---|---|---|---|
| USB, Windows | Yes | Yes: encrypts the copy; or read-only / block via local policy | P1 (101126/101127) | Real agent in CI, no physical USB |
| USB, Linux | Yes | Yes: encrypts the copy (fanotify close-write) | P1 | Loop-mounted removable disk in CI |
| USB, macOS | Yes, AUTH simulator and fallback scan | Deny only if Endpoint Security is entitled; otherwise encrypt fallback | 102206-102209 | Simulator in CI; live ES deny unproven |
| Cloud sync folder, Windows (OneDrive, Dropbox client) | Yes, if configured as egress root | Yes: encrypts the copy | P1 | CI with a synthetic folder |
| Cloud sync folder, macOS | Yes, if configured as egress root | Same as USB macOS: deny needs ES entitlement | 102206-102209 | Simulator in CI |
| Cloud sync folder, Linux | Only watched folders | **No** | Finding | - |
| Outlook / Exchange Online mail | Yes, Exchange transport rules (credential patterns) | Yes in `Block` mode, server side | Mailbox report, **not** SOC queue | Simulated cmdlets only; never run in a tenant |
| Outlook attachment on the endpoint (real time) | Yes, add-in + classification API | Yes in `block` mode on the harness mailbox double | `channel_decision` 101131-101134 | Harness only; never run in a real Outlook tenant |
| Browser upload (WhatsApp Web, Telegram Web, Drive, Dropbox) | Yes, credential rules in the native host | Yes in `block` mode: the destination receives no bytes. Default mode is `audit`. Site-block policies (also WeTransfer, Mega) remain available. | Detected, blocked, allowed by exception, encrypted (102200-102202) | Decision, native messaging, and a local Chrome profile in `dlp/tests/test_browser_channel.py`. Force-install on a managed browser is still open. |
| WhatsApp / Telegram desktop apps | No | **No** (AppLocker/WDAC suggested, not shipped) | - | - |
| SMB network share | Yes, user-session helper | Yes in `block`: destination holds no bytes | 102210-102213 | Simulated mapped destination in unit tests |
| Password-protected ZIP/Office/PDF, RAR, 7z to an egress point | Only that it left | No | 101129 | CI |
| Scanned PDF or image | Command only | **No** | - | OCR command, agents unwired |
| Clipboard, printing, Bluetooth, screen capture | No | **No** | - | - |

## What is proven, and how

| Evidence | Method | Does not cover |
|---|---|---|
| 107 Python unit tests: agent, package contract, installers, updater | `python -m unittest discover -s dlp/tests` | Real hosts |
| Wazuh rules | `wazuh-logtest` against Wazuh Manager 4.14.8 in a container (53 events) | Events from a real endpoint |
| Detection quality | Corpus of 55 synthetic cases, accepted matrix: 43 pass, 7 known gaps | The SOC has not formally accepted the matrix |
| Windows encryption | Real agent from a built package, unprivileged | Physical USB, elevated install, Explorer/Office copy paths |
| Linux encryption | systemd package in a container, FAT and ext4 loop disks | Desktop automount |
| Database migration | Temporary PostgreSQL 18 | Production database |
| Mail rules | Offline test with simulated Exchange cmdlets | A tenant |
| Outlook OnMessageSend | `dlp/tests/test_outlook_onmessagesend.py` with `yr` and a mailbox double | Outlook on the web, new Outlook, classic Outlook, HTTPS hosting, centralized deployment |

## Gaps that block a production claim

1. **No pre-write blocking.** Encryption happens after the destination received the plaintext.
   On flash media, old blocks can survive; a cloud client can upload the plaintext version
   before it is replaced.
2. **Channels without a tenant-proven control:** endpoint mail is implemented as an Outlook
   add-in and a harness, not as a tenant send. Desktop messaging, SMB, clipboard, print, OCR
   content, and macOS egress remain open.
3. **Mail alerts bypass the SOC queue** (Exchange sends a report to a mailbox).
4. **No managed temporary exception** (admin-granted, time-bound, per device/document/channel).
5. **Detection depth:** the agents match a text-v1 catalog on PDF and DOCX
   ([ADR 0016](adr/0016-text-v1-agent.md)). The console still does not register a document,
   and Word or LibreOffice PDF vectors are not in the manifest. Salted EDM and shingle
   comparison are tested commands and are not wired into the agent. OCR is off by default.
   The command can read a scan when Tesseract is installed; the agents still do not call it.
6. **Supply chain:** installers and scripts are unsigned (Authenticode, Apple Developer ID,
   notarization). Packages pinned the upstream YARA-X binary instead of an engine built and
   attested from this repository; this branch adds that path, but no release has been cut yet.
7. **Field evidence:** no physical USB test, no elevated Windows install on a clean host, no
   macOS build host, no tenant deployment, no pilot with real users.
8. **Agent tamper resistance:** the agent runs as a scheduled task or service that a local
   administrator can stop; there is no self-protection or tamper alert beyond heartbeat loss
   (101118).

## Licensing reality check

- RabbitDLP itself needs no Microsoft 365 add-on. The Exchange transport rules work with
  Business Standard, Business Premium, E3 and E5.
- Microsoft Purview Endpoint DLP (pre-write blocking for USB, network share, cloud upload,
  clipboard and print on Windows/macOS) needs E5, E5 Compliance or Business Premium with the
  relevant add-on. If the organization already holds such a license, Purview is the faster path
  to blocking those channels; RabbitDLP then adds the SOC workflow, custom YARA detections and
  Linux coverage. See [ROADMAP.md](ROADMAP.md) for how both paths are planned.
- Encrypting credentials at rest (KeePassXC, Vaultwarden, OpenBao) remains the cheapest
  control for the "credentials file" scenario and complements any DLP.

## Where to go next

- [ARCHITECTURE.md](ARCHITECTURE.md): how the pieces fit, current and target.
- [architecture/C4.md](architecture/C4.md): C4 context, containers, components, deployment.
- [requirements/FUNCTIONAL.md](requirements/FUNCTIONAL.md) and
  [requirements/NON-FUNCTIONAL.md](requirements/NON-FUNCTIONAL.md): requirement ids and what proves each one.
- [security/THREAT-MODEL.md](security/THREAT-MODEL.md): STRIDE model and residual risk.
- [adr/README.md](adr/README.md): architecture decisions.
- [ROADMAP.md](ROADMAP.md): the phased plan to an enterprise-grade product with exit criteria.
- [RELEASING.md](RELEASING.md): how packages are built and published on GitHub Releases.
- [MIGRATION.md](MIGRATION.md): what moved from `b89-secops` and the cut-over steps.
- [README.md](README.md): documentation index.
