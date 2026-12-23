# RabbitDLP architecture

RabbitDLP is the endpoint data-loss-prevention product built on Ferrispector, this fork of
YARA-X. This page describes the system as it exists today and the target architecture for an
enterprise-grade release. Status per capability is in [STATUS.md](STATUS.md); the delivery plan
is in [ROADMAP.md](ROADMAP.md).

Diagrams are in [architecture/C4.md](architecture/C4.md). Requirements are in
[requirements/FUNCTIONAL.md](requirements/FUNCTIONAL.md) and
[requirements/NON-FUNCTIONAL.md](requirements/NON-FUNCTIONAL.md). Decisions are in
[adr/README.md](adr/README.md). The threat model is in
[security/THREAT-MODEL.md](security/THREAT-MODEL.md). The documentation index is
[README.md](README.md).

## Repositories and ownership

| Part | Lives in | Notes |
|---|---|---|
| Detection engine (`yr`, `dlp` module, `--scan-archives`) | this repo: `lib/`, `cli/` | YARA-X 1.24.0 plus DLP extensions |
| Endpoint agent, installers, policy, packaging | this repo: `dlp/endpoint/` | PowerShell agent (Windows), Python agent (macOS/Linux) |
| Encryption helper `rabbitdlp-protect` | this repo: `dlp/protect/` | Rust, age v1 format |
| Wazuh rules, Exchange rules, browser policies | this repo: `dlp/integrations/` | Deployed by the SOC platform, not by the agent |
| Browser extension and native-messaging host | this repo: `dlp/browser/` | Uploads and paste on WhatsApp Web, Telegram Web, Drive, and Dropbox |
| Control plane API, database, console | `b89-secops`: `apps/api`, `platform/database`, `wazuh/dashboard/plugins/b89_ops` | Multi-tenant, B89-specific |
| SOC queue, prioritization, AI analyst | `b89-secops` | Consumes Wazuh alerts |

The split follows one rule: **anything that runs on the endpoint or ships inside a package lives
here; anything that runs in the B89 platform stays in `b89-secops`.** The two meet through
three contracts, all versioned: the package manifest, the agent policy API, and the event
schema.

## Current architecture

```mermaid
flowchart LR
  subgraph Endpoint
    W[Watcher<br/>Windows: FileSystemWatcher + hourly reconcile<br/>Unix: 30 s polling<br/>Linux USB: fanotify]
    A[RabbitDLP agent<br/>ferrispector.ps1 / ferrispector.py]
    E[yr engine<br/>compiled rules]
    P[rabbitdlp-protect<br/>text extraction + age encryption]
    D[USB control<br/>local policy or Defender Device Control]
    Q[(Quarantine<br/>SYSTEM/root only)]
    L[(events.jsonl)]
    W --> A --> E
    A --> P
    A --> D
    A --> Q
    A --> L
  end
  WA[Wazuh agent] -->|JSON log| WM[Wazuh manager<br/>rules 101110-101139<br/>and 102200-102249]
  L --> WA
  WM --> IX[(Wazuh indexer)] --> SOC[B89 ingestion + SOC queue]
  A <-->|HTTPS: enroll, policy, ack, heartbeat, update| API[B89 control plane API]
  API --- DB[(PostgreSQL)]
  CON[Console: DLP de endpoints] --> API
  EXO[Exchange Online transport rules] -->|report mail| MBX[SOC mailbox]
  OAI[Outlook add-in OnMessageSend] -->|classify| CLSAPI[Classification API]
  CLSAPI --> E
  BR[Browser site-block policies] -.-> Endpoint
```

### Endpoint agent

- **Scope.** The agent inspects only the `WatchRoot` folders approved at install time, plus
  removable drives and configured egress folders when encrypt-on-egress is on. It never walks
  the whole disk and does not follow symlinks, junctions or cloud placeholders.
- **Detection.** Each changed file is hashed (SHA-256) and scanned by `yr` with the compiled
  policy. Office, PDF and ZIP files are also converted to text by `rabbitdlp-protect
  extract-text` so rules see the visible text (ZIP nested up to three levels). When the
  policy carries `fingerprintsTextV1`, a PDF or DOCX is also hashed with
  `rabbitdlp-protect fingerprint` and compared with that catalog
  ([ADR 0016](adr/0016-text-v1-agent.md)).
- **Actions.**
  - *Alert*: every match becomes a redacted event.
  - *Quarantine*: only for exact SHA-256 fingerprints, and only if the policy enables it. The
    file moves to a protected local store; restore verifies the hash and never overwrites.
  - *Encrypt on egress*: when a sensitive file lands on a USB drive or an egress folder, it is
    replaced by `<name>.rabbit`, an age file (X25519 + ChaCha20-Poly1305) for the company's
    public key. The endpoint never holds the private key. Encryption failure raises 101127.
  - *USB control (Windows)*: read-only or block through the local "Removable Storage Access"
    policy, or SID-scoped Defender Device Control where licensed. Conflicting GPO/Intune
    settings are reported, never overwritten.
- **Runtime.** Windows: scheduled task as `SYSTEM`. macOS: `launchd` daemon. Linux: `systemd`
  unit. Logs rotate (events 10 MiB x 5, diagnostics 2 MiB x 3); quarantine is capped and never
  auto-deleted.

### Policy and control plane

The control plane (in `b89-secops`) issues one-time enrollment tokens (30 minutes), exchanges
them for a per-endpoint credential (stored as a SHA-256 hash server side), and serves a
revisioned policy document:

| Field | Meaning |
|---|---|
| `enabledRuleIds` | Base rules the agent must apply |
| `extendedEnabledRuleIds` | Newer rules; older agents ignore them and stay "pending" |
| `detectOnlyRuleIds` | Rules that may alert but never trigger encryption |
| fingerprints | SHA-256 catalog, hex only, no names |
| `fingerprintsTextV1` | Optional `text-v1:` catalog. Omitted: keep the previous file. `[]`: clear it. |
| quarantine | Quarantine exact fingerprint matches |
| USB policy | `unrestricted`, `read-only`, `block`, or Defender SID groups |
| `egressProtection` | `{mode: off|egress, recipient: age1..., egressRoots: [...]}` |

Writes use compare-and-swap on `expectedRevision`. The agent polls every 5 seconds for a
revision change, re-reads the full policy every 30 seconds (this is also the heartbeat), and
acknowledges a revision only after applying it. Per-group policy (base policy, groups that
inherit or override, per-endpoint delivery revision) is designed in b89-secops
`docs/32-rabbitdlp-politicas-por-grupo.md`.

### Event schema

All events are JSON lines with `integration = "b89_ferrispector"`. They carry host name, rule
ID, file SHA-256, extension, size, time and policy hash. **They never carry a path, file name
or content.**

| `event_type` | Wazuh rule | Meaning |
|---|---|---|
| `match` | 101110 / 101111 / 101112 / 101130 | Sensitive data, credential, exact fingerprint copy, text-v1 copy |
| `policy_sync_error` | 101113, sustained 101114 | Policy could not be fetched or applied |
| `scan_error` | 101115, sustained 101116 | Files could not be scanned |
| `heartbeat_error` | 101117, sustained 101118 | Control plane unreachable |
| `usb_storage_connected` | 101119, burst 101120 | Removable drive arrived |
| `usb_policy_error` | 101121 | Requested USB policy not in force |
| `watch_root_unavailable` | 101122 | Approved folder missing or unwatchable |
| `scan_summary` | 101123, degraded 101124 | Aggregated counters per scan cycle |
| `storage_health` | 101125 | Disk, quarantine or log rotation problem |
| `file_protection` | 101126, failed 101127 | File encrypted on egress / left unencrypted |
| `protection_unavailable` | 101128 | Encryption enabled but not working |
| `egress_unreadable` | 101129 | Password-protected or RAR/7z file left |
| `channel_decision` (`outcome=detected`) | 101131 | Outlook OnMessageSend match in audit; the send was allowed |
| `channel_decision` (`outcome=blocked`) | 101132 | Outlook OnMessageSend match in block; the destination did not receive the body |
| `channel_decision` (`outcome=allowed_by_exception`) | 101133 | A time-bound content hash exception allowed the send |
| `channel_decision` (`outcome=encrypted`) | 101134 | Channel outcome encrypted (schema; mail send does not encrypt) |
| `windows_prewrite` (`detected`) | 101135 | Windows USB/egress channel saw a classified copy in audit, or could not deny |
| `windows_prewrite` (`blocked`) | 101136 | Simulated or loaded minifilter denied the write |
| `windows_prewrite` (`allowed_by_exception`) | 101137 | A current exception allowed the copy |
| `windows_prewrite` (`encrypted`) | 101138 | Fallback encrypt-on-egress after a write the hook could not deny |
| `windows_prewrite_unavailable` | 101139 | Minifilter cannot load (attestation signing missing) |
| `channel_block` | 102200 | Browser upload or paste denied (`disposition=blocked`) |
| `channel_exception` | 102201 | Browser transfer allowed by a local exception |
| `channel_encrypted` | 102202 | Browser channel recorded `disposition=encrypted` |
| `channel_control` (`detected`) | 102203 | Linux pre-write hook saw a classified copy (audit) |
| `channel_control` (`blocked`) | 102204 | Linux pre-write hook denied the open |
| `channel_control` (`allowed_by_exception`) | 102205 | A time-bound exception allowed the copy |
| `macos_channel_control` | 102206 / 102207 / 102208 / 102209 | macOS USB or egress: detected, blocked, allowed by exception, encrypted |
| `smb_channel` (`detected`) | 102210 | SMB copy classified in audit; the destination received the bytes |
| `smb_channel` (`blocked`) | 102211 | SMB copy denied; the destination holds no bytes |
| `smb_channel` (`allowed_by_exception`) | 102212 | A time-bound exception allowed the SMB copy |
| `smb_channel` (`encrypted`) | 102213 | Allowed SMB copy replaced with age ciphertext |

Rule IDs 101110-101139 and 102200-102249 are reserved for RabbitDLP; 101140-101199 belong to the Windows Sysmon rules in `b89-secops`. Browser detections in audit mode reuse `match` (101110 / 101111) and set `disposition=detected`. Linux pre-write encrypted copies still use `file_protection` (101126).

### Trust boundaries and security properties

- Enrollment tokens are single use, read from a hidden prompt or stdin, and never appear in
  process arguments, logs or events.
- Packages carry a `manifest.json` (schema `b89.rabbitdlp.package-manifest/1`) that pins the
  SHA-256 of the engine, compiled rules, fingerprint catalog and encryption helper. Installers
  refuse a package that fails the contract for their OS and architecture.
- Auto-update downloads over HTTPS from the enrollment origin and checks the package SHA-256
  against the catalog the API serves.
- The endpoint pins the first age recipient it receives; a different key from the console is
  rejected with `RECIPIENT_PIN_MISMATCH` (101128).
- Quarantine and local state are readable only by `SYSTEM`/Administrators or root.

### Known structural limits

- Enforcement is **after write**: the destination briefly holds plaintext.
- The agent runs in the system context and cannot see per-user network drives.
- Scripts (PowerShell, Python) are not tamper resistant: a local administrator can stop them.
- The engine runs as a subprocess per scan. Channel hooks that cannot embed `yr` call the
  classification API in `dlp/classify`, which shells out to the same binary and starter policy.

## Target architecture

```mermaid
flowchart TB
  subgraph Endpoint
    SVC[rabbitdlp-agent<br/>Rust service, embeds yara-x library]
    CLS[Classifier<br/>YARA-X + dlp validators + text fingerprint + EDM]
    SVC --- CLS
    subgraph Enforcement points
      FSW[Windows: minifilter or Purview]
      ES[macOS: Endpoint Security extension]
      FAN[Linux: fanotify permission events + USBGuard]
      UH[User-session helper<br/>clipboard, print, mapped drives]
    end
    FSW & ES & FAN & UH -->|ask verdict| SVC
    EXT[Managed browser extension] -->|native messaging| HOST[Browser native host]
  end
  OAI[Outlook add-in<br/>OnMessageSend] -->|classify| CAPI[Classification API]
  EXO[Exchange transport rules] --> TRACE[Message trace ingestion]
  SVC <-->|signed policy, exceptions, updates| CP[Control plane]
  CP --- KMS[(OpenBao / Vault<br/>age identities, escrow)]
  SVC --> SIEM[Wazuh / SOC queue]
  TRACE --> SIEM
  CAPI --- CLS2[Same classifier library]
```

Key decisions behind the target:

1. **One classifier library.** The agent, the Outlook add-in backend and the browser
   extension's native host must reach the same verdict for the same content. Build it in Rust
   on top of this fork: YARA-X rules, the `dlp` validators (Luhn, RUC, AWS key IDs, printable
   ratio), the text fingerprint now in `dlp/endpoint/document_fingerprint` (ported from
   Python), and exact data match with salted hashes.
2. **Ask before write.** Each OS has a supported pre-operation hook:
   - Windows: a file-system minifilter (needs Microsoft attestation signing and an EV
     certificate) or, where licensed, Microsoft Purview Endpoint DLP with RabbitDLP consuming
     its alerts.
   - macOS: an Endpoint Security system extension (`AUTH_OPEN`, `AUTH_CREATE`, `AUTH_COPYFILE`,
     `AUTH_CLONE`, `AUTH_RENAME`, `AUTH_TRUNCATE`), which needs Apple's ES entitlement and
     notarization. The control, modes, and simulator live in `dlp/endpoint/macos_prewrite.py`.
     A live deny without that entitlement is not proven ([ADR 0020](adr/0020-macos-endpoint-security.md)).
   - Linux: fanotify permission events (`FAN_OPEN_PERM`) to deny opening classified files for
     egress, and USBGuard/udisks policy for removable media.
3. **Channel agents where the file never touches a destination disk.** An Outlook add-in with
   the `OnMessageSend` event can block a send in Outlook on the web, new Outlook and classic
   Outlook; a force-installed browser extension can block file uploads and pastes. Desktop
   messaging apps are controlled with WDAC/AppLocker packs distributed by policy.
4. **Encrypt-on-egress stays** as the fallback for media and channels without a pre-write
   hook, and for "allow but protect" decisions.
5. **Managed exceptions** are signed, time-bound grants (device, document or rule, channel,
   expiry) delivered through the policy channel and verified locally, so they work offline
   and expire without a server round trip.
6. **Key custody.** Each tenant has an age identity held in OpenBao/Vault, with escrow, dual
   control for decryption and an audited recovery workflow. Rotation uses multi-recipient
   encryption during the overlap window.
7. **Supply chain.** Every release is built in GitHub Actions from a tagged commit, carries a
   CycloneDX SBOM, SHA-256 sums and SLSA build provenance, and is code-signed per platform.
