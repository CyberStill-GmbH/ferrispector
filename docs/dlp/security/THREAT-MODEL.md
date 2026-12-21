# RabbitDLP threat model

Method: STRIDE against the pilot described in [STATUS.md](../STATUS.md). Mitigations are listed only where code or a test in this repository shows them. Control-plane behavior that lives in `b89-secops` is named as such and is not treated as verified here. Requirements use the ids in [FUNCTIONAL.md](../requirements/FUNCTIONAL.md) and [NON-FUNCTIONAL.md](../requirements/NON-FUNCTIONAL.md).

This is a design record, not a penetration test. [ROADMAP.md](../ROADMAP.md) phase 4 still calls for an external test of the agent and the control plane.

## Assets

| Asset | Where it sits | Why it matters |
|---|---|---|
| Files in approved folders and on egress destinations | Endpoint disks, USB, sync folders | The data the product is supposed to keep inside the organization |
| Age identity (X25519 private key) | Off the endpoint, operator-held today | Loss or theft makes every `.rabbit` file either unrecoverable or readable by the thief |
| Pinned age recipient | `protect-recipient.txt` on the endpoint | A swapped recipient encrypts future files to an attacker's key |
| Enrollment token and endpoint credential | Installer hand-off, then root-only config | Whoever presents them speaks as that endpoint |
| Compiled policy and fingerprint catalog | Package and local state | A swapped catalog hides or invents matches |
| Quarantine store | Root-only directory, includes `original_path` | It holds full file bytes |
| `events.jsonl` | Local Wazuh `localfile` | The SOC's only view of the agent |
| Update ZIP and installer | Enrollment origin, GitHub Release | A swapped package runs as SYSTEM or root |
| Signing identity | Not held yet | Without it, users cannot tell a build of this repo from a lookalike |

## Actors

| Actor | Trust |
|---|---|
| Endpoint user | Untrusted for policy. Can copy files and can be the person the product is watching. |
| Local administrator | Trusted to install, and able to stop the service, read root-only files, and replace scripts. Not trusted to grant themselves a silent exception. |
| SYSTEM / root (the agent) | Trusted to read watch roots and to write ciphertext. A bug here is full endpoint compromise. |
| Platform admin | Trusted to publish policy and tokens through the B89 console. A stolen admin session is in scope. |
| SOC analyst | Trusted to read alerts. Must not need file contents inside the event. |
| Release operator | Trusted to publish a tag. The pipeline is trusted only as far as GitHub Actions and the checks below. |
| Outsider | No endpoint account and no console account. Reaches the system through stolen tokens, malicious files, or a tampered download. |

## Trust boundaries

1. **Endpoint user vs local admin vs SYSTEM/root.** The user can write files in watch roots. The admin can change the service. The agent runs as SYSTEM (Windows scheduled task) or root (systemd / launchd). Data directories are meant to be unreadable by the user (`NFR-SEC-001`, `NFR-SEC-002`).
2. **Endpoint and control plane.** TLS to an `https` enrollment origin, bearer endpoint credential, User-Agent required by the console WAF. No certificate pin. The server stores only a SHA-256 of the credential (server code, not tested here).
3. **Update channel.** The updater downloads from the enrollment origin and checks SHA-256 against the catalog the API returns (`FR-FLT-005`). The catalog is authentic only if the API and the TLS session are.
4. **Release pipeline.** GitHub-hosted runners build from the tag, pin actions to SHAs, write `SHA256SUMS`, a CycloneDX SBOM, and (on a tag) a build-provenance attestation (`NFR-SUP-001`, `NFR-SUP-002`). Installers are unsigned (`FR-FLT-011`).
5. **Key custody.** The endpoint sees an `age1` public key and pins the first one (`FR-ENC-002`). The identity file is an operator file. Vault, dual control, and rotation are not built (`FR-ENC-007`).

## Threats

| ID | STRIDE | Threat | Existing mitigation | Residual risk | Link |
|---|---|---|---|---|---|
| T-01 | Spoofing | Someone enrolls an extra machine with a stolen one-time token. | The agent reads the token from a prompt or a `0600` root file and deletes that file. The URL must be HTTPS with no userinfo or query (`FR-FLT-004`). The server TTL of 30 minutes and single use are implemented in `b89-secops`, not in this repo's tests. | A token that is still on a clipboard or in a ticket works until the server expires or consumes it. This repo does not prove single use. | `FR-FLT-004`, phase 0 |
| T-02 | Spoofing | A false control plane answers enrollment or policy. | The agent rejects non-HTTPS URLs. Requests carry the bearer credential. | No pin of the server certificate. A trusted CA or DNS hijack of the enrollment origin is enough. | `NFR-SEC-002`, `FR-POL-003` |
| T-03 | Tampering | A local admin stops the task or replaces `ferrispector.ps1` / `ferrispector.py`. | Heartbeat loss is classified as 101117 and, when sustained, 101118 (`NFR-SEC-007`). | Stopping the service is silent until heartbeats are missing. There is no tamper event (`FR-FLT-014`). An admin can also read the credential. | `NFR-SEC-008`, phase 4 |
| T-04 | Tampering | A stolen console session publishes a new age recipient so later files encrypt to the attacker. | The first accepted recipient is pinned. A different key returns `RECIPIENT_PIN_MISMATCH` and does not replace the pin. Tests open a later file with the original identity (`NFR-SEC-004`). | The first key wins. If the console is hostile before the first pin, the endpoint pins the attacker's key. There is no second custodian (`FR-ENC-007`). | `FR-ENC-002`, [ADR 0003](../adr/0003-post-write-encrypt-on-egress.md) |
| T-05 | Tampering | A policy write races another admin and drops a revision. | `b89-secops` rejects a write whose `expectedRevision` does not match. Not executed by tests in this repository. The agent only applies the document it receives (`FR-POL-001`). | This repo cannot show the lost-update check. A hostile API can still serve any document the agent considers well formed. | `FR-POL-001`, phase 0 |
| T-06 | Tampering | The ZIP or installer is swapped before install or during update. | Installers re-hash pinned files and reject the wrong OS or architecture (`NFR-SEC-005`). The updater refuses a digest mismatch and does not upgrade (`NFR-SEC-006`). | Packages are unsigned, so the check is "matches the catalog I was given", not "built by this project". A compromised API can serve a matching pair of bad bytes and bad hash. Provenance attestation is implemented in the workflow and has not been verified on a published release (`NFR-SUP-002`). | `FR-PKG-006`, `FR-FLT-011` |
| T-07 | Tampering | The user edits a sensitive file on USB after encryption, or restores plaintext from flash. | Removable protect passes `--wipe`, which overwrites the file before delete (`FR-ENC-003`). The helper does not replace an existing `.rabbit` name; it picks a new suffix. | Wipe does not defeat flash wear-leveling. Egress folders and `protect_mode` `all` do not wipe. A sync client can upload the plaintext before the replace. | `FR-ENC-003`, phase 2 `FR-CHN-016` |
| T-08 | Repudiation | The SOC cannot show which person copied a file. | Events name the host, not a user SID. That omission is deliberate (`NFR-PRIV-001`). | AU-12 attribution to a person is not met. Path is also absent, so the analyst cannot point at the file from the event alone. Quarantine records keep `original_path` locally for an admin restore. | `NFR-CMP-001`, `FR-EVT-001` |
| T-09 | Repudiation | An exception is later denied, or a user grants their own bypass. | No exception object exists. Nothing to forge yet. | When exceptions are added they must be admin-only, time-bound, and signed or this threat becomes immediate ([ADR 0012](../adr/0012-managed-exceptions.md)). A Purview user override would not meet that bar. | `FR-FLT-015`, phase 4 |
| T-10 | Information disclosure | Events, diagnostics, or process arguments leak a secret or a path. | Event tests reject fixture paths and token strings (`NFR-PRIV-001`). Diagnostics store a code and an exception type, not the message (`NFR-PRIV-002`, untested at runtime). The token is not a process argument (`FR-FLT-004`). | Extension, size, and SHA-256 can still be sensitive. Install logs on the endpoint can contain paths; they are not the SIEM event. Diagnostics have no unit test. | `NFR-PRIV-001`, [ADR 0004](../adr/0004-privacy-preserving-telemetry.md) |
| T-11 | Information disclosure | Ciphertext is opened without the company key, or the company key is lost. | Age v1, X25519, ChaCha20-Poly1305. The agent never receives `--identity` (`NFR-SEC-003`). The Windows test opens a file only with the identity held beside the test. | The identity is a file the operator must keep. There is no vault test. A lost identity is permanent. | `FR-ENC-001`, `FR-ENC-007` |
| T-12 | Information disclosure | A zip-bomb or a deeply nested archive fills the disk during extract. | `extract.rs` stops at 64 MiB uncompressed, 10,000 entries, and depth 3 (`NFR-PERF-003`). | Truncation is reported (`truncated` / `opaque`) and can miss a secret that sat past the cap. That miss is an `egress_unreadable` or a partial scan, not a crash. | `FR-DET-007` |
| T-13 | Denial of service | A huge approved folder stalls scanning and the console shows the endpoint as down. | Heartbeat runs on its own timer or thread, not on the scan loop (`NFR-PERF-001`, intervals not asserted by a test). Event append failure does not raise (`NFR-REL-001`). | The scan still falls behind. Summary lag is not an SLO (`NFR-PERF-004`). Fanotify notification queue overflow drops events; the Linux guard then misses copies. | `NFR-PERF-004` |
| T-14 | Denial of service | A future fanotify permission listener hangs and freezes writers. | Not applicable. Today's Linux guard is `FAN_CLOSE_WRITE` only, which does not require a permission response. | A phase-2 permission listener that dies or is slow fail-opens on group shutdown (the kernel allows the access). See [ADR 0013](../adr/0013-linux-fanotify-and-usbguard.md). | `FR-CHN-016`, phase 2 |
| T-15 | Elevation of privilege | A user writes the agent directory and the next SYSTEM run executes their script. | New Windows secret files get a fresh DACL for SYSTEM and Administrators only (`NFR-SEC-001`). Program Files is the install location. | A local admin can replace the scripts; that is the same trust as T-03. The DACL test does not cover the whole `Program Files` tree. Unix mode `0600` is not executed in the unit suite (`NFR-SEC-002`). | `NFR-SEC-001`, [ADR 0014](../adr/0014-windows-private-acls.md) |
| T-16 | Elevation of privilege | The agent follows a symlink or a cloud placeholder and reads or downloads data outside the approved roots. | Unix walk uses `followlinks=False` and skips symlink directory entries. Windows returns early on a link or on Offline / Recall cloud flags (`FR-DET-002`). | No unit test builds a symlink or a placeholder. A hydrated cloud file in an explicitly selected folder is scanned on purpose. The agent does not see per-user mapped drives, because it runs as SYSTEM. | `FR-DET-002` |
| T-17 | Information disclosure | Cardholder data is stored in an event or transmitted in the clear by the product. | Default policy has no card rule. Events are not supposed to contain matched text (`NFR-CMP-002`). | PCI DSS requirements 3 and 4 are not met by this product. There is no PAN fixture in the event tests. The opt-in Luhn rule stays off by default and is compiled only for Ferrispector CLI (`FR-DET-010`). | `NFR-CMP-002` |
| T-18 | Tampering | An unsigned installer is replaced in transit and a user accepts the SmartScreen or Gatekeeper prompt. | `SHA256SUMS` and the provenance attestation are what a careful operator checks. The manifest says `signed: false` when no hook ran (`NFR-OPS-003`). | Nothing stops a user from clicking through. Signing is phase 1 (`FR-FLT-011`). | `NFR-SUP-003` |
| T-19 | Spoofing | Two engines with the same product version scan different rule languages, so a `dlp.*` rule is shipped to upstream `yr` and fails closed or open unexpectedly. | The contract accepts only YARA-X CLI `1.24.0` and Ferrispector CLI `1.24.0-b89.1` (`FR-PKG-002`). Tagged releases are built from this repo (`NFR-SUP-004`). The starter policy does not call `dlp.*`. Validator rules are a separate file compiled only for Ferrispector CLI (`FR-DET-010`). | A local build without `RABBITDLP_ENGINE_DIR` still packages upstream `yr`. `FR-DET-010` must stay uncompiled on that engine. | `FR-DET-010`, [ADR 0005](../adr/0005-pinned-engines-and-fork-releases.md) |
| T-20 | Tampering | A line-ending conversion on a Windows runner breaks the Linux installer shebang or the signature of a script. | `dlp/**` is LF except `.ps1` and `.iss`, which are CRLF (`FR-PKG-007`). | No test opens a built ZIP and rejects CR in a shell script. A hook that signs CRLF bytes and a checkout that flips them will not match. | [ADR 0015](../adr/0015-line-endings.md) |

## What this model refuses to claim

- Pre-write prevention. T-07 is the reason phase 2 exists. Encryption after close is not AC-4 enforcement.
- A clean bill for ISO/IEC 27001 A.8.12, NIST AC-4 / SC-7 / SI-4 / AU-2 / AU-12, or PCI DSS v4.0 requirements 3 and 4. The mapping in [NON-FUNCTIONAL.md](../requirements/NON-FUNCTIONAL.md) states the gap in one place.
- Server-side authorization, compare-and-swap, token single-use, or group policy. Those are `b89-secops` properties. T-01 and T-05 name them so they are not forgotten, and they are not marked verified here.
