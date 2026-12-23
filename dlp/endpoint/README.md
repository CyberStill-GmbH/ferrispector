# RabbitDLP endpoint agent (Windows, macOS, Linux)

RabbitDLP inspects the folders an administrator approved at install time with the Ferrispector
engine (`yr`), and reports redacted JSON events to an existing Wazuh agent. Optionally it
quarantines exact copies of registered documents, controls USB storage on Windows and encrypts
sensitive files that reach a USB drive or an egress folder.

Status and limits: [docs/dlp/STATUS.md](../../docs/dlp/STATUS.md). Architecture:
[docs/dlp/ARCHITECTURE.md](../../docs/dlp/ARCHITECTURE.md).

## Contents

| File | Role |
|---|---|
| `ferrispector.ps1` | Windows agent (scheduled task as `SYSTEM`) |
| `ferrispector.py` | macOS/Linux agent (`launchd` / `systemd`) |
| `linux_prewrite.py` | Linux pre-write hook: fanotify permission events and USBGuard (audit, block, off) |
| `macos_prewrite.py`, `macos_es/` | macOS pre-write channel (Endpoint Security AUTH; default audit) |
| `rabbitdlp-protect.ps1`, `rabbitdlp-device-control.ps1`, `rabbitdlp-quarantine.ps1` | Windows encryption, USB control and quarantine modules |
| `install-*`, `update-*`, `remove-*`, `diagnose-*` | Lifecycle scripts per platform |
| `package_contract.py`, `rabbitdlp-package-contract.ps1` | Package manifest contract enforced by every installer |
| `build-release-packages.py` | Builds all six packages, installers, release manifest and SBOM |
| `build-windows-package.ps1`, `build-unix-package.sh`, `build-rabbitdlp-installer.ps1` | Single-platform builders for development |
| `rabbitdlp_installers.py`, `rabbitdlp-setup.iss`, `installers/` | Graphical installers (`.exe`, `.pkg`, `.run`) |
| `policy/` | Starter YARA policy and fingerprint catalog ([policy/README.md](policy/README.md)) |
| `document_fingerprint/` | Text fingerprint of PDF/DOCX, not yet wired into the agent |
| `exact_data_match/`, `shingle/`, `ocr/` | Salted identifier match, shingle comparison, and optional OCR. Not wired into the agent |

User-facing strings in the agents and installers are in Spanish, the language of the current
deployment.

## Installing an endpoint from the console

In **DLP de endpoints → Conectar un equipo**: create a one-time key (valid 30 minutes),
download the installer for the endpoint's OS and architecture, run it, choose the approved
folders and paste the console URL and the key. The console detects the endpoint when it
connects. "Cancelar y anular la clave" invalidates an unused key.

| OS | File | Wizard |
|---|---|---|
| Windows x64/ARM64 | `RabbitDLP-Setup-windows-<arch>.exe` | Inno Setup: Wazuh, folders, URL and key, staged progress, uninstaller in Installed apps |
| macOS Intel/Apple silicon | `RabbitDLP-Setup-macos-<arch>.pkg` | macOS Installer; `postinstall` asks for folders, URL and key with native dialogs |
| Linux x64/ARM64 | `RabbitDLP-Setup-linux-<arch>.run` | zenity (GNOME), kdialog (KDE), whiptail or plain prompts; elevates with pkexec or sudo |

If RabbitDLP is already installed, the installers **upgrade** in place without a key and keep
folders, enrollment, events and quarantine. The key reaches the privileged step on standard
input, is written to a root-only `0600` file that the agent reads once and deletes, and never
appears on a command line.

Install logs: `C:\ProgramData\B89\RabbitDLP\Logs`, `/Library/Logs/B89/rabbitdlp-setup.log`,
`/var/log/b89-rabbitdlp-setup.log`.

### Unattended install on macOS or Linux

Requirements: Python 3, a connected Wazuh agent, administrator rights. Extract the verified ZIP
and run:

```sh
sudo ./install-unix-endpoint.sh install \
  --watch-root /Users/research/project \
  --control-plane-url https://console.example.com
```

Repeat `--watch-root` per folder. Without `--control-plane-url` the agent uses the bundled
policy and receives no remote changes. `sudo ./install-unix-endpoint.sh upgrade` replaces
engine, rules and agent and keeps configuration and enrollment. The installer adds a marked
block to `ossec.conf` (backup in `ossec.conf.b89-backup`) so Wazuh reads
`/var/lib/b89/ferrispector/events.jsonl`.

Program and rules live in `/opt/b89/ferrispector`; configuration, credential, state and events
in `/var/lib/b89/ferrispector`. Unix agents poll the approved folders every 30 seconds.

### macOS pre-write channel

`macos_prewrite.py` is the USB and egress-folder control. Default mode is `audit`.
`block` denies an AUTH_COPYFILE or AUTH_CREATE when Endpoint Security can run;
`off` disables the channel. Rollback restores the previous mode. Without Apple's
Endpoint Security entitlement the process cannot deny: it records `detected` and,
in `block`, falls back to encrypt-on-egress. Events never carry a path or content.
A live deny on a signed system extension is not proven in this repository.

### Windows details

The program installs to `C:\Program Files\B89\RabbitDLP`; data and the protected credential
stay in `C:\ProgramData\B89\Ferrispector` for compatibility. If Wazuh is not installed, the
wizard asks for its registration password and verifies that the agent registered (TCP 1515 and
1514 must be reachable) before DLP enrollment. On failure it shows the stage and the error and
writes `install-last-error.txt` (and the Wazuh MSI log) readable only by `SYSTEM` and
Administrators. Explicitly selected Microsoft Cloud Files folders (for example OneDrive
Documents) are allowed; reparse points are skipped so cloud-only files are never downloaded.

## Updates

From 1.3.0, enrolled endpoints check about once a minute whether the control plane offers a
newer stable version for their OS and architecture (Windows task `RabbitDLP Update`, Linux
`b89-rabbitdlp-update.timer`, macOS `io.b89.rabbitdlp.update`). The endpoint downloads the ZIP
from its enrollment origin over HTTPS, checks its SHA-256 against the catalog and upgrades in
place. Endpoints older than 1.3.0 need the updater pushed once by the corporate device
management tool.

## Encrypt on egress

Off by default; enabled per policy (base or group) in the console under **Política → Cifrado
al salir del equipo** with the company's age public key, or at install time with
`-ProtectMode egress -ProtectRecipient age1... -EgressRoot <folder>` on Windows.

- Windows: USB drives and configured egress folders (wildcards allowed, e.g.
  `C:\Users\*\OneDrive`). Do not use a OneDrive that syncs Desktop and Documents.
- Linux: USB drives under `/media`, `/run/media` or any USB-bus disk, through fanotify
  close-write events. Egress folders are Windows-only for that post-write path.
- Linux phase 2 hook (`linux_prewrite.py`): fanotify `FAN_OPEN_PERM` / `FAN_ACCESS_PERM`
  plus USBGuard. Default mode is audit. Block can deny open of a classified source or of a
  destination when the process already holds that source. It cannot inspect bytes that are
  about to be written. Encrypt-on-egress remains the fallback. Modes: `audit`, `block`, `off`.
- macOS: not yet; the agent reports `MACOS_UNSUPPORTED`.

A sensitive file is replaced by `<name>.rabbit` (age v1, X25519 + ChaCha20-Poly1305) with the
same owner and permissions; pre-existing content on the drive is not touched. Each endpoint pins
the first public key it receives. Create the key once, off the endpoints:

```sh
rabbitdlp-protect keygen --out company-identity.txt   # prints the age1... public key
rabbitdlp-protect open --identity company-identity.txt --in file.xlsx.rabbit --out file.xlsx
```

Store the identity in a vault with a second custodian: **if it is lost, encrypted files cannot
be recovered.** To include the helper in a single-platform package, pass its path as the third
argument of `build-unix-package.sh` or `-ProtectBinaryPath` of `build-windows-package.ps1`.

## Quarantine and restore

Only exact SHA-256 fingerprint matches are quarantined, and only if the policy enables it.
Restore verifies the hash and never overwrites an existing file:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File 'C:\ProgramData\B89\RabbitDLP\restore-quarantined-file.ps1' -List
powershell -NoProfile -ExecutionPolicy Bypass -File 'C:\ProgramData\B89\RabbitDLP\restore-quarantined-file.ps1' -Id <id>
```

```sh
sudo python3 /var/lib/b89/ferrispector/quarantine-restore.py list \
  --config /var/lib/b89/ferrispector/quarantine-restore-config.json
sudo python3 /var/lib/b89/ferrispector/quarantine-restore.py restore \
  --config /var/lib/b89/ferrispector/quarantine-restore-config.json --id <id>
```

## Telemetry and local limits

Each scan cycle ends with a `scan_summary` event: duration, folders configured and
inaccessible, files reviewed, skipped by reason, failed, cache hits, policy revision and storage
health. It never includes paths or names. Rules: 101123 (summary), 101124 (degraded coverage),
101125 (storage health).

`events.jsonl` rotates at 10 MiB keeping 5 files; `diagnostics.log` at 2 MiB keeping 3.
Quarantine is capped at 1 GiB and requires 512 MiB free (`QUARANTINE_SPACE_LIMIT` otherwise);
evidence is never deleted automatically. All limits are optional keys in `config.json`.

## Enrollment, credentials and migration

Enrollment invalidates the install key and returns an endpoint credential once; the server
stores only its SHA-256. All three platforms use configuration v2; v1 configurations with
`agent_token` are incompatible and must be revoked and re-enrolled with a new key. Removing the
agent locally does not revoke it in the console.

Internal CLI (not an installer): Unix runs `ferrispector.py run --config <path>`; Windows runs
`ferrispector.ps1 -Mode Watch -ConfigPath <path>`. Never pass secrets as process arguments.

## Uninstall

Windows: Installed apps or the Start menu. macOS/Linux: `sudo ./install-unix-endpoint.sh
remove`. Both stop the service, remove the `ossec.conf` block, configuration, credential and
events, keep Wazuh and the watched folders, and preserve any quarantine together with a restore
tool.

## Signing and third-party notices

Installers are not signed yet: Windows shows "unknown publisher", macOS requires right-click →
Open, Linux requires marking the `.run` executable. See
[docs/dlp/RELEASING.md](../../docs/dlp/RELEASING.md). YARA-X is BSD-3-Clause; its notice ships in
`THIRD-PARTY-NOTICES.txt`. Distributing the Windows installer commercially requires the
appropriate Inno Setup license.

## Tests

```sh
python -m unittest discover -s dlp/tests -p "test_*.py" -v
python dlp/tests/validate-dlp-fixtures.py
python dlp/tests/run-dlp-corpus.py --engine yr --yr target/release/yr
```
