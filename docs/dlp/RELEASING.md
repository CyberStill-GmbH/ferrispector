# Releasing RabbitDLP

## Two version lines

| Line | Where it is set | Tag | Workflow | Output |
|---|---|---|---|---|
| Engine (`yr`, Ferrispector CLI) | `[workspace.package].version` in `Cargo.toml`, e.g. `1.24.0-b89.1` | `v1.24.0-b89.1` | `release.yaml` (inherited from upstream) | Draft release with `yr` archives per target |
| Product (RabbitDLP) | `PRODUCT_VERSION` in `dlp/endpoint/package_contract.py`, e.g. `1.3.0` | `rabbitdlp-v1.3.0` | `rabbitdlp-release.yaml` | Draft release with packages, installers, SBOM, checksums, provenance |

`FORK_ENGINE_VERSION` in `package_contract.py` must equal the Cargo workspace version; a unit
test enforces it. Bump both together when the engine changes. The upstream publish jobs
(crates.io, PyPI, npm, VS Code Marketplace) are disabled outside `VirusTotal/yara-x`.

## Cutting a product release

1. Update `PRODUCT_VERSION` (and the Windows `AppVersion` default in
   `build-rabbitdlp-installer.ps1` if you build locally) and merge to `main` with green CI.
2. Tag and push:

   ```sh
   git tag -s rabbitdlp-v1.3.0 -m "RabbitDLP 1.3.0"
   git push origin rabbitdlp-v1.3.0
   ```

3. The workflow builds `yr` and `rabbitdlp-protect` for six platforms, then packages on a
   Windows runner (Inno Setup is required for the `.exe`). It fails if the tag does not match
   `PRODUCT_VERSION`, if any package fails the installer contract, or if any installer is
   missing.
4. Review the draft release, its notes and the attached `release-manifest.json`, then publish.

A manual run (`workflow_dispatch`) builds the same artifacts as a workflow artifact
(`rabbitdlp-release`) without creating a release or attestations.

## Release assets

| File | Purpose |
|---|---|
| `RabbitDLP-Setup-windows-<arch>.exe` | Graphical installer (Inno Setup) |
| `RabbitDLP-Setup-macos-<arch>.pkg` | macOS installer (payload-less package, scripts install the ZIP) |
| `RabbitDLP-Setup-linux-<arch>.run` | Self-checking Linux installer (zenity/kdialog/whiptail wizard) |
| `RabbitDLP-<os>-<arch>.zip` | Stable alias of the endpoint package, for unattended installs and the update catalog |
| `RabbitDLP-<version>-<os>-<arch>-<sha12>.zip` | Immutable, digest-bound package name |
| `*.sha256` | Per-file checksums |
| `release-manifest.json` | Commit, builder hash, engine, policy, per-package components and signing state |
| `rabbitdlp-sbom.cdx.json` | CycloneDX 1.5 SBOM |
| `SHA256SUMS` | Checksums of every asset |

## Verifying a download

```sh
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify RabbitDLP-Setup-linux-x64.run -R CyberStill-GmbH/ferrispector
```

On Windows: `Get-FileHash .\RabbitDLP-Setup-windows-x64.exe` and compare with `SHA256SUMS`.

## Signing

The builder calls `RABBITDLP_SIGNING_HOOK` (an executable or `.py`) as
`HOOK authenticode FILE` for each Windows script and `HOOK detached FILE` for the release
manifest. Without a hook, `release-manifest.json` records `"signed": false` and the release
notes warn that SmartScreen and Gatekeeper will prompt. Planned identities:

- Windows: Azure Trusted Signing or an OV/EV code-signing certificate, applied to scripts and
  the Inno Setup output.
- macOS: Developer ID Installer certificate and notarization of the `.pkg`.
- Release manifest: detached signature verified by the control plane before it serves a
  release.

Signing secrets must come from a GitHub environment with required reviewers, never from
repository-wide secrets.

## Building locally

```sh
# Packages with the upstream YARA-X binaries (downloads and verifies pinned hashes)
python dlp/endpoint/build-release-packages.py ./dist

# Packages with engines built from this repository
cargo build --release --bin yr
mkdir -p engines/linux-x64 && cp target/release/yr engines/linux-x64/
RABBITDLP_ENGINE_DIR=$PWD/engines python dlp/endpoint/build-release-packages.py ./dist
```

With `RABBITDLP_ENGINE_DIR`, only the platforms present in that directory are packaged, and the
build host's own platform must be among them (it compiles the policy). Set
`RABBITDLP_PROTECT_DIR=<dir>/<platform>/rabbitdlp-protect[.exe]` to include the encryption
helper, and `RABBITDLP_ISCC` to build Windows installers.

## How the B89 platform consumes a release

The B89 API serves installers and the update catalog to enrolled endpoints. After the
cut-over in [MIGRATION.md](MIGRATION.md), its image downloads the assets of a pinned RabbitDLP
release, verifies `SHA256SUMS` and the provenance attestation, and copies them to the path the
download route serves. Rolling back is re-pinning the previous release tag.
