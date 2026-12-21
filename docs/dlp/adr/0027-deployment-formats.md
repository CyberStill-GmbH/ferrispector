# 0027. Deployment formats for MDM: MSI, native Linux packages, and silent enrollment

## Status

Accepted

## Date

2026-12-18

## Context

Phase 4 of [ROADMAP.md](../ROADMAP.md) asks for an MSI that Intune and GPO can deploy, a `.pkg` plus a configuration profile for Jamf, `.deb` and `.rpm` repositories, and a silent install that reads the enrollment token from the MDM secret store. The current graphical installers (`.exe`, `.pkg`, `.run`) stay the interactive path. Code signing is still phase 1 (`FR-FLT-011`): nothing in this decision claims Authenticode, Developer ID, notarization, or a signed apt/yum repository. There is no live Intune, GPO, or Jamf tenant in this repository, so a template is not evidence of a fleet rollout.

The enrollment token must not appear on a process command line (`FR-FLT-004`). The existing Unix installer already accepts `--enrollment-token-file`. The Windows installer already accepts `-SetupConfigPath`. The PowerShell and Python agents are unchanged.

## Decision

Deployment formats live under `dlp/endpoint/deployment/` and are built by `.github/workflows/rabbitdlp-deployment.yaml`. `.github/workflows/rabbitdlp-release.yaml` is unchanged.

- **Silent install.** `silent_install.py`, `silent-install-unix.sh`, and `silent-install-windows.ps1` read the token from a file (`--token-file`, `RABBITDLP_ENROLLMENT_TOKEN_FILE`, or the platform MDM drop path) or from `RABBITDLP_ENROLLMENT_TOKEN`. They refuse a token on the command line. Logs and dry-run output record `token_source` and `token_present`, never the value. The Windows wrapper writes a one-shot setup JSON and calls the existing installer.
- **MSI.** `wix/RabbitDLP.wxs` plus `build_msi.py` produce `RabbitDLP.msi` with WiX. Public MSI properties are paths and the control-plane URL. There is no property for the token itself. If WiX is missing, the builder exits with a clear error and does not write a substitute file.
- **deb and rpm.** `build_linux_native.py` wraps the Linux ZIP as `rabbitdlp_<version>_<arch>.deb` and an RPM of the same payload. `generate_repo_metadata.py` writes unsigned apt metadata (`Packages`, `Packages.gz`, `Release`) and yum metadata (`repomd.xml`, `primary.xml.gz`, `filelists.xml.gz`, `other.xml.gz`).
- **Jamf.** `jamf/rabbitdlp-enrollment.mobileconfig.template` is a configuration-profile template with placeholders. It is not an export from a Jamf tenant. The companion script reads the token file named by the profile.

## Consequences

CI can build `.deb` and `.rpm` packages, generate repository metadata, dry-run silent install, and prove that a missing WiX tool fails instead of emitting a fake MSI. The Windows job installs WiX and builds a real MSI. None of these artifacts are signed. A 200-endpoint MDM rollout remains a field exercise. The Jamf template still has to be filled and uploaded by an operator. Repository metadata has no `Release.gpg` or `repomd.xml.asc`.

## Alternatives considered

- **Put the enrollment token in an MSI public property.** Rejected. msiexec logs public properties, and Intune stores the install command.
- **Ship a ZIP renamed to `.msi` when WiX is absent.** Rejected. That would look like an MSI to a filename check and fail on a real endpoint.
- **Edit `rabbitdlp-release.yaml` so the product release also publishes MDM packages.** Rejected for this change. The release workflow is owned separately; deployment formats have their own workflow until a later release decision.
- **Claim a Jamf Pro configuration profile generated from a tenant.** Rejected. This repository has no Jamf credentials and no tenant. A template is the honest artifact.
