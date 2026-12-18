# 0015. Line endings: dlp stored as LF, PowerShell and Inno Setup as CRLF

## Status

Accepted

## Date

2026-12-17

## Context

`rabbitdlp-release.yaml` builds Linux and macOS packages on a Windows runner (`windows-latest`), because that job also runs Inno Setup. Git on Windows often checks out files with CRLF. A shell script whose shebang is `#!/bin/sh\r` fails on Linux. A Python file with CR can fail hash checks or syntax on a strict reader. PowerShell 5.1 and Inno Setup (`.iss`) are Windows tools and are unhappy, or at least harder to diff against the scripts the installer hosts, when forced to LF.

## Decision

`.gitattributes` sets `dlp/**` to `eol=lf`, then overrides `dlp/**/*.ps1` and `dlp/**/*.iss` to `eol=crlf`. Other text types used by the engine (`*.yar`, `*.md`, `*.json`, `*.toml`) are already LF. Unix package builders run on the Windows release runner and must keep the LF bytes those attributes produce. Do not "normalize" `dlp/**/*.ps1` to LF in an editor that ignores `.gitattributes`.

## Consequences

A clone on Windows still has LF inside `dlp/**` except the PowerShell and Inno Setup files. That is intentional. A signing hook that signs the working-tree bytes will sign LF for shell and CRLF for PowerShell; a second checkout that flips endings will not verify. There is no unit test that unzips a package and rejects a CR in `install-unix-endpoint.sh`. The attribute is the control. `test_rabbitdlp_installers.py` parses the shell scripts with `sh -n` when a POSIX shell exists, which fails a broken shebang only on that platform.

## Alternatives considered

- **Force LF for every file under `dlp/`.** Rejected for `.ps1` and `.iss`. Those files are executed by Windows components that treat CRLF as the native ending, and the installer sources are maintained on Windows.
- **Build Linux packages only on Linux runners.** The release workflow would need a second packager or an artifact hand-off, and Inno Setup would still be on Windows. Possible later. It does not remove the need for LF in git, because developers on Windows also run `build-unix-package.sh` under Git Bash.
- **Rely on `core.autocrlf`.** Rejected. It is a per-developer setting. The attribute in the repository is the one every clone shares.
