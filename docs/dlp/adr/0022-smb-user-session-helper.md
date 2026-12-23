# 0022. SMB shares: user-session helper that sees mapped drives

## Status

Proposed

## Date

2026-12-18

## Context

[ROADMAP.md](../ROADMAP.md) phase 2 leaves SMB as "user-session helper that sees mapped drives, or file screens on the file server. Decide per site." The shipping agents run as SYSTEM or as a root service. [ARCHITECTURE.md](../ARCHITECTURE.md) and threat T-16 already record that this context cannot see per-user mapped drives. A file-server screen (FSRM or an equivalent) can deny a write on a share the organization owns. It does not cover a mapped drive on a server the site does not administer, a laptop that maps a share over VPN, or a UNC copy that never lands on a managed file server. The endpoint already classifies credential content.

## Decision

The default SMB control is a user-session helper, `dlp/endpoint/smb_session.py`. It runs in the interactive session, enumerates remote drive letters, CIFS/SMB mounts, GVFS `smb-share:` roots, and UNC destinations, and classifies the source bytes before the helper writes. Tests may register a simulated mapped destination; that path is the same decision as a real mount.

Default mode is `audit`. `block` denies the transfer so the destination holds no bytes of it. `off` stops inspection. Rollback restores the previous mode, or `audit` when none was stored. A time-bound hash exception may allow a classified copy and is recorded as `allowed_by_exception`. When `protectOnAllow` is set, an allowed classified copy is replaced with age ciphertext from `rabbitdlp-protect` and recorded as `encrypted`. If encryption cannot run, the helper removes the destination rather than leave plaintext.

File-server screens stay a later, site-owned option. They are not the first implementation.

Events use `event_type` `smb_channel` and `disposition` `detected`, `blocked`, `allowed_by_exception`, or `encrypted`. They carry no path, file name, share name, or content. Wazuh ids for those dispositions are 102210, 102211, 102212, and 102213. They sit in the second RabbitDLP range, 102200-102249.

## Consequences

A copy that never goes through the helper, for example Explorer writing straight to a mapped letter, is visible only after the bytes land. In `block` the helper then deletes that destination object so the share holds no bytes of the classified copy. That is a user-session deny, not a kernel minifilter and not a file-server screen. The SYSTEM agent is unchanged. A site that later adds FSRM still needs this helper for mapped drives the file server does not own.

## Alternatives considered

- **File screens on the file server as the first control.** Rejected as the default. They do not cover every site, and they do not reuse the endpoint classifier.
- **Teach the SYSTEM agent to watch mapped drives.** Rejected. Mapped letters and per-user credentials are not in that session.
- **Encrypt-on-egress only, after the share already has the file.** Rejected as the phase-2 goal. It remains the fallback when `protectOnAllow` is set and the write was allowed.
