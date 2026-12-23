# 0039. Windows USB control uses local removable-storage policy and does not overwrite GPO

## Status

Accepted

## Date

2026-12-18

## Context

Encrypt-on-egress still lets a reader copy plaintext in the window before replacement ([ADR 0003](0003-post-write-encrypt-on-egress.md)). Windows can make removable storage read-only or blocked without a minifilter. A machine that already has GPO or Intune values for that policy must not have those values silently replaced. Defender Device Control is a second engine some policies already used.

## Decision

USB policy `read-only` or `block` is applied through the local Removable Storage Access policy (`HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`). The default is unrestricted: arrivals are logged as 101119. If GPO, Intune, or another tool already manages that policy, the agent reports `conflict` and does not overwrite it. A SID-scoped Defender Device Control policy is still accepted when the document asks for that engine. USB policy is off until a policy turns it on.

## Consequences

A fleet GPO wins over the agent. The SOC sees `usb_policy_error` when the requested mode is not in force. This control does not classify file content. It is a device restriction next to encrypt-on-egress.

## Alternatives considered

- **Always overwrite the removable-storage policy.** Rejected. That would fight domain GPO and Intune.
- **Require Defender Device Control.** Rejected. The local policy works without that license.
