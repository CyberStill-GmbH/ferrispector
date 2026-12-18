# 0016. Windows pre-write control with a file-system minifilter

## Status

Proposed

## Date

2026-12-18

## Context

Encrypt-on-egress ([ADR 0003](0003-post-write-encrypt-on-egress.md)) replaces a sensitive file after the USB drive or the egress folder already holds the plaintext. [ROADMAP.md](../ROADMAP.md) phase 2 names a file-system minifilter for that Windows channel and records that the driver needs attestation signing. [ADR 0008](0008-prevention-strategy.md) still prefers Purview Endpoint DLP where the tenant is licensed. This change is the native path when that license is absent. Attestation signing is not available for this work: there is no Hardware Dev Center submission and no EV certificate in hand. The endpoint agents `ferrispector.ps1` and `ferrispector.py` are owned by another change and are not the place for this hook.

A Windows minifilter is not the same interface as Linux fanotify ([ADR 0013](0013-linux-fanotify-and-usbguard.md)). In `IRP_MJ_WRITE` pre-operation the filter can read `WriteBuffer` or the MDL before the file system stores the bytes ([accessing user buffers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/accessing-user-buffers-in-a-preoperation-callback-routine), [FLT_PARAMETERS for IRP_MJ_WRITE](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/flt-parameters-for-irp-mj-write)). Completing that IRP with `STATUS_ACCESS_DENIED` keeps those bytes off the destination.

## Decision

Ship the minifilter **design**, a userspace policy bridge, audit/block/off, rollback, and tests that drive a simulator. Do not claim a production deny on a real Windows host.

What the minifilter denies before a write, once a Microsoft-signed driver is loaded:

- `IRP_MJ_WRITE` pre-operation on a removable volume or a configured egress root. The bridge classifies a capped prefix of the buffer (never a path in the event). In `block`, a classified write is completed with `STATUS_ACCESS_DENIED` and the destination does not receive those bytes.
- `IRP_MJ_SET_INFORMATION` rename onto USB or an egress root when the source is already classified.
- `IRP_MJ_CREATE` with write access may be refused, but CREATE does not yet hold the new content. This design lets CREATE proceed and decides on WRITE, so an empty destination name may remain. That empty name is not the classified payload.

What this design does not deny:

- Paging I/O (`IRP_PAGING_IO`) and memory-mapped writes that the cache manager flushes later.
- A copy whose classified bytes sit only in a later chunk after an unclassified prefix already landed. The deny stops further bytes; encrypt-on-egress is the cleanup for anything that landed.
- SMB server-side writes. The client filter does not see the server's disk.
- Any of the above on a host that cannot load the driver.

Signing gap. The following cannot be loaded on a default Windows 10/11 production host (Secure Boot, HVCI):

- `rabbitdlp_minifilter.sys` without a Microsoft attestation signature or a WHCP signature.
- An unsigned driver, or a driver signed only with the organization's Authenticode certificate.
- A test-signed driver, except on a lab host with test signing enabled. That is not a fleet control.

Attestation signing requires Partner Center, an EV certificate, and a Microsoft signature on the package ([attestation signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation)). Attestation-signed drivers are not published to Windows Update for retail audiences. This repository does not perform that submission. `windows_prewrite.py probe` reports `ATTESTATION_SIGNING_REQUIRED` and `driver_loadable: false`.

Fallback. If the driver is not loaded, the port times out, the mode is `audit`, or the write path cannot be denied, classified files that reach USB or an egress folder stay on the encrypt-on-egress path ([ADR 0003](0003-post-write-encrypt-on-egress.md)) when a recipient is configured. Default mode is `audit`. Modes `audit`, `block`, and `off` live in the bridge config so a later console field can switch them without editing the shipping agents. Rollback restores the previous mode and stops intercepting. Events use `prevention_result` `detected`, `blocked`, `allowed_by_exception`, or `encrypted`, and they never carry a path or content ([ADR 0004](0004-privacy-preserving-telemetry.md)). Wazuh ids 101135-101139 are used; 101130-101133 stay reserved for other open changes.

## Consequences

Phase 2 exit criterion "the destination holds no bytes" is shown here only against the simulator. It is not shown on physical USB or a signed driver. Until attestation signing exists, a fleet install must keep encrypt-on-egress and must not load this `.sys`. A hung or missing bridge fail-opens so Explorer does not freeze; that window is the same residual as a dead fanotify permission listener. The INF altitude `265010` is a Content Screener placeholder and still needs a Microsoft allocation. Wiring the bridge into the PowerShell agent, the installer, and the console is later work.

## Alternatives considered

- **Wait for attestation signing before writing any design.** Rejected. The policy bridge, event contract, modes, and rollback can be tested now. The signing gap stays explicit.
- **Load a test-signed driver in CI.** Rejected. CI is not a Secure Boot fleet host, and test signing would over-claim the exit criterion.
- **Deny every write to USB (device block) without reading the buffer.** Rejected as the content control. Removable-storage policy already exists for a blanket USB block. This channel is content-based.
- **Inspect only after close, as today.** Kept as the fallback, not as the phase-2 goal.
- **Reuse Wazuh ids 101130-101133.** Rejected. Those ids are already claimed by other open changes.
