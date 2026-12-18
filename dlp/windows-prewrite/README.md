# Windows pre-write channel (minifilter design)

Phase 2 channel for USB and egress folders on Windows. Decision record:
[ADR 0016](../../docs/dlp/adr/0016-windows-minifilter-prewrite.md).

This directory ships the **driver design**, the **userspace policy bridge**, and a
**simulator** used by tests. It does **not** ship a loadable production driver.

## What cannot be loaded without attestation signing

`driver/rabbitdlp_minifilter.sys` is not built here. Even a locally compiled `.sys`
**cannot be loaded** on a default Windows 10/11 production host until Microsoft
attestation-signs (or WHCP-signs) the package:

- Hardware Dev Center / Partner Center submission
- EV code-signing certificate on that account
- Microsoft signature on the `.sys` / `.cat`

Also not a fleet path:

- An unsigned driver
- A test-signed driver (`bcdedit /set testsigning on`)
- An attestation-signed driver published to Windows Update for retail audiences

Until that signature exists, `python dlp/windows-prewrite/windows_prewrite.py probe`
reports `ATTESTATION_SIGNING_REQUIRED` and `driver_loadable: false`. Encrypt-on-egress
remains the fallback.

## What the minifilter would deny before a write

When a signed driver is loaded, `IRP_MJ_WRITE` pre-operation can see the write buffer
and complete the IRP with `STATUS_ACCESS_DENIED` so those bytes never land.
`IRP_MJ_CREATE` does not yet have the new content. Paging I/O and mapped writes are
out of scope for this design. Details are in the ADR and in `driver/`.

## Userspace bridge

`windows_prewrite.py` is independent of `ferrispector.ps1` (that file is owned by
another change). Default mode is **audit**. Modes: `audit`, `block`, `off`.
Rollback restores the previous mode and stops intercepting writes.

```sh
python dlp/windows-prewrite/windows_prewrite.py probe
python dlp/windows-prewrite/windows_prewrite.py decide --mode block --classified
python -m unittest dlp.tests.test_windows_prewrite -v
```

Events use `event_type=windows_prewrite` and `prevention_result` of `detected`,
`blocked`, `allowed_by_exception`, or `encrypted`. They never carry a path, a file
name, or content. Wazuh rules: 101135-101139.

## Tests

Tests drive the simulator and the policy bridge. They do not install a driver and
they do not require attestation signing. A deny in the simulator is not evidence
that a production Windows host blocked a USB copy.
