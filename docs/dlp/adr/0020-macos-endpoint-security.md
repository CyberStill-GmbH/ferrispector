# 0020. macOS pre-write control with Endpoint Security

## Status

Proposed

## Date

2026-12-18

## Context

macOS encrypt-on-egress is not in the shipping agent: `ferrispector.py` acknowledges `MACOS_UNSUPPORTED` ([ADR 0003](0003-post-write-encrypt-on-egress.md)). [ROADMAP.md](../ROADMAP.md) phase 2 names an Endpoint Security system extension for USB and egress folders, and notes that it requires Apple's ES entitlement. This runner cannot load a signed system extension. The design therefore has to say what Endpoint Security can deny before a write, what remains unproven without the entitlement, and what happens when the hook cannot deny.

Sources: Apple Endpoint Security (`es_event_type_t`, `es_new_client`), WWDC20 session 10159, and the AUTH deadline behavior documented there.

## Decision

Use Endpoint Security AUTH events as the macOS pre-write hook. Ship the control in `dlp/endpoint/macos_prewrite.py` with default mode `audit`, plus `block` and `off`, and a tested rollback. Do not edit `ferrispector.py` in this change.

What Endpoint Security can deny before a write:

- `AUTH_OPEN` can refuse an open, including an open for write, through `es_respond_flags_result`. At open time a new destination may still be empty, so the decision cannot depend on bytes that are not yet in the file.
- `AUTH_CREATE` can refuse creation of the destination file before the writer stores content.
- `AUTH_COPYFILE` and `AUTH_CLONE` can refuse a copy or an APFS clone. Finder and `cp` on Darwin commonly take this path. The event names the existing source, so the classifier can read that source before the destination is written.
- `AUTH_RENAME` can refuse a rename onto USB or an egress folder.
- `AUTH_TRUNCATE` can refuse a truncate of a destination that already exists.

What Endpoint Security cannot do:

- AUTH events do not carry the buffer the process is about to write. Content-based deny still needs a readable source. If the process already holds the bytes and the source is outside the watch set, the first time those bytes exist on the USB volume is the write itself.
- `NOTIFY_WRITE` and `NOTIFY_CLOSE` arrive after the bytes are on the destination. They are not a deny.
- A missed AUTH deadline becomes an implicit ALLOW, and Endpoint Security then terminates the client (WWDC20). The listener must answer inside the per-message deadline.
- `es_new_client` requires `com.apple.developer.endpoint-security.client`, root, and TCC Full Disk Access. Without the entitlement the result is `ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED`. This repository does not hold that entitlement. A CI runner cannot prove a kernel deny.

When the hook cannot deny, the channel falls back to encrypt-on-egress: a classified file that already landed on USB or an egress folder is replaced so the destination no longer holds the plaintext. That fallback is post-write ([ADR 0003](0003-post-write-encrypt-on-egress.md), [ADR 0008](0008-prevention-strategy.md)). It is not phase-2 exit criterion 1.

Events use `macos_channel_control` and `prevention_result` of `detected`, `blocked`, `allowed_by_exception`, or `encrypted`. They never carry a path or content ([ADR 0004](0004-privacy-preserving-telemetry.md)). The reserved Wazuh range expands from 101110-101139 to 101110-101159 without renumbering existing ids ([ADR 0007](0007-wazuh-event-transport.md)). This channel uses 102206 `detected`, 102207 `blocked`, 102208 `allowed_by_exception`, and 102209 `encrypted`.

## Consequences

A synthetic AUTH_COPYFILE or AUTH_CREATE in the unit simulator can be denied so the destination holds no bytes. That is not evidence that a signed system extension denied Finder on a managed Mac. Until Apple grants the entitlement, Developer ID signs the client, and a field test copies a credential file with Finder, the honest status is: control implemented, live deny unproven, encrypt-on-egress is the fallback. Console switching of audit/block/off still lives in `b89-secops`. The shipping Unix agent still reports `MACOS_UNSUPPORTED` for its own encrypt-on-egress flag.

## Alternatives considered

- **Keep reporting only `MACOS_UNSUPPORTED`.** Rejected. Phase 2 asks for a pre-write hook, audit first, with rollback.
- **FSEvents or a 30-second poll as the deny path.** Rejected as prevention. Those APIs see the file after it exists. They remain the fallback observer when ES is absent.
- **A kernel extension.** Rejected. Apple replaced kexts with Endpoint Security for this class of product.
- **Claim a deny from the AUTH simulator alone.** Rejected. The simulator proves the decision and the redacted event. It does not prove `es_new_client` on a Mac.
