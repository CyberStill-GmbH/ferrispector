# 0025. Optional coverage for unmanaged paths with ICAP and a Postfix milter

## Status

Proposed

## Date

2026-12-18

## Context

[ROADMAP.md](../ROADMAP.md) phase 5 asks for optional coverage of hosts that do not run the endpoint agent: an ICAP service in the Squid + c-icap shape for web uploads, and a Postfix milter for organizations that are not on Exchange Online. [FR-INT-007](../requirements/FUNCTIONAL.md) requires both adapters to classify with the same library as the agent. On this branch the shipping classifier is still `yr scan` of `starter-credentials.yar`; the shared Rust library in [ADR 0011](0011-unified-rust-agent.md) is not merged. Events must follow [ADR 0004](0004-privacy-preserving-telemetry.md): no paths and no content. New controls ship in audit mode, with block, off, and rollback.

A production claim would need a managed Squid or Postfix host, a Wazuh agent reading the adapter log, and a synthetic transfer denied on that host. This change does not provide that evidence.

## Decision

Ship two optional adapters under `dlp/integrations/unmanaged/`:

- `icap_service.py` speaks ICAP REQMOD, the method Squid uses toward c-icap for uploads. It extracts the encapsulated HTTP body and asks `classifier.py` for a verdict.
- `postfix_milter.py` speaks the milter protocol Postfix uses (`smtpd_milters`). At end-of-message it asks the same classifier.

`classifier.py` calls `yr scan` with `starter-credentials.yar` when that engine is on the host, and otherwise applies the six default-on credential rules from that policy. Both adapters call this module. They do not embed a second rule set.

Default mode is `audit` per channel. `block` denies the ICAP upload with an encapsulated HTTP 403, or rejects the milter message. `off` skips classification. Rollback restores the previous mode of that channel, or `audit` when none was stored.

Events use `event_type` `unmanaged_path` and `disposition` `detected` or `blocked`. They carry host, channel, rule id, SHA-256, size, mode, and time. They do not carry a path, file name, URL, sender, recipient, subject, or content. Wazuh ids are 102222 (ICAP detected), 102223 (ICAP blocked), 102224 (milter detected), and 102225 (milter blocked). No other ids are used.

Tests drive local simulators on `127.0.0.1`. They do not start Squid, c-icap, or Postfix, and they are not evidence of a production deployment.

## Consequences

A device without the agent is covered only when its traffic already passes through the organization's proxy or mail relay. HTTPS uploads stay opaque unless the proxy terminates TLS. The adapters do not extract Office or PDF text, do not apply fingerprints, and do not enable personal-data rules. Until `yr` is installed beside the adapter, classification uses the default credential patterns rather than the compiled engine. Console mode switches remain in `b89-secops`. [ADR 0007](0007-wazuh-event-transport.md) is unchanged; these ids sit in the range later channel work reserved.

## Alternatives considered

- **Wait for the shared Rust classifier library.** Rejected for this phase. Phase 5 can call the same `yr` invocation and starter policy the Unix agent already uses.
- **Terminate TLS and parse every upload inside Squid with an eCAP module.** Rejected as the first step. ICAP REQMOD is the shape the roadmap named, and a local simulator can prove deny without a Squid package.
- **Reuse Exchange transport rules for Postfix.** Rejected. Those rules run in Microsoft 365, not on a Postfix queue.
- **Default to block.** Rejected. Every new control starts in audit, with a tested rollback.
