# 0041. Mail control is Exchange transport rules, audit first, without Purview

## Status

Accepted

## Date

2026-12-18

## Context

Endpoint agents do not see an Outlook send. Exchange Online can inspect mail to external recipients with transport rules. Those rules work without a Purview license ([ADR 0030](0030-native-blocks-instead-of-purview.md)). Reports currently go to a mailbox, not the SOC queue ([FR-EVT-007](../requirements/FUNCTIONAL.md)).

## Decision

`dlp/integrations/m365-exchange/set-exchange-dlp-rules.ps1` creates, audits, blocks, lists, and removes only its own transport rules. The rules match credential patterns in subject, body, and attachments for mail to external recipients. The first deployment mode is audit: mail is delivered and the SOC mailbox receives a report. Block is a later switch, after the audit window. Short passwords stay in audit. The script does not create Purview DLP policies. Reports do not include the credential or the original message.

## Consequences

A tenant on Business Standard can run the mail rules. The SOC queue does not see those detections until message-trace ingestion exists. The offline test uses simulated cmdlets; a real tenant run is still a field test.

## Alternatives considered

- **Require Purview DLP for mail.** Rejected. Transport rules already cover credential patterns without that add-on.
- **Start in block mode.** Rejected. The roadmap requires audit first so false positives are visible before mail is rejected.
