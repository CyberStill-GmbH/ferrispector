# 0040. Interim browser control is a site block, not content inspection

## Status

Accepted

## Date

2026-12-18

## Context

A browser upload never writes a destination file the agent can encrypt. Purview is not the path ([ADR 0030](0030-native-blocks-instead-of-purview.md)). This branch ships `dlp/integrations/windows-egress-channels/set-browser-egress-block.ps1`, which writes site lists for Edge, Chrome, Brave, and Firefox. A content-inspecting extension is phase-2 work and is not on this branch ([FR-CHN-012](../requirements/FUNCTIONAL.md)).

## Decision

Until a content channel ships, the browser control on this branch is a site block. The script shows status by default. Apply writes only the policies it owns. Remove deletes only those values. The default site list is WhatsApp Web, Telegram Web, WeTransfer, Dropbox, Mega, and Google Drive. The script does not read upload bytes and does not emit a Wazuh content event. Desktop messaging apps are out of scope for this script.

## Consequences

A blocked site cannot be used for upload or for ordinary browsing. A site that is not on the list is not covered. A local administrator can remove the policies. Content-based allow or deny needs a later extension.

## Alternatives considered

- **Wait for a browser extension before any browser control.** Rejected. The site-block script already ships and needs no content classifier.
- **Inspect uploads with a proxy on every endpoint.** Rejected for this branch. TLS interception is a different deployment, and it is not in `dlp/`.
