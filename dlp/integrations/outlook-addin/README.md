# Outlook add-in: OnMessageSend

This add-in is the Phase 2 Outlook channel. It runs in Outlook on the web, new Outlook, and
classic Outlook on Microsoft 365. It does not need Purview.

On send, Outlook raises `OnMessageSend`. The add-in reads the subject, body, and attachment
bytes and posts them to the classification API in [`../../classify/`](../../classify/README.md).
That service scans with `yr` and the starter credential policy. The add-in then allows or
blocks the send from the decision the API returns.

Ship mode is **audit**: a synthetic credential is delivered and a `detected` event is written.
`block` denies the send. `off` skips the check. Switch mode with
`PUT /v1/outlook/policy`. Rolling back from `block` to `audit` or `off` is tested in the
harness.

Events distinguish `detected`, `blocked`, `allowed_by_exception`, and `encrypted`. They never
include a path, file name, subject, recipient, or body.

## What a tenant still has to do

The files here are the add-in and the decision path. A real Microsoft 365 tenant still needs:

- HTTPS hosting of `manifest.xml`, `launchevent.js`, and `taskpane.html` (Outlook rejects plain HTTP)
- Centralized deployment of the manifest to a pilot group
- The classification API reachable from those clients
- Admin consent for `ReadWriteItem`
- A send from Outlook on the web, new Outlook, and classic Outlook

Until that tenant run exists, `dlp/tests/test_outlook_onmessagesend.py` is the evidence: it
loads the add-in handler, drives a mailbox double, and checks audit, block, off, rollback,
exceptions, and that a blocked body never lands in the destination.

```sh
cargo build --locked --release --bin yr
RABBITDLP_FORK_YR=target/release/yr python3 -m unittest dlp.tests.test_outlook_onmessagesend -v
```
