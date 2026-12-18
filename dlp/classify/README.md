# Classification API

Channel hooks that cannot run `yr` call this service. The Outlook add-in posts the message
to `POST /v1/outlook/on-message-send`. The service scans each part with the same `yr` binary
and `dlp/endpoint/policy/starter-credentials.yar` the endpoint agent uses, then returns
whether the send is allowed.

Default mode is `audit`: a match is recorded and the send proceeds. `block` denies the send.
`off` skips classification. `PUT /v1/outlook/policy` switches the mode. Writing `audit` or
`off` after `block` is the rollback.

Events are JSON lines with `event_type` `channel_decision` and `outcome` one of `detected`,
`blocked`, `allowed_by_exception`, or `encrypted`. They carry host, rule id, content SHA-256,
size, mode, and time. They do not carry a path, a file name, a subject, a recipient, or body
text.

The B89 console that will publish this policy lives in `b89-secops` and is not wired here.
Until that lands, operators switch mode on this service.

```sh
# Build yr from this repository, then:
python3 dlp/classify/rabbitdlp_classify.py --yr target/release/yr --port 8787
curl -s http://127.0.0.1:8787/v1/outlook/policy
curl -s -X PUT http://127.0.0.1:8787/v1/outlook/policy \
  -H 'Content-Type: application/json' -d '{"mode":"block"}'
```
