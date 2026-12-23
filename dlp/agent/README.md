# rabbitdlp-agent

Skeleton of the unified Rust agent proposed in
[ADR 0011](../../docs/dlp/adr/0011-unified-rust-agent.md). It loads a policy,
scans one file with the Ferrispector library in this repository, and writes
privacy-preserving JSON events. The PowerShell and Python agents remain the
supported implementation.

Personal-data rules stay off unless the policy lists them. Events carry
`integration`, host, rule id, SHA-256, extension, size, time and policy hash.
They do not carry a path, a file name, or file content
([ADR 0004](../../docs/dlp/adr/0004-privacy-preserving-telemetry.md)).

## Test

```sh
cargo test --locked --manifest-path dlp/agent/Cargo.toml
```

## Scan one file

```sh
cargo run --locked --manifest-path dlp/agent/Cargo.toml -- scan \
  --policy policy.json \
  --rules dlp/endpoint/policy/starter-credentials.yar \
  --file ./sample.txt
```

`policy.json` uses the same field names as the control-plane document:
`policyVersion`, `enabledRuleIds`, `extendedEnabledRuleIds`,
`detectOnlyRuleIds`, `fingerprintsSha256`. Omitting `enabledRuleIds` applies
the six default credential rules.
