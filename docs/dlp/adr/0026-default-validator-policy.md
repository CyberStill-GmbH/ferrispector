# 0026. Default validator policy

## Status

Accepted

## Date

2026-12-18

## Context

Phase 3 of the [roadmap](../ROADMAP.md) asks for a default policy that uses the
Ferrispector `dlp` validators (`dlp.luhn`, `dlp.ruc_valid`, `dlp.aws_key_id`) to
cut false positives. [ADR 0009](0009-validator-rules-require-ferrispector-engine.md)
already compiles those calls from `validated-identifiers.yar` into Ferrispector
CLI packages. Upstream YARA-X still cannot compile `import "dlp"`.

A regular expression alone alerts on values that only look like an identifier:
a 16-digit folio that fails Luhn, an 11-digit RUC-shaped code with the wrong
check digit, or `AKIA` followed by `0`, `1`, `8` or `9`. Personal-data detectors
stay off until Privacy accepts their false-positive rate
([ADR 0004](0004-privacy-preserving-telemetry.md)). This record does not claim
that sign-off.

The six credential rules in the agents' default-on list stay as they are. This
change does not edit the endpoint agents.

## Decision

Ferrispector CLI packages treat `validated-identifiers.yar` as the default
validator policy, compiled together with `starter-credentials.yar`.

- `B89_PII_PAYMENT_CARD_LUHN` accepts a candidate only when `dlp.luhn` confirms
  the checksum.
- `B89_PII_PERU_RUC_VALID` accepts a candidate only when `dlp.ruc_valid`
  confirms prefix and check digit.
- `B89_CRED_AWS_ACCESS_KEY_ID` accepts a candidate only when `dlp.aws_key_id`
  confirms prefix and base32 shape, and `dlp.printable_ratio` rejects binary
  noise.

Card and RUC rules keep `privacy = "opt-in"` and stay out of the default-on
list. The AWS key-id rule stays on `extendedEnabledRuleIds`. Upstream packages
still compile the starter file alone. Existing Wazuh ids already classify these
matches: high-severity credentials, including the AWS key id, go to 101111;
personal-data matches go to 101110. No new Wazuh id is added.

The detection corpus gains a positive and a hard negative for each validator,
including the near-miss values that a regex-only rule previously alerted on.
The promotion gate must show no regression against the accepted matrix. Privacy
thresholds for personal-data detectors remain unsigned.

## Consequences

A Ferrispector package can reject Luhn-invalid cards, RUC values with a bad
check digit, and AWS-shaped strings outside base32, once a policy enables those
ids. Enabling a personal-data validator remains a Privacy decision. An upstream
package still installs and scans the starter policy.

The agents' local default-on list remains the six starter credential rules.
Turning the AWS validator on by default would require a later agent change.
Until then the control plane enables it through `extendedEnabledRuleIds`.

## Alternatives considered

- **Add `import "dlp"` to `starter-credentials.yar`.** Rejected. Upstream
  packages and any `yr` pinned to YARA-X CLI 1.24.0 would stop compiling, which
  ADR 0009 already rejected.
- **Turn card and RUC validators on by default.** Rejected. They are personal
  or financial data, and Privacy has not signed off thresholds.
- **Leave the validator rules as undocumented opt-in extras.** Rejected. Phase 3
  asks the default Ferrispector policy to use the validators so regex-only
  false positives stay out of the corpus matrix.
