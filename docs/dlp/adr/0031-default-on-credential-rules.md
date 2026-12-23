# 0031. Default-on detection is six credential rules; other detectors stay off

## Status

Accepted

## Date

2026-12-18

## Context

[ADR 0004](0004-privacy-preserving-telemetry.md) keeps personal-data rules out of the default set. [ADR 0009](0009-validator-rules-require-ferrispector-engine.md) keeps the `dlp` validators opt-in. [ADR 0017](0017-exact-data-match.md), [ADR 0018](0018-shingle-similarity.md), and [ADR 0019](0019-ocr-optional.md) keep EDM, shingles, and OCR off, and the agents do not call them. The agents also ship other rules that are not personal data and are still off: AWS key pair, database URI, credential assignment, and the short-password rule. The policy catalog in `dlp/endpoint/policy/README.md` marks only six credential rules as default On.

## Decision

`DEFAULT_RULES` in `ferrispector.py`, and the matching Windows list, is exactly:

- `B89_CRED_PRIVATE_KEY_PEM`
- `B89_CRED_GITHUB_TOKEN`
- `B89_CRED_SLACK_TOKEN`
- `B89_CRED_GOOGLE_API_KEY`
- `B89_CRED_AZURE_STORAGE_KEY`
- `B89_CRED_OPENAI_API_KEY`

Every other YARA rule in the package stays off until a policy enables it. Newer ids travel on `extendedEnabledRuleIds` or `detectOnlyRuleIds` so an older agent ignores them and stays pending. `B89_SECRET_SHORT_PASSWORD` may alert and must not encrypt on its own. Exact SHA-256 catalog hits are a separate path ([ADR 0034](0034-exact-sha256-catalog.md)). EDM, shingle comparison, and OCR stay off and unwired. Turning a personal-data rule on remains a Privacy decision, not a package default.

## Consequences

A fresh install alerts on the six credential shapes only. Enabling AWS key id, cards, RUC, DNI, eight-digit runs, or the other optional credential rules is a policy change. The corpus and the promotion gate still score the optional rules; scoring is not the same as enabling them on an endpoint.

## Alternatives considered

- **Turn every compiled rule on.** Rejected. Personal-data rules and the broader secret rules have higher false-positive rates, and older agents reject an unknown id in `enabledRuleIds`.
- **Default the Ferrispector validators on.** Rejected on this branch. ADR 0009 keeps them opt-in. A later change may revisit that; this record describes the agents as they ship here.
- **Leave the default set undocumented because ADR 0004 already mentions personal data.** Rejected. ADR 0004 does not list the six ids, and it does not cover the optional credential rules that are also off.
