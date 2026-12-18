# 0009. Validator rules require the Ferrispector engine

## Status

Accepted

## Date

2026-12-17

## Context

Ferrispector adds a `dlp` YARA module (`dlp.luhn`, `dlp.ruc_valid`, `dlp.aws_key_id`,
`dlp.printable_ratio`) so identifier rules can reject matches that only look right.
Upstream YARA-X 1.24.0 does not ship that module: a rule file that contains
`import "dlp"` fails to compile, and the whole compile fails with it.

RabbitDLP packages are still buildable with the upstream `yr` (local builders, and any
package produced without `RABBITDLP_ENGINE_DIR`). The release workflow always uses the
fork-built engine (`Ferrispector CLI 1.24.0-b89.1`). Agents already in the field reject a
policy sync when `enabledRuleIds` contains an id they do not know, and they accept newer
opt-in ids only through `extendedEnabledRuleIds`. Personal and financial detectors stay off
until Privacy accepts them.

## Decision

Rules that import `"dlp"` live in `dlp/endpoint/policy/validated-identifiers.yar`, separate
from `starter-credentials.yar`.

- The package builder compiles that file together with the starter policy only when the
  package engine is Ferrispector CLI. Packages built with upstream YARA-X compile the
  starter file alone.
- `manifest.json` (schema `b89.rabbitdlp.package-manifest/1`) gains two optional fields:
  `policySources` (file name and SHA-256 of each source that was compiled, starter first)
  and `compiledRuleIds` (sorted YARA rule identifiers in the compiled rules). Installers
  accept manifests that omit both fields. When either field is present, both are required
  and must agree with the engine: Ferrispector packages include the validated source and
  its rule ids; upstream packages include neither.
- The new rules are opt-in. They are not in the agents' default-on list. Card numbers and
  Peru RUC follow the existing PII privacy metadata and stay off. Agents accept the ids on
  `extendedEnabledRuleIds`. An id that is enabled but absent from `compiledRuleIds` does
  not fail the sync: the agent leaves it out of the applied set and reports it as
  unavailable on the policy acknowledgement, the same way an optional rule that the agent
  did not apply stays unconfirmed for the control plane.
- `policySourceSha256` remains the SHA-256 of `starter-credentials.yar`.

## Consequences

- A release built with the fork engine detects Luhn-valid payment cards, check-digit-valid
  Peru RUC and shape-valid AWS access key IDs once the control plane enables those ids.
  That is [FR-DET-010](../requirements/FUNCTIONAL.md).
- A package built with upstream YARA-X still installs and scans the starter policy. Enabling
  a validator rule on that endpoint does not break policy sync; the rule stays inactive and
  the acknowledgement says it is unavailable.
- Agents that predate this change reject an unknown id inside `extendedEnabledRuleIds`. The
  control plane must not send the new ids to those agents.
- The detection corpus evaluates the new rules when the engine version is the fork. The
  SOC-accepted matrix is not rewritten by this change.
- This is ADR 0009. ADR 0010 stays reserved for another change.

## Alternatives considered

- **Add `import "dlp"` to `starter-credentials.yar`.** One policy file, but every upstream
  build and every package that still pins YARA-X CLI 1.24.0 stops compiling. Rejected.
- **Publish two complete products** (upstream package and fork package) and let the control
  plane pick. Doubles the release, the installer catalog and the update channel for three
  rules. Rejected.
- **Keep the rules unshipped until the upstream engine is dropped.** The validators exist
  to cut false positives now, and the release workflow already ships the fork. Rejected.
