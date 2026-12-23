# Moving RabbitDLP from b89-secops

The endpoint side of RabbitDLP was developed inside `b89-secops`. This branch copies it here so
the engine, the agent and its packaging release together. The snapshot was taken on
2026-12-17 from `b89-secops` commit `94ca3656` **including that day's uncommitted working
tree** (encrypt-on-egress, Linux USB encryption, rules 101126-101129, group policy work).

## What moved

| b89-secops path | Ferrispector path | Changes |
|---|---|---|
| `infra/wazuh/endpoint/ferrispector/` (except `protect/`) | `dlp/endpoint/` | English READMEs; builder can package the fork engine; contract accepts it |
| `infra/wazuh/endpoint/ferrispector/protect/` | `dlp/protect/` | none (excluded from the Cargo workspace, own `Cargo.lock`) |
| `infra/wazuh/endpoint/tests/` (DLP files only) | `dlp/tests/` | paths; corpus runner reads the API rule list only if `B89_SECOPS_ROOT` is set |
| DLP part of `infra/wazuh/endpoint/rules/b89_endpoint_rules.xml` (101110-101129) | `dlp/integrations/wazuh/rules/rabbitdlp_rules.xml` | Sysmon rule 101100 left out |
| `infra/wazuh/endpoint/agent-groups/`, `DLP-WAZUH-GROUPS.md` | `dlp/integrations/wazuh/` | English README |
| `infra/m365/exchange-dlp/` | `dlp/integrations/m365-exchange/` | English README |
| `infra/windows/egress-channels/` | `dlp/integrations/windows-egress-channels/` | English README |
| `detections/tools/b89_detections.py check-logtest` | `dlp/tests/check-logtest.py` | standalone, without catalog refinements |

## What stays in b89-secops

- Control plane: `apps/api/src/soc/dlp-*.ts`, `apps/api/src/runtime/dlp-policy-store.ts`.
- Persistence: `platform/database` (DLP tables and migrations).
- Console: `wazuh/dashboard/plugins/b89_ops` DLP views.
- B89 detection catalog metadata (`detections/dlp/*`), prioritization and SOC queue.
- Sysmon rule 101100 in `b89_endpoint_rules.xml`.
- Product documentation in Spanish (`docs/31-33`, `docs/rabbit-dlp/`, runbook).

## Contracts shared by both repositories

| Contract | Defined in | Consumed by |
|---|---|---|
| Package manifest `b89.rabbitdlp.package-manifest/1` | `dlp/endpoint/package_contract.py` | installers, API package catalog |
| Release manifest `b89.rabbitdlp.release-manifest/1` | `dlp/endpoint/build-release-packages.py` | API `GET /api/dlp/packages` |
| Agent policy API (enroll, policy, ack, heartbeat, update catalog) | `b89-secops` API | `dlp/endpoint/ferrispector.{ps1,py}` |
| Default rule list | API `DLP_RULE_IDS`, agents' `DEFAULT_RULES` | checked by `run-dlp-corpus.py` with `B89_SECOPS_ROOT` |
| Event schema and rule IDs 101110-101139, 102200-102249 | agents + `rabbitdlp_rules.xml` | Wazuh, B89 ingestion |

A change to any of these needs a pull request in both repositories, merged in the order:
producer first, consumer second, with the consumer accepting both versions during the
transition.

## Cut-over steps

1. Merge `rabbitdlp/consolidate` and let `rabbitdlp.yaml` pass on `main`.
2. Tag `rabbitdlp-v1.3.0`, review and publish the draft release.
3. In `b89-secops`, replace the `rabbitdlp-protect` and package-building stages of
   `apps/api/Dockerfile` with a stage that downloads the pinned release assets, runs
   `sha256sum -c SHA256SUMS` and `gh attestation verify`, and copies them to
   `/rabbitdlp-packages`. Keep `RABBITDLP_REQUIRE_INSTALLERS=1` semantics: fail if any of the
   six installers is missing.
4. Point `b89-secops` `.github/workflows/wazuh-endpoint-detection.yml` at this repository's CI
   (or drop its DLP jobs), and keep the Sysmon job.
5. Replace `infra/wazuh/endpoint/ferrispector/` in `b89-secops` with a README that links here.
   Until this step, **the copy here is canonical for endpoint code**; do not change the
   `b89-secops` copy.
6. Decide where the Wazuh DLP rules are deployed from. Recommended: the B89 Wazuh content
   pipeline fetches `rabbitdlp_rules.xml` from the pinned release tag.
