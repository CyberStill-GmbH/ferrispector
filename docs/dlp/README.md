# RabbitDLP documentation

RabbitDLP is the endpoint DLP product in this repository. The engine is Ferrispector, a YARA-X 1.24.0 fork (`1.24.0-b89.1`). The control plane is the separate `b89-secops` repository and is not documented as source code here.

| Document | What it is for | Audience |
|---|---|---|
| [STATUS.md](STATUS.md) | Pilot verdict, channel matrix, what is proven, production gaps | Anyone deciding whether to deploy |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Current and target shape, policy fields, event table | Engineers changing the agent or the contracts |
| [architecture/C4.md](architecture/C4.md) | C4 context, containers, Windows agent, release pipeline, deployment, phase 2-4 target | Reviewers who need a map before the narrative |
| [requirements/FUNCTIONAL.md](requirements/FUNCTIONAL.md) | Functional requirements with ids, MoSCoW, status, and the test that shows each one | Engineering and audit |
| [requirements/NON-FUNCTIONAL.md](requirements/NON-FUNCTIONAL.md) | Measurable non-functional requirements and the control mapping | Security, privacy, and audit |
| [security/THREAT-MODEL.md](security/THREAT-MODEL.md) | STRIDE model, trust boundaries, residual risk | Security review |
| [adr/README.md](adr/README.md) | Architecture decision records | Anyone asking why a design is the way it is |
| [ROADMAP.md](ROADMAP.md) | Phases 0-5 and exit criteria | Planning |
| [RELEASING.md](RELEASING.md) | Tags, GitHub Releases, checksums, signing hook | Release operator |
| [MIGRATION.md](MIGRATION.md) | What moved out of `b89-secops` and the cut-over that is still open | Platform owner |
| [DLP-MODULE.md](DLP-MODULE.md) | `dlp` module and `yr scan --scan-archives` | Rule authors |
| [../../dlp/README.md](../../dlp/README.md) | Directory map and how to run the tests | Endpoint developer |
| [../../dlp/endpoint/README.md](../../dlp/endpoint/README.md) | Install, update, encrypt, quarantine, uninstall | Operator and endpoint developer |

Requirements and ADRs are checked by `dlp/tests/test_docs.py`. A row marked `Partial` has to cite a file that exists in this repository. A row marked `Implemented` has to cite an existing test: a file under `dlp/tests/`, a file whose name starts with `test`, or a Rust file that contains `#[test]`. `Planned` rows may use `-`.
