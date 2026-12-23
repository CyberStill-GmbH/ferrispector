# 0007. Wazuh as event transport and SIEM, with a reserved rule range

## Status

Accepted

## Date

2026-12-17

## Context

Endpoints already run a Wazuh agent. RabbitDLP needs a path to the SOC queue that does not add a second collector, and rule ids that will not collide with the rest of the B89 ruleset. The endpoint installer must not need manager credentials.

## Decision

The agent appends JSON lines to `events.jsonl`. The installer adds a marked `localfile` block to the local `ossec.conf` and does not copy rules to the manager. `dlp/integrations/wazuh/rules/rabbitdlp_rules.xml` is deployed by the manager's content pipeline. Rule ids 101110-101159 are reserved. Existing ids are not renumbered: 101110-101129 stay assigned (match, policy, scan, heartbeat, USB, coverage, storage, encryption, unreadable archives). The previous upper bound was 101139; the range was expanded because phase-2 channels exhausted that tail. 102206-102209 are assigned to the macOS pre-write channel (`detected`, `blocked`, `allowed_by_exception`, `encrypted`). Frequency rules 101114, 101116, 101118, and 101120 group repeated failures. Agent groups `dlp-windows`, `dlp-linux`, and `dlp-macos` add labels only. They do not add another log source and they do not grant response actions. Sysmon rule 101100 stays in `b89-secops` and is not part of this file.

## Consequences

If the Wazuh agent is stopped, events sit on disk until it returns, subject to rotation (10 MiB times 5). The SOC does not see a channel the agent does not log. Mail transport-rule reports go to a mailbox, not through these rules (`FR-EVT-007`). CI runs the rule file in Wazuh Manager 4.14.8 via `wazuh-logtest` and checks offline fixtures with `validate-dlp-fixtures.py`. A new event type needs a rule inside the reserved range and a fixture in the same change.

## Alternatives considered

- **POST events directly to the B89 API.** Rejected. That duplicates the agent already installed for the rest of the SOC, and it puts a second credential on the hot path.
- **Let the endpoint installer push rules over the manager API.** Rejected. The endpoint would hold manager credentials, and a partial install could change detection for the whole fleet.
- **A private rule-id range outside 101110.** Rejected. The B89 ruleset already documents this block. Moving it splits history.
