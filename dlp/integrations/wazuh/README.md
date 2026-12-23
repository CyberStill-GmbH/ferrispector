# Wazuh integration

## Rules

`rules/rabbitdlp_rules.xml` classifies RabbitDLP events (`integration = b89_ferrispector`).
Install it on the manager as a local rule file (`/var/ossec/etc/rules/`) through your managed
content pipeline; the endpoint installer never touches the manager. Rule IDs 101110-101139 are
reserved for RabbitDLP, together with 102200-102249 (101140-101199 belong to the Windows Sysmon
rules in `b89-secops`). The event-to-rule table is in
[ARCHITECTURE.md](../../../docs/dlp/ARCHITECTURE.md#event-schema).
The macOS pre-write channel adds 102206-102209 (`macos_channel_control`).

Check the rules against a real manager:

```sh
docker run -d --rm --name wazuh-test \
  -v "$PWD/dlp/integrations/wazuh/rules/rabbitdlp_rules.xml:/var/ossec/etc/rules/rabbitdlp_rules.xml:ro" \
  wazuh/wazuh-manager:4.14.8
docker exec wazuh-test /var/ossec/bin/wazuh-control start
tr -d '\r' < dlp/tests/dlp-logtest-cases.jsonl | docker exec -i wazuh-test /var/ossec/bin/wazuh-logtest > logtest.txt
python dlp/tests/check-logtest.py logtest.txt dlp/tests/dlp-logtest-expected.txt
```

## Agent groups

The manager uses one group per OS. Each tags endpoint events so alerts can be filtered by
platform. Reading `events.jsonl` stays configured locally by the RabbitDLP installer; these
groups do not add a second log source.

| Group | OS | Labels |
|---|---|---|
| `dlp-windows` | Windows | `b89_dlp=ferrispector`, `b89_dlp_platform=windows` |
| `dlp-linux` | Linux | `b89_dlp=ferrispector`, `b89_dlp_platform=linux` |
| `dlp-macos` | macOS | `b89_dlp=ferrispector`, `b89_dlp_platform=macos` |

Sources: `agent-groups/dlp-*.agent.conf`.

For new Windows installs where the RabbitDLP installer also enrolls Wazuh, request both groups,
e.g. `windows-workstations,dlp-windows`. For agents already enrolled, add the group in
**Wazuh Dashboard → Agents management → Groups**, or on the manager without replacing existing
groups:

```sh
/var/ossec/bin/agent_groups -a -i <AGENT_ID> -g dlp-linux
```

Do not use `-f`: it replaces the agent's group list. With `agent-auth`, request
comma-separated groups (`-G linux-servers,dlp-linux`). Labels identify product and platform;
they grant no permissions and trigger no response actions.
