# Mail: credentials sent outside the organization

`set-exchange-dlp-rules.ps1` creates four Exchange Online transport rules that inspect the
subject, body and attachments of mail to external recipients. They use text patterns, not
Purview DLP, so they need no additional license.

| License | RabbitDLP on endpoints | These mail rules |
|---|---|---|
| Business Standard | Yes | Yes |
| Business Premium | Yes | Yes |
| E3 | Yes | Yes |
| E5 | Yes | Yes; can coexist with Purview DLP |

## Usage

1. Install `ExchangeOnlineManagement` and run `Connect-ExchangeOnline` with an account that
   manages transport rules.
2. Dry run: `./set-exchange-dlp-rules.ps1 -Mode Audit -IncidentMailbox <soc mailbox> -WhatIf`.
3. Audit: the same command without `-WhatIf`. Mail is delivered and the SOC receives a report.
4. After one or two weeks without false positives, switch to `-Mode Block`. Only recognizable
   credentials are rejected; short passwords always stay in audit.

`-Mode Status` lists the rules and `-Mode Remove` deletes them. Rules with other names are
never touched.

## Limits

- Reports arrive by mail to the given mailbox; they do not create an alert in the SOC queue
  (planned: message trace ingestion, see [ROADMAP.md](../../../docs/dlp/ROADMAP.md)).
- Reports do not include the credential or the original message.
- Exchange inspects only the beginning of text extracted from a large attachment. Password-
  protected files cannot be read.
- Personal webmail in the browser is not covered.

`test-exchange-dlp-rules.ps1` tests the script offline with simulated cmdlets. It has not been
validated in a real tenant.
