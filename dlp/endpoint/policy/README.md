# RabbitDLP endpoint policy

`starter-credentials.yar` is the versioned YARA-X policy shipped in every package (compiled to
`dlp-rules.yarc`). `validated-identifiers.yar` is compiled into that same file only when the
package engine is Ferrispector CLI; upstream YARA-X cannot compile `import "dlp"`. The package
manifest records `policySources` and `compiledRuleIds` so an agent can see which file was
included. Status: `pilot`. Rules compile and are covered by a synthetic corpus, but
each must be approved by Data Security before it is enabled on endpoints. No real data is used
in tests.

## Rule catalog

| ID | YARA-X rule | Severity | Detects | Default |
|---|---|---|---|---|
| B89-DLP-CRED-001 | `B89_CRED_PRIVATE_KEY_PEM` | High | PEM private key | On |
| B89-DLP-CRED-002 | `B89_CRED_GITHUB_TOKEN` | High | Recognizable GitHub token | On |
| B89-DLP-CRED-003 | `B89_CRED_SLACK_TOKEN` | High | Recognizable Slack token | On |
| B89-DLP-CRED-004 | `B89_CRED_GOOGLE_API_KEY` | High | Google API key | On |
| B89-DLP-CRED-005 | `B89_CRED_AZURE_STORAGE_KEY` | High | Azure Storage `AccountKey` | On |
| B89-DLP-CRED-006 | `B89_CRED_OPENAI_API_KEY` | High | OpenAI API key | On |
| B89-DLP-CRED-007 | `B89_CRED_AWS_ACCESS_KEY_PAIR` | High | AWS key ID and secret in the same file | Off |
| B89-DLP-CRED-008 | `B89_SECRET_DATABASE_CONNECTION` | High | PostgreSQL, MySQL or MongoDB URI with user and password | Off |
| B89-DLP-CRED-009 | `B89_SECRET_CREDENTIAL_ASSIGNMENT` | Medium | Long value next to a secret field name | Off |
| B89-DLP-CRED-010 | `B89_SECRET_SHORT_PASSWORD` | Medium | 6-11 characters next to "contraseña", "clave" or "password". Alert only, never triggers encryption | Off |
| B89-DLP-PII-001 | `B89_PII_PERU_DNI_CONTEXTUAL` | Medium | Eight digits near a DNI label | Off |
| B89-DLP-PII-002 | `B89_PII_PERU_RUC_CONTEXTUAL` | Medium | Eleven digits near a RUC label | Off |
| B89-DLP-PII-003 | `B89_PII_EIGHT_DIGITS` | Medium | Exactly eight ASCII digits, with or without a label | Off |
| B89-DLP-PII-004 | `B89_PII_PAYMENT_CARD_LUHN` | Medium | Payment card number (13–19 digits) that passes Luhn | Off |
| B89-DLP-PII-005 | `B89_PII_PERU_RUC_VALID` | Medium | Peru RUC with prefix 10/15/17/20 and a valid check digit | Off |
| B89-DLP-CRED-011 | `B89_CRED_AWS_ACCESS_KEY_ID` | High | AWS access key ID (known prefix and base32) | Off |
| B89-DLP-FP-001 | `B89_DLP_EXACT_FILE_FINGERPRINT` | High | Exact SHA-256 in the corporate catalog | Always available |
| B89-DLP-FP-002 | `B89_DLP_TEXT_FINGERPRINT` | High | `text-v1` digest of a PDF or DOCX in `fingerprints-text-v1.txt` | Only when that catalog is non-empty. Not quarantined. On an egress channel it is a reason to encrypt |

High severity means a credential-shaped value was found; it does not prove the credential is
live, belongs to the organization or leaked. The analyst validates context and rotates or
revokes through the provider. Personal-data rules (DNI, RUC, eight digits, payment cards)
require Privacy approval; the eight-digit rule also matches dates and codes. Card numbers and
validated RUC are personal or financial data and stay off until Privacy accepts them.

Rules see the bytes visible to YARA-X. The encryption helper additionally extracts text from
Word, Excel, PowerPoint, ZIP and text PDFs. Scanned PDFs and images have no text and are not
analyzed.

The engine in this repository also provides the `dlp` module (`dlp.luhn`, `dlp.ruc_valid`,
`dlp.aws_key_id`, `dlp.printable_ratio`) to validate matches and reduce false positives; see
[docs/dlp/DLP-MODULE.md](../../../docs/dlp/DLP-MODULE.md). Those calls live in
`validated-identifiers.yar`. A Ferrispector CLI package compiles them; an upstream YARA-X
package does not, and its manifest lists only `starter-credentials.yar`. The three rules are
opt-in: the console enables them through `extendedEnabledRuleIds` (not the default-on list).
On a package that did not compile them, the agent accepts the id, does not scan for it, and
reports it in `unavailableRuleIds` on the policy acknowledgement. Decision:
[ADR-0009](../../../docs/dlp/adr/0009-validator-rules-require-ferrispector-engine.md).

## Fingerprint catalog

`fingerprints.sha256` holds one approved SHA-256 per line (64 lowercase hex characters, no
names, paths or notes). The endpoint hashes each observed file and compares it with the
catalog. A match alerts without sending name, path, content or matched strings. Administrators
maintain the catalog from the console; changes reach enrolled endpoints within 30 seconds. An
exact hash detects byte-identical copies only. `fingerprints-text-v1.txt`, beside that
file, holds one `text-v1:` value per line (64 hex digits, comments and blanks allowed). The
agent writes it when the policy includes `fingerprintsTextV1` and leaves it untouched when
the field is absent. An empty catalog does not start `rabbitdlp-protect fingerprint`. A match
alerts as `B89_DLP_TEXT_FINGERPRINT` (Wazuh 101130), is not quarantined, and on an egress
channel is encrypted. Decision:
[ADR 0016](../../../docs/dlp/adr/0016-text-v1-agent.md). Edited documents that are not the
same normalized text need a different detector
(see `../document_fingerprint/`).

Optional quarantine applies only to exact fingerprint matches: the file is copied to the
protected local store, the hash is verified and the observed copy is removed; the original path
and ACL are kept locally for an administrative restore. Content (YARA) matches only alert.

## Approving and publishing a change

1. The data owner describes the category, purpose, folders and event retention.
2. Engineering adds a rule with a stable name and `meta` including `policy_id`,
   `policy_version`, `title`, `category` and `severity`, plus corpus cases.
3. False positives and scan cost are reviewed with synthetic data only
   (`dlp/tests/run-dlp-corpus.py`, `dlp/tests/dlp-promotion-gate.py`).
4. Data Security approves the scope; the SOC approves the severity.
5. A package version is built and released ([RELEASING.md](../../../docs/dlp/RELEASING.md)).
6. A synthetic end-to-end alert is confirmed in Wazuh with redacted output.

New YARA rules require a new package; the console can only enable or disable rules the package
already contains.

## USB control (Windows)

Off by default. Modes: unrestricted (log arrivals, 101119), read-only, or block (removable
disks, MTP/WPD phones, CD/DVD). The agent writes the local "Removable Storage Access" policy
(`HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`), which applies to every
account including administrators and needs neither AD nor Defender. If GPO, Intune or another
tool already manages that policy, the agent does not overwrite it and reports `conflict`.
SID-scoped Defender Device Control is still accepted for policies that used it and needs
Microsoft Defender for Endpoint Plan 1/2 or Defender for Business.

## Alert delivery

Events go to `C:\ProgramData\B89\Ferrispector\events.jsonl` (Windows) or
`/var/lib/b89/ferrispector/events.jsonl`; the local Wazuh agent ships them and the manager
applies `dlp/integrations/wazuh/rules/rabbitdlp_rules.xml`. The endpoint installer never
changes the manager; deploy the rules with the manager's managed content.

## Limits

The engine inspects content on disk. Without the encryption or USB features it does not stop
network, mail, web upload, print or clipboard transfers.
