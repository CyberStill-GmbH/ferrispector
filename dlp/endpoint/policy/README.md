# RabbitDLP endpoint policy

`starter-credentials.yar` is the versioned YARA-X policy shipped in every package (compiled to
`dlp-rules.yarc`). Status: `pilot`. Rules compile and are covered by a synthetic corpus, but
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
| B89-DLP-FP-001 | `B89_DLP_EXACT_FILE_FINGERPRINT` | High | Exact SHA-256 in the corporate catalog | Always available |

High severity means a credential-shaped value was found; it does not prove the credential is
live, belongs to the organization or leaked. The analyst validates context and rotates or
revokes through the provider. Personal-data rules (DNI, RUC, eight digits) require Privacy
approval; the eight-digit rule also matches dates and codes.

Rules see the bytes visible to YARA-X. The encryption helper additionally extracts text from
Word, Excel, PowerPoint, ZIP and text PDFs. Scanned PDFs and images have no text and are not
analyzed.

The engine in this repository also provides the `dlp` module (`dlp.luhn`, `dlp.ruc_valid`,
`dlp.aws_key_id`, `dlp.printable_ratio`) to validate matches and reduce false positives; see
[docs/dlp/DLP-MODULE.md](../../../docs/dlp/DLP-MODULE.md). The starter policy does not use it
yet, so packages built with the upstream engine keep working.

## Fingerprint catalog

`fingerprints.sha256` holds one approved SHA-256 per line (64 lowercase hex characters, no
names, paths or notes). The endpoint hashes each observed file and compares it with the
catalog. A match alerts without sending name, path, content or matched strings. Administrators
maintain the catalog from the console; changes reach enrolled endpoints within 30 seconds. An
exact hash detects byte-identical copies only; edited documents need content fingerprinting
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
