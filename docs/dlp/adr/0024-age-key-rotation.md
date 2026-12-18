# 0024. Age key rotation with dual-control recovery

## Status

Accepted

## Date

2026-12-18

## Context

[ADR 0003](0003-post-write-encrypt-on-egress.md) encrypts an egress file to one tenant age recipient. The matching identity is an operator file. [FR-ENC-007](../requirements/FUNCTIONAL.md) and phase 4 of the [roadmap](../ROADMAP.md) ask for vault custody, rotation with multi-recipient overlap, dual-control decryption, and an audited recovery. The endpoint still pins the first recipient ([FR-ENC-002](../requirements/FUNCTIONAL.md)). A later different key from the console is `RECIPIENT_PIN_MISMATCH`. The agents are out of scope for this change.

A real ceremony stores each custodian share in OpenBao or Vault. That ceremony needs two human custodians. This record does not claim that the ceremony has been run, and it does not claim the phase 1 or phase 4 exit criteria.

## Decision

`rabbitdlp-protect` gains a custody path beside the pilot `keygen` / `open --identity` commands.

- `ceremony` generates the tenant identity in memory, XOR-splits the 32-byte secret into custodian shares `A` and `B`, and writes a public state file. Neither share is an age identity. The full identity is not written.
- `protect` accepts repeated `--recipient` values and `--state`. During overlap the state lists the previous and current public recipients, so a new `.rabbit` file opens with either generation.
- `rotate` requires both current shares, writes the next generation as two new shares, and sets phase `overlap`. Old `.rabbit` files still open with the previous shares. New overlap files open with the previous shares or the current shares.
- `finish-rotation` requires both current shares and drops the previous recipient from `encrypt_recipients`. Previous shares stay necessary until every pre-rotation `.rabbit` file has been recovered or rewrapped.
- `recover` decrypts only when both shares of a generation are present. One share returns `DUAL_CONTROL_REQUIRED` and writes no plaintext. During overlap, `--prev-share-a` and `--prev-share-b` supply the previous generation so an old file still opens.
- Recovery and rotation append JSON lines when `--audit` is set. Events carry `integration` `b89_ferrispector`, a status, a generation, and a ciphertext SHA-256. They do not carry a path, an identity, or a share. Wazuh ids 101152-101155 classify opened recovery, denied recovery, overlap, and completed rotation.

Share files, the state file, stdout, and the audit log are checked so they do not contain `AGE-SECRET-KEY`. The state file holds public recipients only.

The endpoint agents still pass one pinned recipient. Until a later agent change reads the overlap set, fleet encryption stays on the pinned key. Operators can already encrypt and recover with the helper.

## Consequences

Losing both shares of a generation loses that generation. One stolen share is not enough to open a `.rabbit` file. After `finish-rotation`, a file encrypted only to the retired recipient still needs the retired shares. The pilot `open --identity` command remains, so a single identity file can still decrypt; dual control applies to `recover`. Vault storage, two named human custodians, and a witnessed recovery of a production `.rabbit` file are still outstanding. Recipient-pin rotation on the endpoint is still outstanding.

Wazuh rule ids 101152-101155 are added in `dlp/integrations/wazuh/rules/rabbitdlp_rules.xml`. [ADR 0007](0007-wazuh-event-transport.md) is unchanged.

## Alternatives considered

- **Encrypt overlap files to the new recipient only, and keep the old identity for old files.** Rejected as the overlap rule. A new file would not open with the previous generation, and a delayed pin update would split recovery.
- **Age multi-recipient encryption to two custodian keys, so either custodian can decrypt.** Rejected. That is single control. Dual control needs a split secret.
- **Write the full identity and rely on vault ACLs alone.** Rejected for this helper. The recovery command would still succeed with one exported identity file.
- **Change the endpoint pin from the console during rotation.** Rejected here. The pin exists so a stolen console session cannot re-key the fleet ([ADR 0003](0003-post-write-encrypt-on-egress.md)). Agent work is a separate change.
