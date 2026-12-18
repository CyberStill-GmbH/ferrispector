# Ferrispector engine extensions for DLP

Ferrispector adds two features to YARA-X 1.24.0. Both are only available in `yr` built from
this repository (and in the library crates); rules that use them do not compile with upstream
YARA-X.

## The `dlp` module

Validators that confirm a pattern match is a real identifier, which cuts false positives from
regular expressions alone. Every function takes a range of the scanned data as
`(offset, length)`, like `math.entropy`, and is meant to be called with match offsets and
lengths (`@s[i]`, `!s[i]`). Boolean functions return `false` when the range is out of bounds.

| Function | Returns | True when |
|---|---|---|
| `dlp.luhn(offset, length)` | bool | 13-19 digits (spaces and dashes ignored) pass the Luhn checksum: payment card numbers |
| `dlp.ruc_valid(offset, length)` | bool | Exactly 11 digits, prefix 10, 15, 17 or 20, valid check digit: Peru RUC |
| `dlp.aws_key_id(offset, length)` | bool | 20 characters, prefix AKIA, ASIA, AGPA, AIDA, AROA, ANPA, ANVA or AIPA, then base32 `[A-Z2-7]` |
| `dlp.printable_ratio(offset, length)` | float | Share of printable ASCII (plus tab, LF, CR); undefined for empty or out-of-range ranges |

```yara
import "dlp"

rule payment_card {
  strings:
    $n = /\b[0-9]{4}([ -]?[0-9]{4}){3}\b/
  condition:
    for any i in (1..#n): (dlp.luhn(@n[i], !n[i]))
}

rule peru_ruc {
  strings:
    $n = /\b(10|15|17|20)[0-9]{9}\b/
  condition:
    for any i in (1..#n): (dlp.ruc_valid(@n[i], !n[i]))
}

rule aws_key_id_in_text_file {
  strings:
    $k = /\b(AKIA|ASIA)[A-Z2-7]{16}\b/
  condition:
    dlp.printable_ratio(0, filesize) > 0.8 and
    for any i in (1..#k): (dlp.aws_key_id(@k[i], !k[i]))
}
```

Source: `lib/src/modules/dlp.rs`, protobuf `lib/src/modules/protos/dlp.proto`.

## Rules shipped with RabbitDLP

`dlp/endpoint/policy/validated-identifiers.yar` is the policy that calls this module. It is
opt-in and is compiled only into packages whose engine is Ferrispector CLI. See
[ADR 0009](adr/0009-validator-rules-require-ferrispector-engine.md).

| Rule | Validator | Default |
|---|---|---|
| `B89_PII_PAYMENT_CARD_LUHN` | `dlp.luhn` on 13–19 digit candidates (contiguous, spaced or dashed) | Off |
| `B89_PII_PERU_RUC_VALID` | `dlp.ruc_valid` on an 11-digit number with prefix 10, 15, 17 or 20 | Off |
| `B89_CRED_AWS_ACCESS_KEY_ID` | `dlp.aws_key_id`, and `dlp.printable_ratio` above 0.8 so binary noise is ignored | Off |

Card numbers and RUC are personal or financial data: they use the same privacy metadata as the
other PII rules and are not in the agents' default-on list. Enable them from the console once
the endpoint's package manifest lists the rule in `compiledRuleIds`. An endpoint whose package
was built with upstream YARA-X does not have the rules; the agent reports the id as unavailable
instead of failing the policy sync.

## `yr scan --scan-archives` (`-Z`)

Scans the entries of ZIP-based files (`.zip`, `.docx`, `.xlsx`, `.pptx`, `.odt`...) with the same
rules. A file is treated as an archive when it starts with `PK\x03\x04`.

- Matching entries are reported as separate results with path `<file>!<entry>` in text,
  `ndjson` and `json` output.
- Entries ending in `.xml` are scanned as plain text: tags removed, basic entities decoded, a
  line break after paragraphs, cells and strings, so text split across Word runs is
  contiguous.
- Nested ZIPs are expanded one level. Encrypted entries are skipped.
- Zip-bomb limits: `--archive-max-entries` (256), `--archive-max-entry-size` (16 MiB),
  `--archive-max-total` (64 MiB), `--archive-max-ratio` (100). Skipped entries are reported on
  stderr and never fail the scan.

```sh
yr scan -Z rules.yar ./documents
```

The RabbitDLP agent does not use `-Z` yet: it extracts Office/PDF/ZIP text with
`rabbitdlp-protect extract-text`. Moving extraction into the engine is part of the unified
agent work in [ROADMAP.md](ROADMAP.md).
