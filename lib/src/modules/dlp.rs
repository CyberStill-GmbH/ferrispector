/*! YARA module with validators for data-loss prevention (DLP) identifiers.

All the functions in this module operate on a range of the scanned data,
given as `(offset, length)`, in the same way as `math.entropy(offset, length)`.
They are intended to be used with pattern matches, like in:

```text
import "dlp"

rule peru_ruc {
  strings:
    $n = /\b(10|15|17|20)[0-9]{9}\b/
  condition:
    for any i in (1..#n): (dlp.ruc_valid(@n[i], !n[i]))
}
```

Boolean validators return `false` when the range is out of the bounds of
the scanned data.
 */

use crate::mods::prelude::*;
use crate::modules::protos::dlp::*;

fn main(_ctx: &mut ModuleContext, _data: &[u8]) -> Result<Dlp, ModuleError> {
    // Nothing to do, but we have to return our protobuf
    Ok(Dlp::new())
}

/// Returns the slice `data[offset..offset + length]`, or `None` if any part
/// of the range is outside the data, or if offset or length are negative.
fn data_slice(data: &[u8], offset: i64, length: i64) -> Option<&[u8]> {
    let start: usize = offset.try_into().ok()?;
    let length: usize = length.try_into().ok()?;
    let end = start.checked_add(length)?;
    data.get(start..end)
}

/// Returns true if the bytes in `data[offset..offset + length]` are a valid
/// payment card number according to the Luhn checksum. Spaces and dashes
/// inside the range are ignored, any other non-digit character makes the
/// function return false. The number must have between 13 and 19 digits.
#[module_export]
fn luhn(ctx: &ScanContext, offset: i64, length: i64) -> bool {
    ctx.scanned_data()
        .and_then(|data| data_slice(data, offset, length))
        .is_some_and(luhn_valid)
}

/// Returns true if the bytes in `data[offset..offset + length]` are a valid
/// Peru RUC (Registro Único de Contribuyentes): exactly 11 ASCII digits,
/// starting with 10, 15, 17 or 20, and a valid check digit.
#[module_export]
fn ruc_valid(ctx: &ScanContext, offset: i64, length: i64) -> bool {
    ctx.scanned_data()
        .and_then(|data| data_slice(data, offset, length))
        .is_some_and(ruc_is_valid)
}

/// Returns true if the bytes in `data[offset..offset + length]` look like an
/// AWS access key ID: 20 characters, starting with a known prefix (AKIA,
/// ASIA, AGPA, AIDA, AROA, ANPA, ANVA, AIPA) followed by 16 characters in
/// the base32 alphabet `[A-Z2-7]`.
#[module_export]
fn aws_key_id(ctx: &ScanContext, offset: i64, length: i64) -> bool {
    ctx.scanned_data()
        .and_then(|data| data_slice(data, offset, length))
        .is_some_and(aws_key_id_valid)
}

/// Returns the share (between 0 and 1) of printable ASCII bytes (0x20-0x7E,
/// plus tab, line feed and carriage return) in
/// `data[offset..offset + length]`. Useful for discarding matches found in
/// binary noise. The result is undefined if the range is out of bounds or
/// empty.
#[module_export]
fn printable_ratio(
    ctx: &ScanContext,
    offset: i64,
    length: i64,
) -> Option<f64> {
    let data = ctx.scanned_data()?;
    let slice = data_slice(data, offset, length)?;
    printable_ratio_of(slice)
}

pub(crate) fn luhn_valid(data: &[u8]) -> bool {
    let mut digits = Vec::with_capacity(19);

    for b in data {
        match b {
            b'0'..=b'9' => {
                if digits.len() == 19 {
                    return false;
                }
                digits.push(b - b'0');
            }
            b' ' | b'-' => {}
            _ => return false,
        }
    }

    if digits.len() < 13 {
        return false;
    }

    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, d)| {
            let d = *d as u32;
            if i % 2 == 1 {
                let d = d * 2;
                if d > 9 { d - 9 } else { d }
            } else {
                d
            }
        })
        .sum();

    sum.is_multiple_of(10)
}

pub(crate) fn ruc_is_valid(data: &[u8]) -> bool {
    const WEIGHTS: [u32; 10] = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2];

    if data.len() != 11 || !data.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }

    if !matches!(&data[..2], b"10" | b"15" | b"17" | b"20") {
        return false;
    }

    let sum: u32 = data[..10]
        .iter()
        .zip(WEIGHTS)
        .map(|(d, w)| (*d - b'0') as u32 * w)
        .sum();

    let check = match 11 - (sum % 11) {
        10 => 0,
        11 => 1,
        n => n,
    };

    (data[10] - b'0') as u32 == check
}

pub(crate) fn aws_key_id_valid(data: &[u8]) -> bool {
    const PREFIXES: [&[u8; 4]; 8] = [
        b"AKIA", b"ASIA", b"AGPA", b"AIDA", b"AROA", b"ANPA", b"ANVA", b"AIPA",
    ];

    if data.len() != 20 {
        return false;
    }

    if !PREFIXES.iter().any(|p| data.starts_with(*p)) {
        return false;
    }

    data[4..].iter().all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
}

pub(crate) fn printable_ratio_of(data: &[u8]) -> Option<f64> {
    if data.is_empty() {
        return None;
    }
    let printable = data
        .iter()
        .filter(|b| matches!(b, 0x20..=0x7e | b'\t' | b'\n' | b'\r'))
        .count();
    Some(printable as f64 / data.len() as f64)
}

register_module!("dlp", Dlp, main);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::rule_false;
    use crate::tests::rule_true;
    use crate::tests::test_rule;

    #[test]
    fn luhn_vectors() {
        // Valid.
        assert!(luhn_valid(b"4111111111111111"));
        assert!(luhn_valid(b"4111 1111 1111 1111"));
        assert!(luhn_valid(b"4111-1111-1111-1111"));
        assert!(luhn_valid(b"378282246310005")); // Amex, 15 digits
        assert!(luhn_valid(b"6011111111111117")); // Discover
        assert!(luhn_valid(b"4222222222222")); // 13 digits
        // Invalid checksum.
        assert!(!luhn_valid(b"4111111111111112"));
        assert!(!luhn_valid(b"378282246310006"));
        // Too short / too long.
        assert!(!luhn_valid(b"424242424242")); // 12 digits
        assert!(!luhn_valid(b"00000000000000000000")); // 20 digits
        // Other characters.
        assert!(!luhn_valid(b"4111x111111111111"));
        assert!(!luhn_valid(b"4111.1111.1111.1111"));
        assert!(!luhn_valid(b""));
        assert!(!luhn_valid(b" - - "));
    }

    #[test]
    fn ruc_vectors() {
        // Valid.
        assert!(ruc_is_valid(b"20100070970"));
        assert!(ruc_is_valid(b"20131899956"));
        assert!(ruc_is_valid(b"10467256781"));
        assert!(ruc_is_valid(b"15123456782"));
        assert!(ruc_is_valid(b"17123456785"));
        // 11 - (sum mod 11) == 10 -> check digit 0.
        assert!(ruc_is_valid(b"20100000050"));
        // 11 - (sum mod 11) == 11 -> check digit 1.
        assert!(ruc_is_valid(b"20100000131"));
        // Wrong check digit.
        assert!(!ruc_is_valid(b"20100070971"));
        assert!(!ruc_is_valid(b"20100000051"));
        assert!(!ruc_is_valid(b"20100000130"));
        // Invalid prefix (check digit computed as if valid).
        assert!(!ruc_is_valid(b"30100070970"));
        assert!(!ruc_is_valid(b"11123456785"));
        // Wrong length or non-digits.
        assert!(!ruc_is_valid(b"2010007097"));
        assert!(!ruc_is_valid(b"201000709700"));
        assert!(!ruc_is_valid(b"2010007097A"));
        assert!(!ruc_is_valid(b"20100 70970"));
    }

    #[test]
    fn aws_key_id_vectors() {
        assert!(aws_key_id_valid(b"AKIAIOSFODNN7EXAMPLE"));
        assert!(aws_key_id_valid(b"ASIAY34FZKBOKMUTVV7A"));
        assert!(aws_key_id_valid(b"AROA2345672345672345"));
        assert!(aws_key_id_valid(b"AIPAABCDEFGHIJKLMNOP"));
        // Bad prefix.
        assert!(!aws_key_id_valid(b"AKIBIOSFODNN7EXAMPLE"));
        assert!(!aws_key_id_valid(b"XKIAIOSFODNN7EXAMPLE"));
        // Characters outside [A-Z2-7] (0, 1, 8, 9, lowercase).
        assert!(!aws_key_id_valid(b"AKIAIOSFODNN0EXAMPLE"));
        assert!(!aws_key_id_valid(b"AKIAIOSFODNN8EXAMPLE"));
        assert!(!aws_key_id_valid(b"AKIAiosfodnn7example"));
        // Wrong length.
        assert!(!aws_key_id_valid(b"AKIAIOSFODNN7EXAMPL"));
        assert!(!aws_key_id_valid(b"AKIAIOSFODNN7EXAMPLEA"));
    }

    #[test]
    fn printable_ratio_vectors() {
        assert_eq!(printable_ratio_of(b"hello world\n"), Some(1.0));
        assert_eq!(printable_ratio_of(b"\x00\x01\x02\x03"), Some(0.0));
        assert_eq!(printable_ratio_of(b"ab\x00\xff"), Some(0.5));
        assert_eq!(printable_ratio_of(b""), None);
    }

    #[test]
    fn data_slice_bounds() {
        assert_eq!(data_slice(b"abc", 0, 3), Some(&b"abc"[..]));
        assert_eq!(data_slice(b"abc", 1, 2), Some(&b"bc"[..]));
        assert_eq!(data_slice(b"abc", 1, 3), None);
        assert_eq!(data_slice(b"abc", -1, 2), None);
        assert_eq!(data_slice(b"abc", 0, -1), None);
        assert_eq!(data_slice(b"abc", i64::MAX, i64::MAX), None);
    }

    #[test]
    fn rules() {
        rule_true!(
            r#"
            import "dlp"
            rule test {
              strings:
                $n = /\b[0-9]{11}\b/
              condition:
                for any i in (1..#n): (dlp.ruc_valid(@n[i], !n[i]))
            }"#,
            b"RUC: 12345678901, RUC: 20100070970."
        );

        rule_false!(
            r#"
            import "dlp"
            rule test {
              strings:
                $n = /\b[0-9]{11}\b/
              condition:
                for any i in (1..#n): (dlp.ruc_valid(@n[i], !n[i]))
            }"#,
            b"RUC: 12345678901, RUC: 20100070971."
        );

        rule_true!(
            r#"
            import "dlp"
            rule test {
              strings:
                $cc = /[0-9]{4}( [0-9]{4}){3}/
              condition:
                for any i in (1..#cc): (dlp.luhn(@cc[i], !cc[i]))
            }"#,
            b"card: 4111 1111 1111 1111 exp 12/30"
        );

        rule_false!(
            r#"
            import "dlp"
            rule test {
              strings:
                $cc = /[0-9]{4}( [0-9]{4}){3}/
              condition:
                for any i in (1..#cc): (dlp.luhn(@cc[i], !cc[i]))
            }"#,
            b"card: 4111 1111 1111 1112 exp 12/30"
        );

        rule_true!(
            r#"
            import "dlp"
            rule test {
              strings:
                $k = /A[A-Z0-9]{19}/
              condition:
                for any i in (1..#k): (dlp.aws_key_id(@k[i], !k[i]))
            }"#,
            b"aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
        );

        rule_false!(
            r#"
            import "dlp"
            rule test {
              strings:
                $k = /A[A-Z0-9]{19}/
              condition:
                for any i in (1..#k): (dlp.aws_key_id(@k[i], !k[i]))
            }"#,
            b"aws_access_key_id = AKIAIOSFODNN0EXAMPLE\n"
        );

        rule_true!(
            r#"
            import "dlp"
            rule test {
              condition:
                dlp.printable_ratio(0, filesize) == 1.0 and
                dlp.printable_ratio(0, 2) == 1.0
            }"#,
            b"plain text"
        );

        rule_true!(
            r#"
            import "dlp"
            rule test {
              condition:
                dlp.printable_ratio(0, filesize) == 0.5
            }"#,
            b"ab\x00\x01"
        );

        // Out of bounds ranges.
        rule_false!(
            r#"
            import "dlp"
            rule test {
              condition:
                dlp.ruc_valid(0, 12) or dlp.luhn(-1, 16) or
                dlp.aws_key_id(5, 20) or defined dlp.printable_ratio(0, 100)
            }"#,
            b"20100070970"
        );
    }
}
