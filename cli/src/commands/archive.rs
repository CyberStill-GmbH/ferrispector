//! Extraction of ZIP-based containers (`.zip`, `.docx`, `.xlsx`, `.pptx`,
//! `.odt`, ...) for `yr scan --scan-archives`.
//!
//! Every entry is decompressed in memory (with hard limits that protect
//! against zip bombs) and handed to a callback that scans it with the same
//! compiled rules used for the outer file. Entries whose name ends in `.xml`
//! are converted to a plain-text view first, so that text split across
//! multiple XML elements (e.g. Word runs) becomes contiguous.

use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek};
use std::path::Path;

/// Local file header signature of ZIP files.
pub(crate) const ZIP_MAGIC: &[u8; 4] = b"PK\x03\x04";

/// Limits applied while extracting archive entries.
#[derive(Clone, Debug)]
pub(crate) struct ArchiveLimits {
    /// Maximum number of (non-directory) entries processed per archive.
    pub max_entries: usize,
    /// Maximum uncompressed size of a single entry.
    pub max_entry_size: u64,
    /// Maximum number of uncompressed bytes extracted from an archive,
    /// including the content of nested archives.
    pub max_total: u64,
    /// Maximum compression ratio (uncompressed / compressed).
    pub max_ratio: u64,
    /// How many levels of nested archives are expanded. With 1, a ZIP
    /// inside the scanned ZIP is expanded, but a ZIP inside that one is not.
    pub max_depth: usize,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_entries: 256,
            max_entry_size: 16 * 1024 * 1024,
            max_total: 64 * 1024 * 1024,
            max_ratio: 100,
            max_depth: 1,
        }
    }
}

/// Parses a size like `1024`, `16K`, `16KB`, `16M`, `16MB`, `1G` or `1GB`
/// (case-insensitive, binary multiples).
pub(crate) fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let upper = s.to_ascii_uppercase();
    let (digits, multiplier) = if let Some(d) =
        upper.strip_suffix("KB").or_else(|| upper.strip_suffix('K'))
    {
        (d, 1024)
    } else if let Some(d) =
        upper.strip_suffix("MB").or_else(|| upper.strip_suffix('M'))
    {
        (d, 1024 * 1024)
    } else if let Some(d) =
        upper.strip_suffix("GB").or_else(|| upper.strip_suffix('G'))
    {
        (d, 1024 * 1024 * 1024)
    } else if let Some(d) = upper.strip_suffix('B') {
        (d, 1)
    } else {
        (upper.as_str(), 1)
    };
    let n: u64 = digits.trim().parse().map_err(|_| {
        format!("invalid size `{s}` (examples: 1024, 512KB, 16MB)")
    })?;
    n.checked_mul(multiplier).ok_or_else(|| format!("size `{s}` is too large"))
}

/// Returns true if the data starts with the ZIP local file header.
pub(crate) fn is_zip_data(data: &[u8]) -> bool {
    data.starts_with(ZIP_MAGIC)
}

/// Returns true if the file starts with the ZIP local file header.
pub(crate) fn is_zip_file(path: &Path) -> bool {
    let mut magic = [0u8; 4];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .map(|_| &magic == ZIP_MAGIC)
        .unwrap_or(false)
}

/// Walks the entries of the ZIP file at `path`.
///
/// `on_entry` is called with the entry name (nested entries are joined with
/// `!`, like `inner.zip!a.txt`) and the data that must be scanned. If
/// `on_entry` returns an error, extraction stops and the error is returned.
///
/// `on_skip` is called with the entry name and a reason for every entry
/// that is not scanned because of a limit or an error. Problems with the
/// archive itself never produce an error, they are reported via `on_skip`
/// with an empty entry name.
pub(crate) fn walk_zip_file<E, S>(
    path: &Path,
    limits: &ArchiveLimits,
    mut on_entry: E,
    mut on_skip: S,
) -> anyhow::Result<()>
where
    E: FnMut(&str, &[u8]) -> anyhow::Result<()>,
    S: FnMut(&str, &str),
{
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) => {
            on_skip("", &format!("can not open archive: {err}"));
            return Ok(());
        }
    };
    let mut budget = limits.max_total;
    walk_zip(
        BufReader::new(file),
        limits,
        0,
        "",
        &mut budget,
        &mut on_entry,
        &mut on_skip,
    )
}

enum ReadOutcome {
    Ok(Vec<u8>),
    Skip(String),
}

fn walk_zip<R: Read + Seek>(
    reader: R,
    limits: &ArchiveLimits,
    depth: usize,
    prefix: &str,
    budget: &mut u64,
    on_entry: &mut dyn FnMut(&str, &[u8]) -> anyhow::Result<()>,
    on_skip: &mut dyn FnMut(&str, &str),
) -> anyhow::Result<()> {
    let mut archive = match zip::ZipArchive::new(reader) {
        Ok(archive) => archive,
        Err(err) => {
            on_skip(
                prefix.strip_suffix('!').unwrap_or(prefix),
                &format!("not a valid ZIP archive: {err}"),
            );
            return Ok(());
        }
    };

    let mut processed = 0;

    for index in 0..archive.len() {
        let (name, is_dir, encrypted, size, compressed_size) =
            match archive.by_index_data(index) {
                Ok(entry) => (
                    String::from_utf8_lossy(entry.name_raw()).into_owned(),
                    entry.is_dir(),
                    entry.encrypted(),
                    entry.size(),
                    entry.compressed_size(),
                ),
                Err(err) => {
                    on_skip(
                        &format!("{prefix}#{index}"),
                        &format!("invalid entry: {err}"),
                    );
                    continue;
                }
            };

        if is_dir {
            continue;
        }

        let full_name = format!("{prefix}{name}");

        if processed >= limits.max_entries {
            on_skip(
                &full_name,
                &format!(
                    "archive has more than {} entries (--archive-max-entries), \
                     remaining entries skipped",
                    limits.max_entries
                ),
            );
            break;
        }

        processed += 1;

        if *budget == 0 {
            on_skip(
                &full_name,
                "total extracted size limit reached (--archive-max-total), \
                 remaining entries skipped",
            );
            break;
        }

        if encrypted {
            on_skip(&full_name, "entry is encrypted");
            continue;
        }

        if exceeds_ratio(size, compressed_size, limits.max_ratio) {
            on_skip(
                &full_name,
                &format!(
                    "declared compression ratio exceeds --archive-max-ratio ({}) \
                     ({size} bytes from {compressed_size})",
                    limits.max_ratio
                ),
            );
            continue;
        }

        if size > limits.max_entry_size {
            on_skip(
                &full_name,
                &format!(
                    "declared size {size} exceeds --archive-max-entry-size ({})",
                    limits.max_entry_size
                ),
            );
            continue;
        }

        if size > *budget {
            on_skip(
                &full_name,
                "entry exceeds the remaining --archive-max-total budget",
            );
            continue;
        }

        let data = match read_entry(
            &mut archive,
            index,
            compressed_size,
            limits,
            budget,
        ) {
            ReadOutcome::Ok(data) => data,
            ReadOutcome::Skip(reason) => {
                on_skip(&full_name, &reason);
                continue;
            }
        };

        if name.to_ascii_lowercase().ends_with(".xml") {
            let view = xml_text_view(&data);
            on_entry(&full_name, &view)?;
        } else {
            on_entry(&full_name, &data)?;
        }

        if is_zip_data(&data) {
            if depth < limits.max_depth {
                walk_zip(
                    Cursor::new(data.as_slice()),
                    limits,
                    depth + 1,
                    &format!("{full_name}!"),
                    budget,
                    on_entry,
                    on_skip,
                )?;
            } else {
                on_skip(
                    &full_name,
                    "nested archive not expanded (maximum nesting depth reached)",
                );
            }
        }
    }

    Ok(())
}

fn exceeds_ratio(size: u64, compressed_size: u64, max_ratio: u64) -> bool {
    if size == 0 {
        return false;
    }
    if compressed_size == 0 {
        return true;
    }
    size > compressed_size.saturating_mul(max_ratio)
}

/// Reads the decompressed content of an entry, stopping as soon as any
/// limit is exceeded, regardless of the sizes declared in the headers.
fn read_entry<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    index: usize,
    compressed_size: u64,
    limits: &ArchiveLimits,
    budget: &mut u64,
) -> ReadOutcome {
    let entry = match archive.by_index(index) {
        Ok(entry) => entry,
        Err(err) => {
            return ReadOutcome::Skip(format!("can not read entry: {err}"));
        }
    };

    let ratio_limit = compressed_size.saturating_mul(limits.max_ratio);
    let limit = limits.max_entry_size.min(*budget).min(ratio_limit);

    let mut data = Vec::new();
    let result = entry.take(limit.saturating_add(1)).read_to_end(&mut data);
    let read = data.len() as u64;

    *budget = budget.saturating_sub(read.min(limit));

    if let Err(err) = result {
        return ReadOutcome::Skip(format!("can not decompress entry: {err}"));
    }

    if read > limit {
        let reason = if read > limits.max_entry_size {
            format!(
                "actual size exceeds --archive-max-entry-size ({})",
                limits.max_entry_size
            )
        } else if read > ratio_limit {
            format!(
                "actual compression ratio exceeds --archive-max-ratio ({})",
                limits.max_ratio
            )
        } else {
            "entry exceeds the remaining --archive-max-total budget"
                .to_string()
        };
        return ReadOutcome::Skip(reason);
    }

    ReadOutcome::Ok(data)
}

/// Closing tags after which a line break is inserted in the text view of
/// XML documents: paragraphs (Word, DrawingML, OpenDocument), shared
/// strings and cells (Excel) and table rows.
const BREAK_TAGS: &[&[u8]] = &[b"w:p", b"a:p", b"si", b"c", b"text:p", b"row"];

/// Produces a plain-text view of an XML document: tags are removed, the
/// five predefined entities are decoded and a line break is inserted after
/// paragraph, cell and string elements.
pub(crate) fn xml_text_view(xml: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(xml.len() / 2);
    let mut i = 0;

    while i < xml.len() {
        match xml[i] {
            b'<' => {
                let rest = &xml[i..];
                if rest.starts_with(b"<![CDATA[") {
                    match find(&rest[9..], b"]]>") {
                        Some(end) => {
                            out.extend_from_slice(&rest[9..9 + end]);
                            i += 9 + end + 3;
                        }
                        None => break,
                    }
                } else if rest.starts_with(b"<!--") {
                    match find(&rest[4..], b"-->") {
                        Some(end) => i += 4 + end + 3,
                        None => break,
                    }
                } else {
                    match rest.iter().position(|b| *b == b'>') {
                        Some(end) => {
                            let tag = &rest[1..end];
                            if let Some(name) = tag.strip_prefix(b"/") {
                                let name = name
                                    .split(|b| b.is_ascii_whitespace())
                                    .next()
                                    .unwrap_or_default();
                                if BREAK_TAGS.contains(&name) {
                                    out.push(b'\n');
                                }
                            }
                            i += end + 1;
                        }
                        None => break,
                    }
                }
            }
            b'&' => {
                const ENTITIES: [(&[u8], u8); 5] = [
                    (b"&lt;", b'<'),
                    (b"&gt;", b'>'),
                    (b"&amp;", b'&'),
                    (b"&quot;", b'"'),
                    (b"&apos;", b'\''),
                ];
                let rest = &xml[i..];
                match ENTITIES.iter().find(|(e, _)| rest.starts_with(e)) {
                    Some((entity, c)) => {
                        out.push(*c);
                        i += entity.len();
                    }
                    None => {
                        out.push(b'&');
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }

    out
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_view_joins_runs() {
        let xml = br#"<?xml version="1.0"?><w:document><w:body><w:p><w:r><w:t>RUC 2010</w:t></w:r><w:r><w:t xml:space="preserve">0070970</w:t></w:r></w:p><w:p><w:r><w:t>a &lt;b&gt; &amp; &quot;c&quot; &apos;d&apos; &unknown;</w:t></w:r></w:p></w:body></w:document>"#;
        assert_eq!(
            xml_text_view(xml),
            b"RUC 20100070970\na <b> & \"c\" 'd' &unknown;\n".to_vec()
        );
    }

    #[test]
    fn text_view_cells_and_cdata() {
        let xml = b"<sst><si><t>one</t></si><si><t>two</t></si></sst><row><c><v>1</v></c><c><v>2</v></c></row><x><![CDATA[<raw>]]></x><!-- <w:p> -->";
        assert_eq!(xml_text_view(xml), b"one\ntwo\n1\n2\n\n<raw>".to_vec());
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("1024"), Ok(1024));
        assert_eq!(parse_size("16MB"), Ok(16 * 1024 * 1024));
        assert_eq!(parse_size("16m"), Ok(16 * 1024 * 1024));
        assert_eq!(parse_size("512KB"), Ok(512 * 1024));
        assert_eq!(parse_size("1G"), Ok(1024 * 1024 * 1024));
        assert_eq!(parse_size("10B"), Ok(10));
        assert!(parse_size("MB").is_err());
        assert!(parse_size("-1").is_err());
    }

    #[test]
    fn ratio() {
        assert!(!exceeds_ratio(0, 0, 100));
        assert!(exceeds_ratio(1, 0, 100));
        assert!(!exceeds_ratio(1000, 10, 100));
        assert!(exceeds_ratio(1001, 10, 100));
    }
}
