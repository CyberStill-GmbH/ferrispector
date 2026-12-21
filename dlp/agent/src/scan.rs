use std::fs;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};
use yara_x::Scanner;

use crate::event::Event;
use crate::policy::Policy;

const FINGERPRINT_RULE: &str = "B89_DLP_EXACT_FILE_FINGERPRINT";

#[derive(Debug)]
pub struct ScanOutcome {
    pub events: Vec<Event>,
}

/// Scan one file with the loaded policy and return redacted events.
///
/// The returned events never include the path, the file name, or file content.
pub fn scan_file(policy: &Policy, path: &Path, endpoint: &str) -> ScanOutcome {
    match scan_file_inner(policy, path, endpoint) {
        Ok(events) => ScanOutcome { events },
        Err(event) => ScanOutcome { events: vec![event] },
    }
}

fn scan_file_inner(
    policy: &Policy,
    path: &Path,
    endpoint: &str,
) -> Result<Vec<Event>, Event> {
    let metadata = fs::metadata(path)
        .map_err(|_| Event::scan_error(None, None, "FILE_SCAN_FAILED"))?;
    if !metadata.is_file() {
        return Err(Event::scan_error(None, None, "FILE_SCAN_FAILED"));
    }

    let bytes = read_all(path)
        .map_err(|_| Event::scan_error(None, None, "FILE_SCAN_FAILED"))?;
    let file_sha256 = hex_sha256(&bytes);
    let file_extension = extension_of(path);
    let file_size_bytes = metadata.len();

    let mut scanner = Scanner::new(&policy.rules);
    let results = scanner.scan(&bytes).map_err(|_| {
        Event::scan_error(
            Some(&file_sha256),
            Some(&file_extension),
            "YARA_X_SCAN_FAILED",
        )
    })?;

    let mut matched: Vec<String> = results
        .matching_rules()
        .map(|rule| rule.identifier().to_string())
        .filter(|id| policy.enabled_rule_ids.contains(id))
        .collect();
    matched.sort();
    matched.dedup();

    let mut events = Vec::new();
    for rule_id in matched {
        events.push(Event::match_event(
            endpoint,
            &rule_id,
            &file_sha256,
            &file_extension,
            file_size_bytes,
            &policy.policy_sha256,
        ));
    }

    if policy.fingerprints.contains(&file_sha256) {
        events.push(Event::match_event(
            endpoint,
            FINGERPRINT_RULE,
            &file_sha256,
            &file_extension,
            file_size_bytes,
            &policy.policy_sha256,
        ));
    }

    Ok(events)
}

fn read_all(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn extension_of(path: &Path) -> String {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| format!(".{}", ext.to_ascii_lowercase()))
        .unwrap_or_default()
        .chars()
        .take(24)
        .collect()
}

fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .as_slice()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
