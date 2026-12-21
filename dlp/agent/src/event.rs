use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use chrono::{SecondsFormat, Utc};
use serde::Serialize;

pub const INTEGRATION: &str = "b89_ferrispector";

/// One JSONL event. Fields that would identify a file or its contents are
/// absent by construction.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Event {
    pub integration: String,
    pub event_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub yara_rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_extension: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub observed_at: String,
}

impl Event {
    pub fn match_event(
        endpoint: &str,
        rule_id: &str,
        file_sha256: &str,
        file_extension: &str,
        file_size_bytes: u64,
        policy_sha256: &str,
    ) -> Self {
        Self {
            integration: INTEGRATION.to_string(),
            event_type: "match".to_string(),
            endpoint: Some(endpoint.to_string()),
            yara_rule_id: Some(rule_id.to_string()),
            file_sha256: Some(file_sha256.to_string()),
            file_extension: Some(file_extension.to_string()),
            file_size_bytes: Some(file_size_bytes),
            policy_sha256: Some(policy_sha256.to_string()),
            error_code: None,
            observed_at: utc_now(),
        }
    }

    pub fn scan_error(
        file_sha256: Option<&str>,
        file_extension: Option<&str>,
        error_code: &str,
    ) -> Self {
        Self {
            integration: INTEGRATION.to_string(),
            event_type: "scan_error".to_string(),
            endpoint: None,
            yara_rule_id: None,
            file_sha256: file_sha256.map(str::to_string),
            file_extension: file_extension.map(str::to_string),
            file_size_bytes: None,
            policy_sha256: None,
            error_code: Some(error_code.to_string()),
            observed_at: utc_now(),
        }
    }

    pub fn to_json_line(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

pub fn utc_now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Append events as JSON lines. Creates the parent directory when needed.
pub fn emit_jsonl(path: &Path, events: &[Event]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    for event in events {
        let line = event.to_json_line().map_err(|error| {
            io::Error::new(io::ErrorKind::InvalidData, error)
        })?;
        writeln!(file, "{line}")?;
    }
    Ok(())
}
