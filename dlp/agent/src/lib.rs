//! Unified RabbitDLP agent skeleton.
//!
//! Loads a policy, scans a file through the Ferrispector library, and emits
//! the same privacy-preserving event shape as the script agents.

mod event;
mod policy;
mod scan;

pub use event::{emit_jsonl, Event, INTEGRATION};
pub use policy::{
    default_rule_ids, load_policy, load_policy_document, Policy,
    PolicyDocument, DEFAULT_RULES, PII_RULES,
};
pub use scan::{scan_file, ScanOutcome};

/// Host name recorded on events. Falls back to `unknown` when the OS name is
/// unavailable. Never a file path.
pub fn endpoint_name() -> String {
    hostname().unwrap_or_else(|| "unknown".to_string())
}

fn hostname() -> Option<String> {
    if let Ok(name) = std::env::var("COMPUTERNAME") {
        let name = name.trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    #[cfg(unix)]
    {
        if let Ok(name) = std::fs::read_to_string("/proc/sys/kernel/hostname")
        {
            let name = name.trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    std::env::var("HOSTNAME")
        .ok()
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
}
