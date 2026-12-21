use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use yara_x::{Compiler, Rules};

/// Six credential rules on by default. Personal-data rules are absent.
pub const DEFAULT_RULES: &[&str] = &[
    "B89_CRED_PRIVATE_KEY_PEM",
    "B89_CRED_GITHUB_TOKEN",
    "B89_CRED_SLACK_TOKEN",
    "B89_CRED_GOOGLE_API_KEY",
    "B89_CRED_AZURE_STORAGE_KEY",
    "B89_CRED_OPENAI_API_KEY",
];

/// Personal-data detectors. Off unless a policy names them.
pub const PII_RULES: &[&str] = &[
    "B89_PII_PERU_DNI_CONTEXTUAL",
    "B89_PII_PERU_RUC_CONTEXTUAL",
    "B89_PII_EIGHT_DIGITS",
    "B89_PII_PAYMENT_CARD_LUHN",
    "B89_PII_PERU_RUC_VALID",
];

const ALLOWED_RULES: &[&str] = &[
    "B89_CRED_PRIVATE_KEY_PEM",
    "B89_CRED_GITHUB_TOKEN",
    "B89_CRED_SLACK_TOKEN",
    "B89_CRED_GOOGLE_API_KEY",
    "B89_CRED_AZURE_STORAGE_KEY",
    "B89_CRED_OPENAI_API_KEY",
    "B89_CRED_AWS_ACCESS_KEY_PAIR",
    "B89_SECRET_DATABASE_CONNECTION",
    "B89_SECRET_CREDENTIAL_ASSIGNMENT",
    "B89_PII_PERU_DNI_CONTEXTUAL",
    "B89_PII_PERU_RUC_CONTEXTUAL",
];

const EXTENDED_RULES: &[&str] = &[
    "B89_PII_EIGHT_DIGITS",
    "B89_CRED_AWS_ACCESS_KEY_ID",
    "B89_PII_PAYMENT_CARD_LUHN",
    "B89_PII_PERU_RUC_VALID",
];

const DETECT_ONLY_RULE: &str = "B89_SECRET_SHORT_PASSWORD";

const FINGERPRINT_LIMIT: usize = 100_000;

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyDocument {
    #[serde(default = "default_policy_version", rename = "policyVersion")]
    pub policy_version: String,
    #[serde(default, rename = "enabledRuleIds")]
    pub enabled_rule_ids: Option<Vec<String>>,
    #[serde(default, rename = "extendedEnabledRuleIds")]
    pub extended_enabled_rule_ids: Vec<String>,
    #[serde(default, rename = "detectOnlyRuleIds")]
    pub detect_only_rule_ids: Vec<String>,
    #[serde(default, rename = "fingerprintsSha256")]
    pub fingerprints_sha256: Vec<String>,
}

fn default_policy_version() -> String {
    "1.0.0".to_string()
}

/// Compiled rules plus the rule ids and fingerprints the agent will apply.
pub struct Policy {
    pub version: String,
    pub enabled_rule_ids: BTreeSet<String>,
    pub fingerprints: BTreeSet<String>,
    pub rules: Rules,
    pub policy_sha256: String,
}

#[derive(Debug)]
pub enum PolicyError {
    Io(std::io::Error),
    Json(serde_json::Error),
    Invalid(String),
    Compile(String),
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Json(error) => write!(f, "{error}"),
            Self::Invalid(message) | Self::Compile(message) => {
                write!(f, "{message}")
            }
        }
    }
}

impl std::error::Error for PolicyError {}

impl From<std::io::Error> for PolicyError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for PolicyError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

pub fn default_rule_ids() -> BTreeSet<String> {
    DEFAULT_RULES.iter().map(|id| (*id).to_string()).collect()
}

/// Load a policy document and compile or deserialize the rule files.
///
/// When `enabledRuleIds` is omitted, the six default credential rules apply.
/// Personal-data rules stay off unless the document names them.
pub fn load_policy(
    policy_path: &Path,
    rules_paths: &[PathBuf],
) -> Result<Policy, PolicyError> {
    if rules_paths.is_empty() {
        return Err(PolicyError::Invalid(
            "at least one rules path is required".into(),
        ));
    }
    let document: PolicyDocument =
        serde_json::from_slice(&fs::read(policy_path)?)?;
    load_policy_document(&document, rules_paths)
}

pub fn load_policy_document(
    document: &PolicyDocument,
    rules_paths: &[PathBuf],
) -> Result<Policy, PolicyError> {
    if document.policy_version.len() > 64 {
        return Err(PolicyError::Invalid("policy version is too long".into()));
    }

    let enabled = resolve_enabled_rules(document)?;
    let fingerprints = normalize_fingerprints(&document.fingerprints_sha256)?;
    let (rules, rules_digest) = load_rules(rules_paths)?;
    let policy_sha256 = policy_hash(
        &rules_digest,
        &document.policy_version,
        &enabled,
        &fingerprints,
    );

    Ok(Policy {
        version: document.policy_version.clone(),
        enabled_rule_ids: enabled,
        fingerprints,
        rules,
        policy_sha256,
    })
}

fn resolve_enabled_rules(
    document: &PolicyDocument,
) -> Result<BTreeSet<String>, PolicyError> {
    let base = match &document.enabled_rule_ids {
        Some(ids) => {
            if ids.len() > ALLOWED_RULES.len()
                || ids.iter().any(|id| !ALLOWED_RULES.contains(&id.as_str()))
            {
                return Err(PolicyError::Invalid(
                    "enabledRuleIds contains an unsupported rule".into(),
                ));
            }
            ids.clone()
        }
        None => DEFAULT_RULES.iter().map(|id| (*id).to_string()).collect(),
    };

    if document
        .extended_enabled_rule_ids
        .iter()
        .any(|id| !EXTENDED_RULES.contains(&id.as_str()))
    {
        return Err(PolicyError::Invalid(
            "extendedEnabledRuleIds contains an unsupported rule".into(),
        ));
    }
    if document.detect_only_rule_ids.iter().any(|id| id != DETECT_ONLY_RULE) {
        return Err(PolicyError::Invalid(
            "detectOnlyRuleIds contains an unsupported rule".into(),
        ));
    }

    let mut enabled: BTreeSet<String> = base.into_iter().collect();
    enabled.extend(document.extended_enabled_rule_ids.iter().cloned());
    enabled.extend(document.detect_only_rule_ids.iter().cloned());
    Ok(enabled)
}

fn normalize_fingerprints(
    values: &[String],
) -> Result<BTreeSet<String>, PolicyError> {
    if values.len() > FINGERPRINT_LIMIT {
        return Err(PolicyError::Invalid(
            "fingerprint catalog is too large".into(),
        ));
    }
    let mut fingerprints = BTreeSet::new();
    for value in values {
        let digest = value.trim().to_ascii_lowercase();
        if digest.len() != 64
            || !digest.chars().all(|ch| ch.is_ascii_hexdigit())
        {
            return Err(PolicyError::Invalid(
                "fingerprint catalog is invalid".into(),
            ));
        }
        fingerprints.insert(digest);
    }
    Ok(fingerprints)
}

fn load_rules(
    rules_paths: &[PathBuf],
) -> Result<(Rules, String), PolicyError> {
    let compiled_only = rules_paths.len() == 1 && is_compiled(&rules_paths[0]);
    if compiled_only {
        let bytes = fs::read(&rules_paths[0])?;
        let digest = hex_sha256(&bytes);
        let rules = Rules::deserialize(&bytes).map_err(|_| {
            PolicyError::Compile("compiled rules could not be loaded".into())
        })?;
        return Ok((rules, digest));
    }
    if rules_paths.iter().any(|path| is_compiled(path)) {
        return Err(PolicyError::Invalid(
            "compiled rules cannot be mixed with YARA source".into(),
        ));
    }

    let mut compiler = Compiler::new();
    let mut hasher = Sha256::new();
    for path in rules_paths {
        let source = fs::read_to_string(path)?;
        hasher.update(source.as_bytes());
        compiler
            .add_source(source.as_str())
            .map_err(|error| PolicyError::Compile(error.to_string()))?;
    }
    Ok((compiler.build(), hex_bytes(hasher.finalize().as_slice())))
}

fn is_compiled(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yarc"))
}

fn policy_hash(
    rules_digest: &str,
    version: &str,
    enabled: &BTreeSet<String>,
    fingerprints: &BTreeSet<String>,
) -> String {
    let mut parts = vec![rules_digest.to_string(), version.to_string()];
    parts.extend(enabled.iter().cloned());
    parts.extend(fingerprints.iter().cloned());
    hex_sha256(parts.join("\n").as_bytes())
}

fn hex_sha256(bytes: &[u8]) -> String {
    hex_bytes(Sha256::digest(bytes).as_slice())
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_rules_exclude_personal_data() {
        let defaults = default_rule_ids();
        for rule in PII_RULES {
            assert!(
                !defaults.contains(*rule),
                "{rule} must stay off by default"
            );
        }
        assert_eq!(defaults.len(), 6);
    }
}
