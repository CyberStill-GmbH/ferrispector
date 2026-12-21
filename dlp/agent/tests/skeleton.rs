use std::fs;
use std::path::PathBuf;

use rabbitdlp_agent::{
    default_rule_ids, load_policy, scan_file, PolicyDocument, DEFAULT_RULES,
    PII_RULES,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

fn starter_rules() -> PathBuf {
    repo_root().join("dlp/endpoint/policy/starter-credentials.yar")
}

fn validated_rules() -> PathBuf {
    repo_root().join("dlp/endpoint/policy/validated-identifiers.yar")
}

fn write_policy(dir: &TempDir, body: &str) -> PathBuf {
    let path = dir.path().join("policy.json");
    fs::write(&path, body).unwrap();
    path
}

fn github_token() -> String {
    format!("ghp_{}", "Aa1".repeat(12))
}

fn event_blob(events: &[rabbitdlp_agent::Event]) -> String {
    events
        .iter()
        .map(|event| event.to_json_line().unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn default_policy_keeps_personal_data_rules_off() {
    let defaults = default_rule_ids();
    for rule in PII_RULES {
        assert!(
            !defaults.contains(*rule),
            "{rule} must stay out of the default set"
        );
    }
    for rule in DEFAULT_RULES {
        assert!(defaults.contains(*rule));
    }
}

#[test]
fn omitted_enabled_rules_load_the_six_credential_defaults() {
    let temp = TempDir::new().unwrap();
    let policy_path = write_policy(&temp, r#"{"policyVersion":"1.0.0"}"#);
    let policy = load_policy(&policy_path, &[starter_rules()]).unwrap();
    assert_eq!(policy.enabled_rule_ids, default_rule_ids());
    for rule in PII_RULES {
        assert!(!policy.enabled_rule_ids.contains(*rule));
    }
}

#[test]
fn credential_match_emits_redacted_event_without_path_or_content() {
    let temp = TempDir::new().unwrap();
    let secret_dir = temp.path().join("carpeta-aprobada-secreta");
    fs::create_dir(&secret_dir).unwrap();
    let file_name = "token-github-sintetico.txt";
    let file_path = secret_dir.join(file_name);
    let token = github_token();
    fs::write(&file_path, format!("token = {token}\n")).unwrap();

    let policy_path = write_policy(&temp, r#"{"policyVersion":"1.0.0"}"#);
    let policy = load_policy(&policy_path, &[starter_rules()]).unwrap();
    let outcome = scan_file(&policy, &file_path, "PC-TEST-01");

    assert_eq!(outcome.events.len(), 1);
    let event = &outcome.events[0];
    assert_eq!(event.integration, "b89_ferrispector");
    assert_eq!(event.event_type, "match");
    assert_eq!(event.endpoint.as_deref(), Some("PC-TEST-01"));
    assert_eq!(event.yara_rule_id.as_deref(), Some("B89_CRED_GITHUB_TOKEN"));
    assert_eq!(event.file_extension.as_deref(), Some(".txt"));
    assert_eq!(
        event.file_size_bytes,
        Some(fs::metadata(&file_path).unwrap().len())
    );
    assert_eq!(
        event.policy_sha256.as_deref(),
        Some(policy.policy_sha256.as_str())
    );
    assert_eq!(
        event.file_sha256.as_deref(),
        Some(hex_sha256(&fs::read(&file_path).unwrap()).as_str())
    );
    assert!(event.observed_at.ends_with('Z'));

    let blob = event_blob(&outcome.events);
    for leak in [
        "carpeta-aprobada-secreta",
        file_name,
        token.as_str(),
        temp.path().to_str().unwrap(),
        file_path.to_str().unwrap(),
    ] {
        assert!(
            !blob.contains(leak),
            "event stream must not contain {leak}: {blob}"
        );
    }
}

#[test]
fn personal_data_file_does_not_alert_under_the_default_policy() {
    let temp = TempDir::new().unwrap();
    let file_path = temp.path().join("tarjeta.txt");
    fs::write(&file_path, "card 4111 1111 1111 1111\nDNI 12345678\n").unwrap();

    let policy_path = write_policy(&temp, r#"{"policyVersion":"1.0.0"}"#);
    let policy =
        load_policy(&policy_path, &[starter_rules(), validated_rules()])
            .unwrap();
    let outcome = scan_file(&policy, &file_path, "PC-TEST-01");
    assert!(
        outcome.events.is_empty(),
        "default policy must ignore personal-data validators: {:?}",
        outcome.events
    );
}

#[test]
fn explicit_policy_can_enable_a_personal_data_validator() {
    let temp = TempDir::new().unwrap();
    let file_path = temp.path().join("tarjeta.txt");
    fs::write(&file_path, "card 4111111111111111\n").unwrap();

    let policy_path = write_policy(
        &temp,
        r#"{
            "policyVersion":"1.0.0",
            "enabledRuleIds":[],
            "extendedEnabledRuleIds":["B89_PII_PAYMENT_CARD_LUHN"]
        }"#,
    );
    let policy =
        load_policy(&policy_path, &[starter_rules(), validated_rules()])
            .unwrap();
    let outcome = scan_file(&policy, &file_path, "PC-TEST-01");
    assert_eq!(outcome.events.len(), 1);
    assert_eq!(
        outcome.events[0].yara_rule_id.as_deref(),
        Some("B89_PII_PAYMENT_CARD_LUHN")
    );
    let blob = event_blob(&outcome.events);
    assert!(!blob.contains("4111111111111111"));
    assert!(!blob.contains("tarjeta.txt"));
}

#[test]
fn fingerprint_match_uses_the_same_event_shape() {
    let temp = TempDir::new().unwrap();
    let file_path = temp.path().join("copia-exacta.bin");
    fs::write(&file_path, b"registered-document").unwrap();
    let digest = hex_sha256(b"registered-document");

    let policy_path = write_policy(
        &temp,
        &format!(
            r#"{{"policyVersion":"1.0.0","enabledRuleIds":[],"fingerprintsSha256":["{digest}"]}}"#
        ),
    );
    let policy = load_policy(&policy_path, &[starter_rules()]).unwrap();
    let outcome = scan_file(&policy, &file_path, "PC-TEST-01");
    assert_eq!(outcome.events.len(), 1);
    assert_eq!(
        outcome.events[0].yara_rule_id.as_deref(),
        Some("B89_DLP_EXACT_FILE_FINGERPRINT")
    );
    let blob = event_blob(&outcome.events);
    assert!(!blob.contains("copia-exacta.bin"));
    assert!(!blob.contains("registered-document"));
}

#[test]
fn clean_file_emits_no_event() {
    let temp = TempDir::new().unwrap();
    let file_path = temp.path().join("nota.txt");
    fs::write(&file_path, "hola\n").unwrap();
    let policy_path = write_policy(&temp, r#"{"policyVersion":"1.0.0"}"#);
    let policy = load_policy(&policy_path, &[starter_rules()]).unwrap();
    let outcome = scan_file(&policy, &file_path, "PC-TEST-01");
    assert!(outcome.events.is_empty());
}

#[test]
fn unsupported_rule_id_is_rejected() {
    let document = PolicyDocument {
        policy_version: "1.0.0".into(),
        enabled_rule_ids: Some(vec!["NOT_A_RULE".into()]),
        extended_enabled_rule_ids: vec![],
        detect_only_rule_ids: vec![],
        fingerprints_sha256: vec![],
    };
    match rabbitdlp_agent::load_policy_document(&document, &[starter_rules()])
    {
        Ok(_) => panic!("unsupported rule id must be rejected"),
        Err(error) => assert!(error.to_string().contains("unsupported rule")),
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .as_slice()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
