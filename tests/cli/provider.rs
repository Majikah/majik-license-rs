use majik_license::cli::{
    dispatch_provider_request, load_cli_handlers, validate_provider_handshake, DefaultCliHandlers,
    MajikLicenseCliHandlers, ProcessCliHandlers, PROVIDER_PROTOCOL, PROVIDER_PROTOCOL_VERSION,
};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::fs;

#[test]
fn accepts_a_complete_versioned_provider_handler_set() {
    let value = json!({
        "protocol": PROVIDER_PROTOCOL,
        "version": PROVIDER_PROTOCOL_VERSION,
        "handlers": [
            "validateDraft", "issue", "accept", "collect",
            "finalize", "inspect", "verify", "entitlements"
        ]
    });
    let handshake = validate_provider_handshake(&value).unwrap();
    assert_eq!(handshake.handlers.len(), 8);
}

#[test]
fn rejects_provider_modules_that_omit_handlers_or_duplicate_exports() {
    let incomplete = json!({
        "protocol": PROVIDER_PROTOCOL,
        "version": PROVIDER_PROTOCOL_VERSION,
        "handlers": ["issue", "inspect"]
    });
    assert!(validate_provider_handshake(&incomplete).is_err());

    let duplicate = json!({
        "protocol": PROVIDER_PROTOCOL,
        "version": PROVIDER_PROTOCOL_VERSION,
        "handlers": [
            "validateDraft", "issue", "accept", "collect",
            "finalize", "inspect", "verify", "entitlements", "issue"
        ]
    });
    assert!(validate_provider_handshake(&duplicate).is_err());
}

#[test]
fn uses_safe_defaults_when_no_provider_is_configured() {
    let handlers = load_cli_handlers(Some(OsString::new())).unwrap();
    let result = handlers
        .verify(majik_license::cli::VerifyCliOptions {
            input_path: "license.mjklic".into(),
            trust_store_path: "trust.json".to_owned(),
            audience: None,
            subject_id: None,
            activation_receipt_path: None,
        })
        .unwrap();
    assert!(!result.ok);
    assert_eq!(result.code.as_deref(), Some("CLI_VERIFIER_NOT_CONFIGURED"));
}

#[test]
fn loads_and_invokes_a_host_provider_executable_without_a_shell() {
    let executable = OsString::from(env!("CARGO_BIN_EXE_mjklic"));
    let provider = ProcessCliHandlers::load(executable).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let input_path = directory.path().join("draft.json");
    let mut draft = crate::phase4_fixture::draft_claims("provider-draft");
    draft["schema"] = json!("MJKLIC-PAYLOAD");
    draft["schemaVersion"] = json!(1);
    fs::write(&input_path, serde_json::to_vec(&draft).unwrap()).unwrap();

    let result = provider
        .validate_draft(majik_license::cli::DraftValidateCliOptions { input_path })
        .unwrap();
    assert!(result.ok);
    assert_eq!(result.command, "draft validate");
}

#[test]
fn provider_protocol_dispatches_handshake_without_running_a_license_operation() {
    let response = dispatch_provider_request(
        &DefaultCliHandlers,
        &json!({
            "protocol": PROVIDER_PROTOCOL,
            "version": PROVIDER_PROTOCOL_VERSION,
            "operation": "handshake",
            "options": null
        }),
    )
    .unwrap();
    assert_eq!(response["handlers"].as_array().unwrap().len(), 8);
}


#[test]
fn rejects_provider_values_that_exceed_string_depth_or_node_limits() {
    let oversized_handler = json!({
        "protocol": PROVIDER_PROTOCOL,
        "version": PROVIDER_PROTOCOL_VERSION,
        "handlers": [ "x".repeat(4097) ]
    });
    assert!(validate_provider_handshake(&oversized_handler).is_err());

    let too_many_handlers = json!({
        "protocol": PROVIDER_PROTOCOL,
        "version": PROVIDER_PROTOCOL_VERSION,
        "handlers": (0..33).map(|index| format!("handler{index}")).collect::<Vec<_>>()
    });
    assert!(validate_provider_handshake(&too_many_handlers).is_err());

    let mut nested = Value::Null;
    for _ in 0..14 {
        nested = json!({ "nested": nested });
    }
    let request = json!({
        "protocol": PROVIDER_PROTOCOL,
        "version": PROVIDER_PROTOCOL_VERSION,
        "operation": "validateDraft",
        "options": nested
    });
    let error = dispatch_provider_request(&DefaultCliHandlers, &request).unwrap_err();
    assert_eq!(error.code, "CLI_PROVIDER_PROTOCOL_INVALID");
}
