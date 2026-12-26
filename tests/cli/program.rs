use majik_license::cli::{
    run_program, AcceptCliOptions, CliError, CliResult, CollectCliOptions, DefaultCliHandlers,
    DraftValidateCliOptions, EntitlementsCliOptions, FinalizeCliOptions, InspectCliOptions,
    IssueCliOptions, MajikLicenseCliHandlers, VerifyCliOptions,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::sync::Mutex;

#[derive(Default)]
struct Recorder {
    calls: Mutex<Vec<(String, Value)>>,
}

impl Recorder {
    fn record<T: Serialize>(&self, name: &str, options: T) -> Result<CliResult, CliError> {
        self.calls
            .lock()
            .unwrap()
            .push((name.to_owned(), serde_json::to_value(options).unwrap()));
        Ok(CliResult::success(name, json!({}), "ok"))
    }

    fn calls(&self) -> Vec<(String, Value)> {
        self.calls.lock().unwrap().clone()
    }
}

impl MajikLicenseCliHandlers for Recorder {
    fn validate_draft(&self, options: DraftValidateCliOptions) -> Result<CliResult, CliError> {
        self.record("draft validate", options)
    }
    fn issue(&self, options: IssueCliOptions) -> Result<CliResult, CliError> {
        self.record("issue", options)
    }
    fn accept(&self, options: AcceptCliOptions) -> Result<CliResult, CliError> {
        self.record("accept", options)
    }
    fn collect(&self, options: CollectCliOptions) -> Result<CliResult, CliError> {
        self.record("collect", options)
    }
    fn finalize(&self, options: FinalizeCliOptions) -> Result<CliResult, CliError> {
        self.record("finalize", options)
    }
    fn inspect(&self, options: InspectCliOptions) -> Result<CliResult, CliError> {
        self.record("inspect", options)
    }
    fn verify(&self, options: VerifyCliOptions) -> Result<CliResult, CliError> {
        self.record("verify", options)
    }
    fn entitlements(&self, options: EntitlementsCliOptions) -> Result<CliResult, CliError> {
        self.record("entitlements", options)
    }
}

#[test]
fn dispatches_draft_validation_through_an_injectable_operation() {
    let handlers = Recorder::default();
    let code = run_program(
        ["mjklic", "draft", "validate", "./draft.json", "--json"],
        &handlers,
    );
    assert_eq!(code, 0);
    assert_eq!(
        handlers.calls(),
        vec![(
            "draft validate".to_owned(),
            json!({"inputPath":"./draft.json"})
        )]
    );
}

#[test]
fn exposes_the_full_issuer_recipient_lifecycle_command_surface() {
    let handlers = Recorder::default();
    assert_eq!(
        run_program(
            [
                "mjklic",
                "issue",
                "./draft.json",
                "--issuer-key",
                "./issuer.mjkkey",
                "--output",
                "./pending.mjklic"
            ],
            &handlers
        ),
        0
    );
    assert_eq!(
        run_program(
            [
                "mjklic",
                "accept",
                "./pending.mjklic",
                "--subject",
                "subject-1",
                "--audience",
                "com.publisher.desktop",
                "--key",
                "./recipient.mjkkey",
                "--trust-store",
                "./publisher-trust.json",
                "--output",
                "./accepted.mjklic"
            ],
            &handlers
        ),
        0
    );
    assert_eq!(
        run_program(
            [
                "mjklic",
                "collect",
                "./pending.mjklic",
                "./accepted.mjklic",
                "--issuer-key",
                "./issuer.mjkkey",
                "--output",
                "./collected.mjklic"
            ],
            &handlers
        ),
        0
    );
    assert_eq!(
        run_program(
            [
                "mjklic",
                "finalize",
                "./collected.mjklic",
                "--issuer-key",
                "./issuer.mjkkey",
                "--output",
                "./final.mjklic"
            ],
            &handlers
        ),
        0
    );

    let calls = handlers.calls();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0].0, "issue");
    assert_eq!(
        calls[0].1,
        json!({
            "draftPath":"./draft.json",
            "issuerKeyPath":"./issuer.mjkkey",
            "outputPath":"./pending.mjklic"
        })
    );
    assert_eq!(
        calls[1].1,
        json!({
            "pendingPath":"./pending.mjklic",
            "subjectId":"subject-1",
            "audience":"com.publisher.desktop",
            "keyPath":"./recipient.mjkkey",
            "trustStorePath":"./publisher-trust.json",
            "outputPath":"./accepted.mjklic"
        })
    );
    assert_eq!(
        calls[2].1,
        json!({
            "currentPendingPath":"./pending.mjklic",
            "recipientResponsePath":"./accepted.mjklic",
            "issuerKeyPath":"./issuer.mjkkey",
            "outputPath":"./collected.mjklic"
        })
    );
    assert_eq!(
        calls[3].1,
        json!({
            "pendingPath":"./collected.mjklic",
            "issuerKeyPath":"./issuer.mjkkey",
            "outputPath":"./final.mjklic"
        })
    );
}

#[test]
fn requires_audience_and_independent_trust_for_acceptance_and_issuer_context_for_collection() {
    let handlers = Recorder::default();
    assert_eq!(
        run_program(
            [
                "mjklic",
                "accept",
                "pending.mjklic",
                "--subject",
                "subject-1",
                "--key",
                "recipient.mjkkey",
                "--trust-store",
                "publishers.json",
                "--output",
                "accepted.mjklic"
            ],
            &handlers
        ),
        2
    );
    assert_eq!(
        run_program(
            [
                "mjklic",
                "collect",
                "pending.mjklic",
                "accepted.mjklic",
                "--output",
                "collected.mjklic"
            ],
            &handlers
        ),
        2
    );
    assert!(handlers.calls().is_empty());
}

#[test]
fn dispatches_inspect_verify_and_entitlement_commands() {
    let handlers = Recorder::default();
    assert_eq!(
        run_program(["mjklic", "inspect", "license.mjklic"], &handlers),
        0
    );
    assert_eq!(
        run_program(
            [
                "mjklic",
                "verify",
                "license.mjklic",
                "--trust-store",
                "./trusted-issuers.json",
                "--audience",
                "com.publisher.desktop",
                "--activation-receipt",
                "./receipt.json",
                "--json"
            ],
            &handlers
        ),
        0
    );
    assert_eq!(
        run_program(
            [
                "mjklic",
                "entitlements",
                "license.mjklic",
                "--trust-store",
                "./trusted-issuers.json",
                "--subject",
                "subject-1",
                "--activation-receipt",
                "./receipt.json"
            ],
            &handlers
        ),
        0
    );

    let calls = handlers.calls();
    assert_eq!(
        calls[0],
        ("inspect".to_owned(), json!({"inputPath":"license.mjklic"}))
    );
    assert_eq!(
        calls[1].1,
        json!({
            "inputPath":"license.mjklic",
            "trustStorePath":"./trusted-issuers.json",
            "audience":"com.publisher.desktop",
            "subjectId":null,
            "activationReceiptPath":"./receipt.json"
        })
    );
    assert_eq!(
        calls[2].1,
        json!({
            "inputPath":"license.mjklic",
            "trustStorePath":"./trusted-issuers.json",
            "audience":null,
            "subjectId":"subject-1",
            "activationReceiptPath":"./receipt.json"
        })
    );
}

#[test]
fn exposes_help_and_version_without_executing_license_operations() {
    let handlers = Recorder::default();
    assert_eq!(run_program(["mjklic", "--version"], &handlers), 0);
    assert_eq!(run_program(["mjklic", "--help"], &handlers), 0);
    assert!(handlers.calls().is_empty());
}

#[test]
fn default_handlers_validate_drafts_and_inspect_without_claiming_authenticity() {
    let directory = tempfile::tempdir().unwrap();
    let draft_path = directory.path().join("draft.json");
    let mut draft = crate::phase4_fixture::draft_claims("cli-default-draft");
    draft["schema"] = json!("MJKLIC-PAYLOAD");
    draft["schemaVersion"] = json!(1);
    std::fs::write(&draft_path, serde_json::to_vec(&draft).unwrap()).unwrap();

    let handlers = DefaultCliHandlers;
    let validated = handlers
        .validate_draft(DraftValidateCliOptions {
            input_path: draft_path,
        })
        .unwrap();
    assert!(validated.ok);
    assert_eq!(
        validated.data.as_ref().unwrap()["licenseId"],
        "cli-default-draft"
    );

    let factory = majik_license::factory::MajikLicenseFactory::new(
        majik_license::factory::LicenseDocumentCodecs::default(),
    )
    .unwrap();
    let license = factory
        .from_json(&crate::phase4_fixture::pending_document())
        .unwrap();
    let license_path = directory.path().join("pending.mjklic");
    std::fs::write(&license_path, factory.to_cbor(&license).unwrap()).unwrap();

    let inspected = handlers
        .inspect(InspectCliOptions {
            input_path: license_path,
        })
        .unwrap();
    assert!(inspected.ok);
    let data = inspected.data.unwrap();
    assert_eq!(data["format"], "MJKLIC");
    assert_eq!(data["verificationStatus"], "unverified");
    assert_eq!(data["lifecycleState"], "pending");
}

#[test]
fn default_handlers_distinguish_lifecycle_provider_from_verifier_setup() {
    let handlers = DefaultCliHandlers;
    let lifecycle = handlers
        .issue(IssueCliOptions {
            draft_path: "draft.json".into(),
            issuer_key_path: "issuer-key".to_owned(),
            output_path: "license.mjklic".into(),
        })
        .unwrap();
    assert!(!lifecycle.ok);
    assert_eq!(
        lifecycle.code.as_deref(),
        Some("CLI_PROVIDER_NOT_CONFIGURED")
    );

    let verification = handlers
        .verify(VerifyCliOptions {
            input_path: "license.mjklic".into(),
            trust_store_path: "issuers.json".to_owned(),
            audience: None,
            subject_id: None,
            activation_receipt_path: None,
        })
        .unwrap();
    assert!(!verification.ok);
    assert_eq!(
        verification.code.as_deref(),
        Some("CLI_VERIFIER_NOT_CONFIGURED")
    );
}

#[test]
fn default_inspection_rejects_missing_and_malformed_documents() {
    let directory = tempfile::tempdir().unwrap();
    let handlers = DefaultCliHandlers;

    let missing = handlers
        .inspect(InspectCliOptions {
            input_path: directory.path().join("missing.mjklic"),
        })
        .unwrap_err();
    assert_eq!(missing.code, "CLI_FILE_READ_FAILED");

    let malformed_path = directory.path().join("malformed.mjklic");
    std::fs::write(&malformed_path, [0xff]).unwrap();
    let malformed = handlers
        .inspect(InspectCliOptions {
            input_path: malformed_path,
        })
        .unwrap_err();
    assert_eq!(malformed.code, "MJKLIC_DOCUMENT_INVALID");
}
