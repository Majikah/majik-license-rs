use crate::phase4_fixture;
use majik_license::cli::{
    create_lifecycle_cli_handlers, CliError, CliIssuerResolverRequest, CliRecipientContext,
    CliRecipientResolverRequest, CliVerifier, CliVerifierResolverRequest, LifecycleCliDependencies,
    MajikLicenseCliHandlers,
};
use majik_license::core::model::MajikLicense;
use majik_license::core::types::activation::ActivationStatus;
use majik_license::core::types::options::VerificationOptions;
use majik_license::core::types::result::{
    VerificationCheck, VerificationCheckStatus, VerificationChecks, VerificationIssue,
    VerificationResult,
};
use majik_license::factory::{LicenseDocumentCodecs, MajikLicenseFactory};
use majik_license::issuer::MajikLicenseIssuerPort;
use std::fs;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

#[derive(Clone)]
struct FakeVerifier {
    result: VerificationResult,
    calls: Arc<AtomicUsize>,
}

impl CliVerifier for FakeVerifier {
    fn verify_detailed(
        &self,
        _license: &MajikLicense,
        _options: &VerificationOptions,
    ) -> VerificationResult {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.result.clone()
    }
}

struct FakeDependencies {
    result: VerificationResult,
    calls: Arc<AtomicUsize>,
    missing_verifier: bool,
}

impl LifecycleCliDependencies for FakeDependencies {
    fn resolve_issuer(
        &self,
        _request: &CliIssuerResolverRequest,
    ) -> Result<Box<dyn MajikLicenseIssuerPort>, CliError> {
        Err(CliError::new(
            "unused",
            "issuer resolver must not be called",
        ))
    }

    fn resolve_recipient(
        &self,
        _request: &CliRecipientResolverRequest,
    ) -> Result<CliRecipientContext, CliError> {
        Err(CliError::new(
            "unused",
            "recipient resolver must not be called",
        ))
    }

    fn resolve_verifier(
        &self,
        _request: &CliVerifierResolverRequest,
    ) -> Result<Box<dyn CliVerifier + '_>, CliError> {
        if self.missing_verifier {
            return Err(CliError::new(
                "CLI_VERIFIER_NOT_CONFIGURED",
                "independent issuer trust is not configured",
            ));
        }
        Ok(Box::new(FakeVerifier {
            result: self.result.clone(),
            calls: self.calls.clone(),
        }))
    }
}

fn result(usable: bool, activation_status: ActivationStatus) -> VerificationResult {
    VerificationResult {
        valid: true,
        finalized: true,
        activation_status,
        usable,
        checks: VerificationChecks {
            structure: VerificationCheckStatus::Passed,
            version: VerificationCheckStatus::Passed,
            issuer_trust: VerificationCheckStatus::Passed,
            issuer_signature: VerificationCheckStatus::Passed,
            algorithm_policy: VerificationCheckStatus::Passed,
            recipient_acceptance: VerificationCheckStatus::NotApplicable,
            validity: VerificationCheckStatus::Passed,
            audience: VerificationCheckStatus::Passed,
            subject: VerificationCheckStatus::Passed,
            constraints: VerificationCheckStatus::Passed,
            seal: VerificationCheckStatus::Passed,
            finalization_attestation: VerificationCheckStatus::Passed,
            activation: if usable {
                VerificationCheckStatus::NotApplicable
            } else {
                VerificationCheckStatus::Failed
            },
            revocation: VerificationCheckStatus::NotApplicable,
            device: VerificationCheckStatus::NotApplicable,
            extensions: VerificationCheckStatus::NotApplicable,
        },
        issues: if usable {
            Vec::new()
        } else {
            vec![VerificationIssue {
                code: "ACTIVATION_REQUIRED".to_owned(),
                message: "Activation must be completed before entitlements are usable.".to_owned(),
                check: VerificationCheck::Activation,
                context: None,
            }]
        },
    }
}

fn handlers(
    directory: &std::path::Path,
    verification: VerificationResult,
    missing_verifier: bool,
) -> (
    impl MajikLicenseCliHandlers,
    Arc<AtomicUsize>,
    std::path::PathBuf,
) {
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();
    let license = factory
        .from_json(&phase4_fixture::pending_document())
        .unwrap();
    let input = directory.join("license.mjklic");
    fs::write(&input, factory.to_cbor(&license).unwrap()).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let dependencies = Arc::new(FakeDependencies {
        result: verification,
        calls: calls.clone(),
        missing_verifier,
    });
    (
        create_lifecycle_cli_handlers(factory, dependencies),
        calls,
        input,
    )
}

#[test]
fn verifies_a_parsed_license_with_an_independently_resolved_verifier() {
    let directory = tempfile::tempdir().unwrap();
    let (handlers, calls, input_path) = handlers(
        directory.path(),
        result(true, ActivationStatus::NotRequired),
        false,
    );
    let output = handlers
        .verify(majik_license::cli::VerifyCliOptions {
            input_path,
            trust_store_path: "./trust/publishers.json".to_owned(),
            audience: Some("com.publisher.desktop".to_owned()),
            subject_id: Some("subject-001".to_owned()),
            activation_receipt_path: None,
        })
        .unwrap();
    assert!(output.ok);
    assert_eq!(output.command, "verify");
    assert!(output
        .data
        .as_ref()
        .and_then(|data| data["verification"]["usable"].as_bool())
        .unwrap_or(false));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn lists_entitlements_only_after_a_usable_verification_result() {
    let directory = tempfile::tempdir().unwrap();
    let (handlers, calls, input_path) = handlers(
        directory.path(),
        result(true, ActivationStatus::NotRequired),
        false,
    );
    let output = handlers
        .entitlements(majik_license::cli::EntitlementsCliOptions {
            input_path,
            trust_store_path: "./trust/publishers.json".to_owned(),
            audience: Some("com.publisher.desktop".to_owned()),
            subject_id: Some("subject-001".to_owned()),
            activation_receipt_path: None,
        })
        .unwrap();
    assert!(output.ok);
    assert_eq!(
        output.data.as_ref().unwrap()["entitlements"][0]["name"],
        "feature.premium"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn does_not_expose_entitlements_while_activation_is_required() {
    let directory = tempfile::tempdir().unwrap();
    let (handlers, calls, input_path) = handlers(
        directory.path(),
        result(false, ActivationStatus::Required),
        false,
    );
    let output = handlers
        .entitlements(majik_license::cli::EntitlementsCliOptions {
            input_path,
            trust_store_path: "./trust/publishers.json".to_owned(),
            audience: None,
            subject_id: Some("subject-001".to_owned()),
            activation_receipt_path: None,
        })
        .unwrap();
    assert!(!output.ok);
    assert_eq!(output.code.as_deref(), Some("ACTIVATION_REQUIRED"));
    assert!(output.data.is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn rejects_malformed_detached_activation_receipt_before_verification() {
    let directory = tempfile::tempdir().unwrap();
    let (handlers, calls, input_path) = handlers(
        directory.path(),
        result(true, ActivationStatus::NotRequired),
        false,
    );
    let receipt_path = directory.path().join("activation-receipt.json");
    fs::write(
        &receipt_path,
        br#"{"format":"MJKLIC-ACTIVATION-RECEIPT","version":1,"statement":{},"authoritySignature":{}}"#,
    ).unwrap();

    let error = handlers
        .verify(majik_license::cli::VerifyCliOptions {
            input_path,
            trust_store_path: "./trust/publishers.json".to_owned(),
            audience: None,
            subject_id: None,
            activation_receipt_path: Some(receipt_path),
        })
        .unwrap_err();
    assert_eq!(error.code, "ACTIVATION_RECEIPT_INVALID");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn fails_closed_when_the_host_has_not_configured_a_verifier_resolver() {
    let directory = tempfile::tempdir().unwrap();
    let (handlers, calls, input_path) = handlers(
        directory.path(),
        result(true, ActivationStatus::NotRequired),
        true,
    );
    let output = handlers
        .verify(majik_license::cli::VerifyCliOptions {
            input_path,
            trust_store_path: "./trust/publishers.json".to_owned(),
            audience: None,
            subject_id: None,
            activation_receipt_path: None,
        })
        .unwrap();
    assert!(!output.ok);
    assert_eq!(output.code.as_deref(), Some("CLI_VERIFIER_NOT_CONFIGURED"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
