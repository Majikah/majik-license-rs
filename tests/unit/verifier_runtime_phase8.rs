use jiff::Timestamp;
use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
use majik_license::adapters::majik_key::{
    MajikKeyProvider, MajikKeyProviderAdapter, MajikKeyProviderAdapterOptions, SharedMajikKey,
};
use majik_license::adapters::majik_signature::MajikSignatureV2Adapter;
use majik_license::core::cbor::{CborV1Codec, DeterministicCborCodec};
use majik_license::core::types::extensions::{
    CriticalExtensionEvaluationContext, CriticalExtensionEvaluationResult,
    CriticalExtensionEvaluator, LicenseExtension,
};
use majik_license::core::types::issuer::{
    IssuerTrustProvider, TrustedIssuerKey, TrustedIssuerKeyStatus,
};
use majik_license::core::types::options::VerificationOptions;
use majik_license::core::types::revocation::{
    RevocationCheckContext, RevocationProvider, RevocationStatus, RevocationStatusValue,
};
use majik_license::factory::{LicenseDocumentCodecs, MajikLicenseFactory};
use majik_license::issuer::{
    IssueOptions, MajikLicenseIssuerPort, MajikLicenseIssuerV1Service,
    MajikLicenseIssuerV1ServiceOptions,
};
use majik_license::runtime::MajikLicenseRuntime;
use majik_license::verifier::{
    LicenseVerificationInput, MajikLicenseVerifierV1Service, MajikLicenseVerifierV1ServiceOptions,
};
use serde_json::json;
use std::error::Error;
use std::sync::{Arc, Mutex};

fn algorithms() -> Vec<String> {
    majik_signature::DEFAULT_SIGNATURE_ALGORITHMS
        .iter()
        .map(|algorithm| (*algorithm).to_owned())
        .collect()
}

fn create_key(label: &str) -> SharedMajikKey {
    let mnemonic = MajikKey::generate_mnemonic(128, MnemonicLanguage::default()).unwrap();
    Arc::new(Mutex::new(
        MajikKey::create(
            &mnemonic,
            "majik-license-phase8-verifier-test",
            Some(label),
            &MajikKeyCreateOptions::default(),
        )
        .unwrap(),
    ))
}

fn timestamp_after(value: &str, seconds: i64) -> String {
    let parsed = value.parse::<Timestamp>().unwrap();
    format!(
        "{:.3}",
        Timestamp::from_second(parsed.as_second() + seconds).unwrap()
    )
}

fn make_license(
    license_id: &str,
    with_revocation: bool,
    with_critical_extension: bool,
    activation_required: bool,
) -> (
    MajikLicenseFactory,
    Arc<dyn DeterministicCborCodec>,
    majik_license::core::model::MajikLicense,
    TrustedIssuerKey,
) {
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();
    let cbor: Arc<dyn DeterministicCborCodec> = Arc::new(CborV1Codec::new());
    let issuer_key = create_key("phase 8 issuer");
    let issuer_fingerprint = issuer_key.lock().unwrap().fingerprint().to_owned();
    let provider_key = issuer_key.clone();
    let key_provider = MajikKeyProviderAdapter::new(
        move |_| Some(provider_key.clone()),
        MajikKeyProviderAdapterOptions {
            algorithms: Some(algorithms()),
            allow_experimental: false,
        },
    )
    .unwrap();
    let issuer_binding = key_provider
        .get_subject_key_bindings("issuer")
        .unwrap()
        .remove(0);

    let issued_at = format!("{:.3}", Timestamp::now());
    let mut claims = json!({
        "schema": "MJKLIC-PAYLOAD",
        "schemaVersion": 1,
        "licenseId": license_id,
        "issuer": {
            "issuerId": "publisher.example",
            "keyId": "issuer-key",
            "signerId": issuer_fingerprint
        },
        "audience": ["com.example.application"],
        "subjects": [{"subjectId": "subject-001"}],
        "entitlements": [{
            "name": "feature.premium",
            "scope": {"kind": "license"},
            "quantity": 5
        }],
        "validity": {
            "issuedAt": issued_at,
            "expiresAt": timestamp_after(&issued_at, 3600)
        },
        "acceptancePolicy": {"mode": "none"},
        "activationPolicy": {
            "mode": if activation_required { "required" } else { "none" }
        }
    });
    if with_revocation {
        claims["revocation"] = json!({"revocationId": format!("revocation-{license_id}")});
    }
    if with_critical_extension {
        claims["extensions"] = json!([{
            "namespace": "com.example.policy",
            "critical": true,
            "value": {"enabled": true}
        }]);
    }
    let draft = factory.create_draft(&claims).unwrap();
    let issuer_signature = Arc::new(MajikSignatureV2Adapter::with_signing_key(
        issuer_key.clone(),
        cbor.clone(),
    ));
    let issuer = MajikLicenseIssuerV1Service::new(MajikLicenseIssuerV1ServiceOptions {
        issuer_id: "publisher.example".to_owned(),
        issuer_key_id: "issuer-key".to_owned(),
        signing_key: issuer_key,
        factory: factory.clone(),
        cbor: cbor.clone(),
        signature_adapter: issuer_signature,
        allow_experimental: false,
        subject_enrollment_state_provider: None,
    })
    .unwrap();
    let license = issuer.issue(&draft, &IssueOptions::default()).unwrap();
    let trusted = TrustedIssuerKey {
        issuer_id: "publisher.example".to_owned(),
        key_id: "issuer-key".to_owned(),
        signer_id: issuer_fingerprint,
        keys: issuer_binding.keys,
        not_before: None,
        expires_at: None,
        status: TrustedIssuerKeyStatus::Active,
    };
    (factory, cbor, license, trusted)
}

struct StaticIssuerTrust(TrustedIssuerKey);

impl IssuerTrustProvider for StaticIssuerTrust {
    fn resolve(
        &self,
        issuer_id: &str,
        key_id: &str,
    ) -> Result<Option<TrustedIssuerKey>, Box<dyn Error + Send + Sync + 'static>> {
        if self.0.issuer_id == issuer_id && self.0.key_id == key_id {
            Ok(Some(self.0.clone()))
        } else {
            Ok(None)
        }
    }
}

struct StaticRevocationStatus(RevocationStatus);

impl RevocationProvider for StaticRevocationStatus {
    fn check(
        &self,
        _reference: &majik_license::core::types::revocation::RevocationReference,
        _context: &RevocationCheckContext,
    ) -> Result<RevocationStatus, Box<dyn Error + Send + Sync + 'static>> {
        Ok(self.0.clone())
    }
}

struct AcceptCriticalExtension;

impl CriticalExtensionEvaluator for AcceptCriticalExtension {
    fn supports(&self, namespace: &str) -> Result<bool, Box<dyn Error + Send + Sync + 'static>> {
        Ok(namespace == "com.example.policy")
    }

    fn evaluate(
        &self,
        _extension: &LicenseExtension,
        _context: &CriticalExtensionEvaluationContext,
    ) -> Result<CriticalExtensionEvaluationResult, Box<dyn Error + Send + Sync + 'static>> {
        Ok(CriticalExtensionEvaluationResult {
            valid: true,
            reason_code: None,
        })
    }
}

struct RejectingCriticalExtensionSupport;

impl CriticalExtensionEvaluator for RejectingCriticalExtensionSupport {
    fn supports(&self, _namespace: &str) -> Result<bool, Box<dyn Error + Send + Sync + 'static>> {
        Err(Box::new(std::io::Error::other(
            "extension lookup unavailable",
        )))
    }

    fn evaluate(
        &self,
        _extension: &LicenseExtension,
        _context: &CriticalExtensionEvaluationContext,
    ) -> Result<CriticalExtensionEvaluationResult, Box<dyn Error + Send + Sync + 'static>> {
        unreachable!("evaluation must not run when capability lookup fails")
    }
}

fn verification_options(now: String) -> VerificationOptions {
    VerificationOptions {
        audience: Some("com.example.application".to_owned()),
        subject_id: Some("subject-001".to_owned()),
        now: Some(now),
        ..VerificationOptions::default()
    }
}

#[test]
fn full_verifier_checks_independent_issuer_trust_signature_seal_and_finalization() {
    let (factory, cbor, license, trusted) =
        make_license("phase8-authenticity", false, false, false);
    let trust = StaticIssuerTrust(trusted.clone());
    let signature = MajikSignatureV2Adapter::new(cbor.clone());
    let verifier = MajikLicenseVerifierV1Service::new(MajikLicenseVerifierV1ServiceOptions {
        factory: &factory,
        cbor: cbor.as_ref(),
        signature: &signature,
        issuer_trust: &trust,
        activation_receipt_verifier: None,
        revocation_provider: None,
        critical_extension_evaluator: None,
        subject_session_state: None,
        device_key_registry: None,
        device_proof_state: None,
        allow_experimental: false,
    });
    let options = verification_options(format!("{:.3}", Timestamp::now()));
    let result = verifier.verify_detailed(LicenseVerificationInput::License(&license), &options);

    assert!(result.valid, "{:?}", result.issues);
    assert!(result.finalized);
    assert!(result.usable);
    assert_eq!(
        result.checks.issuer_trust,
        majik_license::core::types::result::VerificationCheckStatus::Passed
    );
    assert_eq!(
        result.checks.issuer_signature,
        majik_license::core::types::result::VerificationCheckStatus::Passed
    );
    assert_eq!(
        result.checks.seal,
        majik_license::core::types::result::VerificationCheckStatus::Passed
    );
    assert_eq!(
        result.checks.finalization_attestation,
        majik_license::core::types::result::VerificationCheckStatus::Passed
    );
}

#[test]
fn full_verifier_rejects_revoked_issuer_keys_even_when_the_document_contains_keys() {
    let (factory, cbor, license, mut trusted) =
        make_license("phase8-revoked-issuer", false, false, false);
    trusted.status = TrustedIssuerKeyStatus::Revoked;
    let trust = StaticIssuerTrust(trusted);
    let signature = MajikSignatureV2Adapter::new(cbor.clone());
    let verifier = MajikLicenseVerifierV1Service::new(MajikLicenseVerifierV1ServiceOptions {
        factory: &factory,
        cbor: cbor.as_ref(),
        signature: &signature,
        issuer_trust: &trust,
        activation_receipt_verifier: None,
        revocation_provider: None,
        critical_extension_evaluator: None,
        subject_session_state: None,
        device_key_registry: None,
        device_proof_state: None,
        allow_experimental: false,
    });
    let result = verifier.verify_detailed(
        LicenseVerificationInput::License(&license),
        &verification_options(format!("{:.3}", Timestamp::now())),
    );

    assert!(!result.valid);
    assert!(result
        .issues
        .iter()
        .any(|issue| issue.code == "ISSUER_KEY_REVOKED"));
    assert_eq!(
        result.checks.issuer_signature,
        majik_license::core::types::result::VerificationCheckStatus::NotApplicable
    );
}

#[test]
fn revocation_check_requires_fresh_identity_bound_good_evidence() {
    let (factory, cbor, license, trusted) =
        make_license("phase8-revocation-good", true, false, false);
    let now = Timestamp::now();
    let now_text = format!("{now:.3}");
    let checked_at = format!(
        "{:.3}",
        Timestamp::from_second(now.as_second() - 30).unwrap()
    );
    let expires_at = format!(
        "{:.3}",
        Timestamp::from_second(now.as_second() + 120).unwrap()
    );
    let reference_id = license
        .payload()
        .revocation
        .as_ref()
        .unwrap()
        .revocation_id
        .clone();
    let provider = StaticRevocationStatus(RevocationStatus {
        revocation_id: reference_id,
        license_id: license.payload().license_id.clone(),
        issuer_id: license.payload().issuer.issuer_id.clone(),
        status: RevocationStatusValue::Good,
        checked_at,
        expires_at,
    });
    let trust = StaticIssuerTrust(trusted);
    let signature = MajikSignatureV2Adapter::new(cbor.clone());
    let verifier = MajikLicenseVerifierV1Service::new(MajikLicenseVerifierV1ServiceOptions {
        factory: &factory,
        cbor: cbor.as_ref(),
        signature: &signature,
        issuer_trust: &trust,
        activation_receipt_verifier: None,
        revocation_provider: Some(&provider),
        critical_extension_evaluator: None,
        subject_session_state: None,
        device_key_registry: None,
        device_proof_state: None,
        allow_experimental: false,
    });
    let result = verifier.verify_detailed(
        LicenseVerificationInput::License(&license),
        &verification_options(now_text),
    );

    assert!(result.valid, "{:?}", result.issues);
    assert_eq!(
        result.checks.revocation,
        majik_license::core::types::result::VerificationCheckStatus::Passed
    );
}

#[test]
fn stale_revocation_evidence_fails_closed() {
    let (factory, cbor, license, trusted) =
        make_license("phase8-revocation-stale", true, false, false);
    let now = Timestamp::now();
    let now_text = format!("{now:.3}");
    let checked_at = format!(
        "{:.3}",
        Timestamp::from_second(now.as_second() - 600).unwrap()
    );
    let expires_at = format!(
        "{:.3}",
        Timestamp::from_second(now.as_second() + 120).unwrap()
    );
    let provider = StaticRevocationStatus(RevocationStatus {
        revocation_id: license
            .payload()
            .revocation
            .as_ref()
            .unwrap()
            .revocation_id
            .clone(),
        license_id: license.payload().license_id.clone(),
        issuer_id: license.payload().issuer.issuer_id.clone(),
        status: RevocationStatusValue::Good,
        checked_at,
        expires_at,
    });
    let trust = StaticIssuerTrust(trusted);
    let signature = MajikSignatureV2Adapter::new(cbor.clone());
    let verifier = MajikLicenseVerifierV1Service::new(MajikLicenseVerifierV1ServiceOptions {
        factory: &factory,
        cbor: cbor.as_ref(),
        signature: &signature,
        issuer_trust: &trust,
        activation_receipt_verifier: None,
        revocation_provider: Some(&provider),
        critical_extension_evaluator: None,
        subject_session_state: None,
        device_key_registry: None,
        device_proof_state: None,
        allow_experimental: false,
    });
    let result = verifier.verify_detailed(
        LicenseVerificationInput::License(&license),
        &verification_options(now_text),
    );

    assert!(!result.valid);
    assert!(result
        .issues
        .iter()
        .any(|issue| issue.code == "REVOCATION_STATUS_STALE_OR_INVALID"));
    assert!(!result.usable);
}

#[test]
fn critical_extensions_fail_closed_without_a_trusted_evaluator() {
    let (factory, cbor, license, trusted) =
        make_license("phase8-critical-extension", false, true, false);
    let trust = StaticIssuerTrust(trusted);
    let signature = MajikSignatureV2Adapter::new(cbor.clone());
    let verifier = MajikLicenseVerifierV1Service::new(MajikLicenseVerifierV1ServiceOptions {
        factory: &factory,
        cbor: cbor.as_ref(),
        signature: &signature,
        issuer_trust: &trust,
        activation_receipt_verifier: None,
        revocation_provider: None,
        critical_extension_evaluator: None,
        subject_session_state: None,
        device_key_registry: None,
        device_proof_state: None,
        allow_experimental: false,
    });
    let result = verifier.verify_detailed(
        LicenseVerificationInput::License(&license),
        &verification_options(format!("{:.3}", Timestamp::now())),
    );

    assert!(!result.valid);
    assert!(result
        .issues
        .iter()
        .any(|issue| { issue.code == "CRITICAL_EXTENSION_EVALUATOR_UNAVAILABLE" }));
}

#[test]
fn critical_extensions_pass_only_after_supported_evaluation() {
    let (factory, cbor, license, trusted) =
        make_license("phase8-critical-extension-valid", false, true, false);
    let trust = StaticIssuerTrust(trusted);
    let signature = MajikSignatureV2Adapter::new(cbor.clone());
    let evaluator = AcceptCriticalExtension;
    let verifier = MajikLicenseVerifierV1Service::new(MajikLicenseVerifierV1ServiceOptions {
        factory: &factory,
        cbor: cbor.as_ref(),
        signature: &signature,
        issuer_trust: &trust,
        activation_receipt_verifier: None,
        revocation_provider: None,
        critical_extension_evaluator: Some(&evaluator),
        subject_session_state: None,
        device_key_registry: None,
        device_proof_state: None,
        allow_experimental: false,
    });
    let result = verifier.verify_detailed(
        LicenseVerificationInput::License(&license),
        &verification_options(format!("{:.3}", Timestamp::now())),
    );

    assert!(result.valid, "{:?}", result.issues);
    assert_eq!(
        result.checks.extensions,
        majik_license::core::types::result::VerificationCheckStatus::Passed
    );
}

#[test]
fn activation_is_a_separate_usability_gate_and_runtime_never_grants_early() {
    let (factory, cbor, license, trusted) =
        make_license("phase8-runtime-activation", false, false, true);
    let trust = StaticIssuerTrust(trusted);
    let signature = MajikSignatureV2Adapter::new(cbor.clone());
    let verifier = MajikLicenseVerifierV1Service::new(MajikLicenseVerifierV1ServiceOptions {
        factory: &factory,
        cbor: cbor.as_ref(),
        signature: &signature,
        issuer_trust: &trust,
        activation_receipt_verifier: None,
        revocation_provider: None,
        critical_extension_evaluator: None,
        subject_session_state: None,
        device_key_registry: None,
        device_proof_state: None,
        allow_experimental: false,
    });
    let runtime = MajikLicenseRuntime::new(
        &license,
        &verifier,
        verification_options(format!("{:.3}", Timestamp::now())),
    );
    let requirement = majik_license::core::types::entitlement::EntitlementRequirement {
        name: "feature.premium".to_owned(),
        subject_id: Some("subject-001".to_owned()),
        minimum_quantity: Some(1.0),
    };
    let result = runtime.verify_detailed();

    assert!(result.valid);
    assert!(result.finalized);
    assert!(!result.usable);
    assert!(!runtime.has_entitlement(&requirement));

    let mut callback_called = false;
    let protected = runtime.protect(&requirement, || {
        callback_called = true;
        "protected"
    });
    assert!(protected.is_err());
    assert!(!callback_called);
}

#[test]
fn critical_extension_support_lookup_errors_fail_closed() {
    let (factory, cbor, license, trusted) = make_license(
        "phase8-critical-extension-support-error",
        false,
        true,
        false,
    );
    let trust = StaticIssuerTrust(trusted);
    let signature = MajikSignatureV2Adapter::new(cbor.clone());
    let evaluator = RejectingCriticalExtensionSupport;
    let verifier = MajikLicenseVerifierV1Service::new(MajikLicenseVerifierV1ServiceOptions {
        factory: &factory,
        cbor: cbor.as_ref(),
        signature: &signature,
        issuer_trust: &trust,
        activation_receipt_verifier: None,
        revocation_provider: None,
        critical_extension_evaluator: Some(&evaluator),
        subject_session_state: None,
        device_key_registry: None,
        device_proof_state: None,
        allow_experimental: false,
    });
    let result = verifier.verify_detailed(
        LicenseVerificationInput::License(&license),
        &verification_options(format!("{:.3}", Timestamp::now())),
    );

    assert!(!result.valid);
    assert!(result
        .issues
        .iter()
        .any(|issue| issue.code == "CRITICAL_EXTENSION_EVALUATION_FAILED"));
}

#[test]
fn exact_expiry_boundary_is_rejected() {
    let (factory, cbor, license, trusted) =
        make_license("phase8-expiry-boundary", false, false, false);
    let trust = StaticIssuerTrust(trusted);
    let signature = MajikSignatureV2Adapter::new(cbor.clone());
    let verifier = MajikLicenseVerifierV1Service::new(MajikLicenseVerifierV1ServiceOptions {
        factory: &factory,
        cbor: cbor.as_ref(),
        signature: &signature,
        issuer_trust: &trust,
        activation_receipt_verifier: None,
        revocation_provider: None,
        critical_extension_evaluator: None,
        subject_session_state: None,
        device_key_registry: None,
        device_proof_state: None,
        allow_experimental: false,
    });
    let exact_expiry = license.payload().validity.expires_at.clone().unwrap();
    let result = verifier.verify_detailed(
        LicenseVerificationInput::License(&license),
        &verification_options(exact_expiry),
    );

    assert!(!result.valid);
    assert!(result
        .issues
        .iter()
        .any(|issue| issue.code == "LICENSE_EXPIRED"));
}

#[test]
fn requested_audience_must_match_the_signed_audience() {
    let (factory, cbor, license, trusted) =
        make_license("phase8-audience-mismatch", false, false, false);
    let trust = StaticIssuerTrust(trusted);
    let signature = MajikSignatureV2Adapter::new(cbor.clone());
    let verifier = MajikLicenseVerifierV1Service::new(MajikLicenseVerifierV1ServiceOptions {
        factory: &factory,
        cbor: cbor.as_ref(),
        signature: &signature,
        issuer_trust: &trust,
        activation_receipt_verifier: None,
        revocation_provider: None,
        critical_extension_evaluator: None,
        subject_session_state: None,
        device_key_registry: None,
        device_proof_state: None,
        allow_experimental: false,
    });
    let mut options = verification_options(format!("{:.3}", Timestamp::now()));
    options.audience = Some("com.other.application".to_owned());
    let result = verifier.verify_detailed(LicenseVerificationInput::License(&license), &options);

    assert!(!result.valid);
    assert!(result
        .issues
        .iter()
        .any(|issue| issue.code == "AUDIENCE_MISMATCH"));
}

#[test]
fn unknown_revocation_status_fails_closed() {
    let (factory, cbor, license, trusted) =
        make_license("phase8-revocation-unknown", true, false, false);
    let now = Timestamp::now();
    let now_text = format!("{now:.3}");
    let checked_at = format!(
        "{:.3}",
        Timestamp::from_second(now.as_second() - 5).unwrap()
    );
    let expires_at = format!(
        "{:.3}",
        Timestamp::from_second(now.as_second() + 120).unwrap()
    );
    let provider = StaticRevocationStatus(RevocationStatus {
        revocation_id: license
            .payload()
            .revocation
            .as_ref()
            .unwrap()
            .revocation_id
            .clone(),
        license_id: license.payload().license_id.clone(),
        issuer_id: license.payload().issuer.issuer_id.clone(),
        status: RevocationStatusValue::Unknown,
        checked_at,
        expires_at,
    });
    let trust = StaticIssuerTrust(trusted);
    let signature = MajikSignatureV2Adapter::new(cbor.clone());
    let verifier = MajikLicenseVerifierV1Service::new(MajikLicenseVerifierV1ServiceOptions {
        factory: &factory,
        cbor: cbor.as_ref(),
        signature: &signature,
        issuer_trust: &trust,
        activation_receipt_verifier: None,
        revocation_provider: Some(&provider),
        critical_extension_evaluator: None,
        subject_session_state: None,
        device_key_registry: None,
        device_proof_state: None,
        allow_experimental: false,
    });
    let result = verifier.verify_detailed(
        LicenseVerificationInput::License(&license),
        &verification_options(now_text),
    );

    assert!(!result.valid);
    assert!(result
        .issues
        .iter()
        .any(|issue| issue.code == "REVOCATION_STATUS_UNKNOWN"));
    assert!(!result.usable);
}
