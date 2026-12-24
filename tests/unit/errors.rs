use majik_license::core::errors::{
    MajikLicenseAuthorizationError, MajikLicenseConfigurationError, MajikLicenseCryptoError,
    MajikLicenseDeviceError, MajikLicenseError, MajikLicenseErrorCategory,
    MajikLicenseErrorOptions, MajikLicenseInputError, MajikLicenseLimitError,
    MajikLicenseNotImplementedError, MajikLicenseParseError, MajikLicensePolicyError,
    MajikLicenseRevocationError, MajikLicenseSchemaError, MajikLicenseSignatureError,
    MajikLicenseTrustError, MajikLicenseUnsupportedVersionError, MajikLicenseValidityError,
    MajikLicenseVerificationError, SafeErrorContext, SafeErrorValue,
};
use majik_license::core::types::activation::ActivationStatus;
use majik_license::core::types::result::{
    VerificationCheckStatus, VerificationChecks, VerificationResult,
};
use std::error::Error;

fn sample_verification_result() -> VerificationResult {
    VerificationResult {
        valid: false,
        finalized: true,
        activation_status: ActivationStatus::NotRequired,
        usable: false,
        checks: VerificationChecks {
            structure: VerificationCheckStatus::Passed,
            version: VerificationCheckStatus::Passed,
            issuer_trust: VerificationCheckStatus::Passed,
            issuer_signature: VerificationCheckStatus::Failed,
            algorithm_policy: VerificationCheckStatus::Passed,
            recipient_acceptance: VerificationCheckStatus::Passed,
            validity: VerificationCheckStatus::Passed,
            audience: VerificationCheckStatus::Passed,
            subject: VerificationCheckStatus::Passed,
            constraints: VerificationCheckStatus::Passed,
            seal: VerificationCheckStatus::Passed,
            finalization_attestation: VerificationCheckStatus::Passed,
            activation: VerificationCheckStatus::NotApplicable,
            revocation: VerificationCheckStatus::NotApplicable,
            device: VerificationCheckStatus::NotApplicable,
            extensions: VerificationCheckStatus::NotApplicable,
        },
        issues: Vec::new(),
    }
}

#[test]
fn preserves_stable_code_category_and_typed_identity() {
    let error = MajikLicenseInputError::new("Invalid subject");

    assert_eq!(error.code(), "INVALID_INPUT");
    assert_eq!(error.category(), MajikLicenseErrorCategory::Input);
    assert_eq!(error.category().as_str(), "INPUT");
    assert_eq!(error.message(), "Invalid subject");
    assert_eq!(error.to_string(), "Invalid subject");

    fn accepts_base_error(_: &MajikLicenseError) {}
    accepts_base_error(&error);
}

#[test]
fn preserves_causes_without_exposing_them_in_public_context() {
    let mut context = SafeErrorContext::new();
    context.insert("field".to_owned(), SafeErrorValue::from("subjects"));
    let error = MajikLicenseInputError::with_options(
        "Invalid input",
        MajikLicenseErrorOptions {
            cause: Some(Box::new(std::io::Error::other("inner diagnostic"))),
            context: Some(context),
        },
    );

    assert_eq!(
        error.source().map(ToString::to_string).as_deref(),
        Some("inner diagnostic")
    );
    assert_eq!(
        error.context().and_then(|value| value.get("field")),
        Some(&SafeErrorValue::from("subjects"))
    );
    assert!(!format!("{error:?}").contains("inner diagnostic"));
}

#[test]
fn verification_errors_retain_the_detailed_verification_result() {
    let result = sample_verification_result();
    let error = MajikLicenseVerificationError::new(result.clone());

    assert_eq!(error.result(), &result);
    assert_eq!(error.code(), "VERIFICATION_FAILED");
    assert_eq!(error.category(), MajikLicenseErrorCategory::Verification);
}

#[test]
fn every_source_error_subclass_uses_its_stable_code_and_category() {
    macro_rules! metadata {
        ($error_type:ty, $expected_code:literal, $expected_category:literal) => {{
            let error = <$error_type>::new("test");
            (
                error.code().to_owned(),
                $expected_code,
                error.category().as_str(),
                $expected_category,
            )
        }};
    }

    let entries = [
        metadata!(MajikLicenseInputError, "INVALID_INPUT", "INPUT"),
        metadata!(MajikLicenseParseError, "PARSE_FAILED", "PARSE"),
        metadata!(MajikLicenseLimitError, "INPUT_LIMIT_EXCEEDED", "LIMIT"),
        metadata!(MajikLicenseSchemaError, "INVALID_SCHEMA", "SCHEMA"),
        metadata!(
            MajikLicenseConfigurationError,
            "INVALID_CONFIGURATION",
            "CONFIGURATION"
        ),
        metadata!(MajikLicenseCryptoError, "CRYPTO_OPERATION_FAILED", "CRYPTO"),
        metadata!(MajikLicenseTrustError, "ISSUER_NOT_TRUSTED", "TRUST"),
        metadata!(MajikLicenseSignatureError, "SIGNATURE_INVALID", "SIGNATURE"),
        metadata!(MajikLicensePolicyError, "POLICY_REJECTED", "POLICY"),
        metadata!(
            MajikLicenseValidityError,
            "LICENSE_NOT_CURRENTLY_VALID",
            "VALIDITY"
        ),
        metadata!(MajikLicenseDeviceError, "DEVICE_PROOF_FAILED", "DEVICE"),
        metadata!(
            MajikLicenseRevocationError,
            "REVOCATION_CHECK_FAILED",
            "REVOCATION"
        ),
        metadata!(
            MajikLicenseAuthorizationError,
            "AUTHORIZATION_DENIED",
            "AUTHORIZATION"
        ),
        metadata!(
            MajikLicenseUnsupportedVersionError,
            "UNSUPPORTED_VERSION",
            "UNSUPPORTED_VERSION"
        ),
        metadata!(
            MajikLicenseNotImplementedError,
            "NOT_IMPLEMENTED",
            "NOT_IMPLEMENTED"
        ),
    ];

    for (actual_code, expected_code, actual_category, expected_category) in entries {
        assert_eq!(actual_code, expected_code);
        assert_eq!(actual_category, expected_category);
    }
}
