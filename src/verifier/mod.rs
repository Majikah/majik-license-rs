//! Full MJKLIC V1 verifier, proof orchestration, and authenticated trust evaluation.
//!
//! The full verifier authenticates issuer trust, signatures, envelope seals,
//! finalization attestations, and host-supplied policy evidence before license
//! claims can influence authorization. Proof orchestration helpers remain
//! independently available for trusted hosts that prepare or verify challenges.

use crate::adapters::majik_signature::MajikSignatureAdapter;
use crate::core::cbor::DeterministicCborCodec;
use crate::core::errors::{
    MajikLicenseConfigurationError, MajikLicenseInputError, MajikLicensePolicyError,
};
use crate::core::model::MajikLicense;
use crate::core::types::acceptance::SubjectProofPolicy;
use crate::core::types::device::DeviceBindingPolicy;
use crate::core::types::device::{
    DeviceKeyRegistryProvider, DeviceProofStateProvider, DeviceProofV1, RequiredProofChallengesV1,
};
use crate::core::types::subject_proof::{SubjectSessionProofStateProvider, SubjectSessionProofV1};
use crate::device::{
    issue_device_proof_challenge_for_combined_v1, issue_device_proof_challenge_v1,
    verify_device_proof_v1, DeviceProofServiceOptions, VerifyDeviceProofV1Options,
};
use crate::factory::MajikLicenseFactory;
use crate::issuer::{LifecycleResult, MajikLicenseLifecycleError};
use crate::subject_proof::{
    issue_subject_session_challenge_for_combined_v1, issue_subject_session_challenge_v1,
    verify_subject_session_proof_v1, VerifySubjectSessionProofV1Options,
};

/// Host-owned dependencies needed to prepare all challenges required by one license.
pub struct RequiredProofChallengeServiceOptions<'a> {
    /// Validated document factory used for parsing.
    pub factory: &'a MajikLicenseFactory,
    /// Deterministic CBOR codec used for canonical statements.
    pub cbor: &'a dyn DeterministicCborCodec,
    /// Signature adapter used for signing and verification.
    pub signature: &'a dyn MajikSignatureAdapter,
    /// Optional durable state provider for subject-session challenges.
    pub subject_session_state: Option<&'a dyn SubjectSessionProofStateProvider>,
    /// Value for `device_registry` as defined by the MJKLIC V1 type.
    pub device_registry: Option<&'a dyn DeviceKeyRegistryProvider>,
    /// Value for `device_state` as defined by the MJKLIC V1 type.
    pub device_state: Option<&'a dyn DeviceProofStateProvider>,
    /// Whether experimental signature algorithms are permitted.
    pub allow_experimental: bool,
}

/// Evidence supplied during required-proof verification.
#[derive(Default)]
pub struct RequiredProofEvidenceV1<'a> {
    /// Value for `subject_session_proof` as defined by the MJKLIC V1 type.
    pub subject_session_proof: Option<&'a SubjectSessionProofV1>,
    /// Value for `device_proof` as defined by the MJKLIC V1 type.
    pub device_proof: Option<&'a DeviceProofV1>,
}

/// Host-owned dependencies needed to verify all proof classes required by a license.
pub struct RequiredProofVerificationServiceOptions<'a> {
    /// Validated document factory used for parsing.
    pub factory: &'a MajikLicenseFactory,
    /// Deterministic CBOR codec used for canonical statements.
    pub cbor: &'a dyn DeterministicCborCodec,
    /// Signature adapter used for signing and verification.
    pub signature: &'a dyn MajikSignatureAdapter,
    /// Optional durable state provider for subject-session challenges.
    pub subject_session_state: Option<&'a dyn SubjectSessionProofStateProvider>,
    /// Value for `device_registry` as defined by the MJKLIC V1 type.
    pub device_registry: Option<&'a dyn DeviceKeyRegistryProvider>,
    /// Value for `device_state` as defined by the MJKLIC V1 type.
    pub device_state: Option<&'a dyn DeviceProofStateProvider>,
    /// Whether experimental signature algorithms are permitted.
    pub allow_experimental: bool,
}

/// Issue both proof challenges when the signed license independently requires both.
pub fn create_required_proof_challenges_v1(
    license: &MajikLicense,
    options: &RequiredProofChallengeServiceOptions<'_>,
    subject_id: &str,
    audience: &str,
    device_key_fingerprint: Option<&str>,
    now: &str,
) -> LifecycleResult<RequiredProofChallengesV1> {
    if !license.is_finalized() {
        return Err(MajikLicensePolicyError::new(
            "A finalized license is required to prepare proof challenges",
        )
        .into());
    }
    if subject_id.trim().is_empty() || audience.trim().is_empty() {
        return Err(MajikLicenseInputError::new(
            "Proof challenge preparation requires a subject and audience",
        )
        .into());
    }
    let needs_session = matches!(
        license.payload().subject_proof_policy.as_ref(),
        Some(SubjectProofPolicy::Session { .. })
    );
    let needs_device = matches!(
        license.payload().device_binding_policy.as_ref(),
        Some(DeviceBindingPolicy::RegisteredKey { .. })
    );
    if !needs_session && !needs_device {
        return Err(MajikLicensePolicyError::new(
            "The signed license does not require an online subject or device proof",
        )
        .into());
    }
    let subject_session_challenge = if needs_session {
        let state = options.subject_session_state.ok_or_else(|| {
            MajikLicenseConfigurationError::new(
                "A durable subject-session challenge provider is required",
            )
        })?;
        Some(if needs_device {
            issue_subject_session_challenge_for_combined_v1(
                license,
                options.factory,
                options.cbor,
                state,
                subject_id,
                audience,
                now,
            )?
        } else {
            issue_subject_session_challenge_v1(
                license,
                options.factory,
                options.cbor,
                state,
                subject_id,
                audience,
                now,
            )?
        })
    } else {
        None
    };

    let device_challenge = if needs_device {
        let fingerprint = device_key_fingerprint.ok_or_else(|| {
            MajikLicenseInputError::new("Device challenge preparation requires the authenticated current device fingerprint")
        })?;
        let registry = options.device_registry.ok_or_else(|| {
            MajikLicenseConfigurationError::new("A trusted registered-device registry is required")
        })?;
        let state = options.device_state.ok_or_else(|| {
            MajikLicenseConfigurationError::new("A durable device challenge provider is required")
        })?;
        let service = DeviceProofServiceOptions {
            factory: options.factory,
            cbor: options.cbor,
            signature: options.signature,
            registry,
            state,
            allow_experimental: options.allow_experimental,
        };
        Some(if needs_session {
            issue_device_proof_challenge_for_combined_v1(
                &service,
                license,
                subject_id,
                audience,
                fingerprint,
                now,
            )?
        } else {
            issue_device_proof_challenge_v1(
                &service,
                license,
                subject_id,
                audience,
                fingerprint,
                now,
            )?
        })
    } else {
        None
    };
    Ok(RequiredProofChallengesV1 {
        subject_session_challenge,
        device_challenge,
    })
}

/// Verify all proofs required by the signed policy; an absent proof never falls back to another proof class.
pub fn verify_required_proofs_v1(
    license: &MajikLicense,
    options: &RequiredProofVerificationServiceOptions<'_>,
    subject_id: &str,
    audience: &str,
    device_key_fingerprint: Option<&str>,
    evidence: &RequiredProofEvidenceV1<'_>,
    now: &str,
) -> LifecycleResult<()> {
    if !license.is_finalized() {
        return Err(MajikLicensePolicyError::new(
            "A finalized license is required for proof verification",
        )
        .into());
    }
    let needs_session = matches!(
        license.payload().subject_proof_policy.as_ref(),
        Some(SubjectProofPolicy::Session { .. })
    );
    let needs_device = matches!(
        license.payload().device_binding_policy.as_ref(),
        Some(DeviceBindingPolicy::RegisteredKey { .. })
    );
    if needs_session {
        let proof = evidence.subject_session_proof.ok_or_else(|| {
            MajikLicensePolicyError::new("The license requires a subject-session proof")
        })?;
        let state = options.subject_session_state.ok_or_else(|| {
            MajikLicenseConfigurationError::new(
                "A durable subject-session challenge provider is required",
            )
        })?;
        verify_subject_session_proof_v1(&VerifySubjectSessionProofV1Options {
            license,
            factory: options.factory,
            cbor: options.cbor,
            signature: options.signature,
            state,
            proof,
            subject_id,
            audience,
            now,
            allow_experimental: options.allow_experimental,
        })?;
    } else if evidence.subject_session_proof.is_some() {
        return Err(MajikLicenseInputError::new(
            "A subject-session proof was supplied but is not required by the signed license",
        )
        .into());
    }

    if needs_device {
        let proof = evidence.device_proof.ok_or_else(|| {
            MajikLicensePolicyError::new("The license requires a registered-device proof")
        })?;
        let fingerprint = device_key_fingerprint.ok_or_else(|| {
            MajikLicenseInputError::new(
                "Device proof verification requires the authenticated current device fingerprint",
            )
        })?;
        let registry = options.device_registry.ok_or_else(|| {
            MajikLicenseConfigurationError::new("A trusted registered-device registry is required")
        })?;
        let state = options.device_state.ok_or_else(|| {
            MajikLicenseConfigurationError::new("A durable device challenge provider is required")
        })?;
        verify_device_proof_v1(
            &DeviceProofServiceOptions {
                factory: options.factory,
                cbor: options.cbor,
                signature: options.signature,
                registry,
                state,
                allow_experimental: options.allow_experimental,
            },
            &VerifyDeviceProofV1Options {
                license,
                subject_id,
                audience,
                device_fingerprint: fingerprint,
                proof,
                now,
            },
        )?;
    } else if evidence.device_proof.is_some() {
        return Err(MajikLicenseInputError::new(
            "A device proof was supplied but is not required by the signed license",
        )
        .into());
    }
    Ok(())
}

/// Perform proof verification error code and return a typed result or error.
pub fn proof_verification_error_code(error: &MajikLicenseLifecycleError) -> &'static str {
    match error {
        MajikLicenseLifecycleError::Authorization(_) => "PROOF_AUTHORIZATION_FAILED",
        MajikLicenseLifecycleError::Policy(_) => "PROOF_POLICY_FAILED",
        MajikLicenseLifecycleError::Configuration(_) => "PROOF_STATE_UNAVAILABLE",
        MajikLicenseLifecycleError::Input(_) => "PROOF_INPUT_INVALID",
        MajikLicenseLifecycleError::Validity(_) => "PROOF_VALIDITY_FAILED",
        _ => "PROOF_VERIFICATION_FAILED",
    }
}

mod service;

pub use service::{
    LicenseVerificationInput, MajikLicenseVerifier, MajikLicenseVerifierV1Service,
    MajikLicenseVerifierV1ServiceOptions,
};
