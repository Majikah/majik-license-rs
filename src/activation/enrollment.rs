//! First-time recipient-key enrollment performed by a trusted activation host.

use crate::adapters::majik_signature::{
    to_cbor_value, ExternalCborValue, MajikSignatureAdapter, MajikSignatureDetachedVerifyRequest,
    ResolveSignatureAlgorithmsRequest,
};
use crate::core::cbor::{DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS};
use crate::core::errors::{
    MajikLicenseAuthorizationError, MajikLicenseInputError, MajikLicensePolicyError,
};
use crate::core::model::MajikLicense;
use crate::core::types::acceptance::{RecipientAcceptancePolicy, SubjectProofPolicy};
use crate::core::types::activation::{
    ActivationAuthorityDescriptor, ActivationChallengeIssueResult, ActivationChallengeRequest,
    ActivationChallengeV1, ActivationEnrollmentSigningProvider, ActivationEnrollmentSigningRequest,
    ActivationRecipientKeyEnrollment, ActivationRecipientKeyProofStatementV1,
    ActivationRecipientKeyProofV1, ActivationStateProvider, LicenseActivationPolicyV1,
    MAX_ACTIVATION_ENROLLMENT_CHALLENGE_AGE_SECONDS,
};
use crate::core::types::key::{PublicKeyEncoding, SignerDescriptor, SubjectKeyBinding};
use crate::core::types::proofs::LicenseDigest;
use crate::core::utils::digests::sha256_digest;
use crate::core::validation::guards::require_canonical_timestamp;
use crate::factory::MajikLicenseFactory;
use crate::issuer::{LifecycleResult, MajikLicenseLifecycleError};
use crate::protocol::v1::activation_receipt::encode_activation_recipient_key_proof_statement_v1;
use crate::protocol::v1::canonical::MJKLIC_V1_ACTIVATION_ENROLLMENT_DOMAIN;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jiff::Timestamp;
use serde_json::Value;
use std::collections::HashSet;

/// Result of requesting a new activation challenge; seat-limit failures are explicit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivationChallengePreparationResult {
    Issued(Box<ActivationChallengeV1>),
    SeatLimitExceeded,
}

fn time(value: &str, field: &str) -> LifecycleResult<Timestamp> {
    let json = Value::String(value.to_owned());
    require_canonical_timestamp(&json, field)
        .map_err(|error| MajikLicenseLifecycleError::Validation(error.into()))?;
    value
        .parse::<Timestamp>()
        .map_err(|error| MajikLicenseInputError::new(format!("{field} is invalid: {error}")).into())
}

fn json_to_external(value: &Value) -> LifecycleResult<ExternalCborValue> {
    match value {
        Value::Null => Ok(ExternalCborValue::Null),
        Value::Bool(value) => Ok(ExternalCborValue::Bool(*value)),
        Value::String(value) => Ok(ExternalCborValue::Text(value.clone())),
        Value::Number(value) => {
            if let Some(value) = value.as_i64() {
                Ok(ExternalCborValue::Integer(value))
            } else if let Some(value) = value.as_u64() {
                Ok(ExternalCborValue::Integer(i64::try_from(value).map_err(
                    |_| {
                        MajikLicenseInputError::new(
                            "Activation key-set integer is outside the supported range",
                        )
                    },
                )?))
            } else {
                Err(
                    MajikLicenseInputError::new("Activation key-set values must be safe integers")
                        .into(),
                )
            }
        }
        Value::Array(values) => values
            .iter()
            .map(json_to_external)
            .collect::<LifecycleResult<Vec<_>>>()
            .map(ExternalCborValue::Array),
        Value::Object(values) => values
            .iter()
            .map(|(key, value)| {
                Ok((
                    ExternalCborValue::Text(key.clone()),
                    json_to_external(value)?,
                ))
            })
            .collect::<LifecycleResult<Vec<_>>>()
            .map(ExternalCborValue::Map),
    }
}

fn canonical_binding_keys(
    binding: &SubjectKeyBinding,
) -> LifecycleResult<Vec<crate::core::types::key::PublicKeyDescriptor>> {
    if binding.fingerprint.trim().is_empty()
        || binding.fingerprint.len() > 256
        || binding.keys.is_empty()
        || binding.keys.len() > 32
    {
        return Err(MajikLicenseInputError::new(
            "Activation recipient binding requires a bounded fingerprint and 1-32 public keys",
        )
        .into());
    }
    let mut keys = binding.keys.clone();
    keys.sort_by(|left, right| {
        left.algorithm_id
            .cmp(&right.algorithm_id)
            .then(left.key_id.cmp(&right.key_id))
    });
    let mut seen_algorithms = HashSet::with_capacity(keys.len());
    let mut seen_ids = HashSet::with_capacity(keys.len());
    for key in &keys {
        if key.key_id != key.algorithm_id
            || key.encoding != PublicKeyEncoding::Base64Url
            || !seen_algorithms.insert(key.algorithm_id.as_str())
            || !seen_ids.insert(key.key_id.as_str())
        {
            return Err(MajikLicensePolicyError::new(
                "Activation recipient binding contains duplicate or non-canonical key descriptors",
            )
            .into());
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(key.public_key.as_bytes())
            .map_err(|_| {
                MajikLicenseInputError::new(
                    "Activation recipient public key is not canonical Base64url",
                )
            })?;
        if URL_SAFE_NO_PAD.encode(&decoded) != key.public_key {
            return Err(MajikLicenseInputError::new(
                "Activation recipient public key is not canonical unpadded Base64url",
            )
            .into());
        }
    }
    Ok(keys)
}

/// Digest the complete sorted public-key descriptor set; fingerprint and provenance are excluded.
pub fn compute_activation_recipient_key_binding_digest_v1(
    binding: &SubjectKeyBinding,
    cbor: &dyn DeterministicCborCodec,
    limits: crate::core::limits::LicenseLimits,
) -> LifecycleResult<LicenseDigest> {
    let keys = canonical_binding_keys(binding)?;
    let json = serde_json::to_value(keys).map_err(|error| {
        MajikLicenseInputError::new(format!("Unable to serialize activation key set: {error}"))
    })?;
    let external = json_to_external(&json)?;
    let wire = to_cbor_value(&external, limits)?;
    let bytes = cbor.encode(&wire, MJKLIC_V1_CBOR_OPTIONS)?;
    Ok(sha256_digest(&bytes))
}

fn signer_from_binding(
    binding: &SubjectKeyBinding,
    algorithms: &[String],
) -> LifecycleResult<SignerDescriptor> {
    let keys = canonical_binding_keys(binding)?;
    let mut expected = algorithms.to_vec();
    expected.sort();
    let actual = keys
        .iter()
        .map(|key| key.algorithm_id.clone())
        .collect::<Vec<_>>();
    if expected != actual {
        return Err(MajikLicensePolicyError::new(
            "Activation recipient binding does not contain the exact required algorithm set",
        )
        .into());
    }
    Ok(SignerDescriptor {
        signer_id: binding.fingerprint.clone(),
        keys,
    })
}

fn assert_enrollment_eligible(license: &MajikLicense, subject_id: &str) -> LifecycleResult<()> {
    if !license.is_finalized()
        || license.payload().activation_policy != LicenseActivationPolicyV1::Required
    {
        return Err(MajikLicensePolicyError::new(
            "First-time key enrollment requires a finalized license with activation required",
        )
        .into());
    }
    if !matches!(
        license.payload().acceptance_policy,
        RecipientAcceptancePolicy::None
    ) || license
        .payload()
        .subject_proof_policy
        .as_ref()
        .is_some_and(|policy| !matches!(policy, SubjectProofPolicy::None))
    {
        return Err(MajikLicensePolicyError::new("First-time activation enrollment requires acceptance mode none and no ongoing subject proof policy").into());
    }
    let subject = license
        .payload()
        .subjects
        .iter()
        .find(|subject| subject.subject_id == subject_id)
        .ok_or_else(|| {
            MajikLicensePolicyError::new("Activation subject is not present in the license")
        })?;
    if subject
        .key_bindings
        .as_ref()
        .is_some_and(|bindings| !bindings.is_empty())
        || subject.acceptance_key_binding_fingerprint.is_some()
    {
        return Err(MajikLicensePolicyError::new(
            "First-time activation enrollment requires a subject with no pre-enrolled keys",
        )
        .into());
    }
    Ok(())
}

fn validate_first_time_challenge(
    challenge: &ActivationChallengeV1,
    binding: &SubjectKeyBinding,
    binding_digest: &LicenseDigest,
    algorithms: &[String],
    now: &str,
    license: &MajikLicense,
) -> LifecycleResult<()> {
    if challenge.recipient_key_enrollment != ActivationRecipientKeyEnrollment::FirstTime
        || challenge
            .nonce
            .as_ref()
            .is_none_or(|nonce| nonce.len() != 32)
        || challenge.recipient_key_fingerprint.as_deref() != Some(binding.fingerprint.as_str())
        || challenge.recipient_key_binding_digest.as_ref() != Some(binding_digest)
        || challenge.recipient_key_algorithms.as_deref() != Some(algorithms)
        || challenge.challenge_id.trim().is_empty()
        || challenge.challenge_id.len() > 256
    {
        return Err(MajikLicensePolicyError::new(
            "Activation challenge does not match the first-time recipient key binding",
        )
        .into());
    }
    let issued = time(&challenge.issued_at, "activationChallenge.issuedAt")?;
    let expires = time(&challenge.expires_at, "activationChallenge.expiresAt")?;
    let current = time(now, "activationChallenge.now")?;
    let license_issued = time(
        &license.payload().validity.issued_at,
        "license.validity.issuedAt",
    )?;
    let not_before = time(
        license
            .payload()
            .validity
            .not_before
            .as_deref()
            .unwrap_or(&license.payload().validity.issued_at),
        "license.validity.notBefore",
    )?;
    let license_expiry = license
        .payload()
        .validity
        .expires_at
        .as_deref()
        .map(|value| time(value, "license.validity.expiresAt"))
        .transpose()?;
    if issued < license_issued
        || issued < not_before
        || issued > current
        || expires <= issued
        || expires <= current
        || expires.as_millisecond() - issued.as_millisecond()
            > (MAX_ACTIVATION_ENROLLMENT_CHALLENGE_AGE_SECONDS as i64) * 1_000
        || license_expiry.is_some_and(|expiry| expires > expiry)
    {
        return Err(MajikLicensePolicyError::new(
            "Activation enrollment challenge is outside its five-minute or license validity window",
        )
        .into());
    }
    Ok(())
}

/// Prepare a first-time enrollment challenge and reserve a seat through durable state.
pub fn issue_activation_challenge_v1(
    license: &MajikLicense,
    factory: &MajikLicenseFactory,
    state: &dyn ActivationStateProvider,
    request: &ActivationChallengeRequest,
) -> LifecycleResult<ActivationChallengePreparationResult> {
    if !license.is_finalized()
        || license.payload().activation_policy != LicenseActivationPolicyV1::Required
        || request.license_id != license.payload().license_id
        || request.issuer_id != license.payload().issuer.issuer_id
        || request.finalized_license_digest != sha256_digest(&factory.to_cbor(license)?)
        || request.license_issued_at != license.payload().validity.issued_at
        || request.license_not_before != license.payload().validity.not_before
        || request.license_expires_at != license.payload().validity.expires_at
    {
        return Err(MajikLicensePolicyError::new(
            "Activation challenge context does not match a finalized activation-required license",
        )
        .into());
    }
    if request.subject_id.trim().is_empty()
        || request.recipient_key_fingerprint.trim().is_empty()
        || request.activation_authority.authority_id.trim().is_empty()
        || request.activation_authority.key_id.trim().is_empty()
    {
        return Err(MajikLicenseInputError::new(
            "Activation challenge requires subject, recipient key, and authority identities",
        )
        .into());
    }
    let subject = license
        .payload()
        .subjects
        .iter()
        .find(|subject| subject.subject_id == request.subject_id)
        .ok_or_else(|| {
            MajikLicensePolicyError::new("Activation subject is not present in the license")
        })?;
    match request.recipient_key_enrollment {
        ActivationRecipientKeyEnrollment::PreEnrolled => {
            let matches = subject
                .key_bindings
                .as_deref()
                .unwrap_or_default()
                .iter()
                .filter(|binding| binding.fingerprint == request.recipient_key_fingerprint)
                .count();
            if matches != 1
                || request.recipient_key_binding_digest.is_some()
                || request.recipient_key_algorithms.is_some()
            {
                return Err(MajikLicensePolicyError::new("Pre-enrolled activation requires exactly one matching issuer-bound key and no first-time enrollment fields").into());
            }
        }
        ActivationRecipientKeyEnrollment::FirstTime => {
            assert_enrollment_eligible(license, &request.subject_id)?;
            let digest = request
                .recipient_key_binding_digest
                .as_ref()
                .ok_or_else(|| {
                    MajikLicenseInputError::new(
                        "First-time activation requires a candidate key-set digest",
                    )
                })?;
            let algorithms = request.recipient_key_algorithms.as_ref().ok_or_else(|| {
                MajikLicenseInputError::new(
                    "First-time activation requires recipient proof algorithms",
                )
            })?;
            if digest.algorithm != "sha-256" || algorithms.is_empty() || algorithms.len() > 32 {
                return Err(MajikLicensePolicyError::new(
                    "First-time activation key-set digest or algorithms are invalid",
                )
                .into());
            }
            let mut sorted = algorithms.clone();
            sorted.sort();
            let mut seen = HashSet::with_capacity(sorted.len());
            if sorted
                .iter()
                .any(|item| item.trim().is_empty() || !seen.insert(item))
            {
                return Err(MajikLicensePolicyError::new(
                    "First-time activation algorithms must be unique and non-empty",
                )
                .into());
            }
            if sorted != *algorithms {
                return Err(MajikLicensePolicyError::new(
                    "First-time activation algorithms must be canonically sorted",
                )
                .into());
            }
        }
    }
    let issued = state.issue_challenge(request).map_err(|_| {
        crate::core::errors::MajikLicenseConfigurationError::new(
            "Activation challenge and seat-state provider is unavailable",
        )
    })?;
    let challenge = match issued {
        ActivationChallengeIssueResult::SeatLimitExceeded => {
            return Ok(ActivationChallengePreparationResult::SeatLimitExceeded)
        }
        ActivationChallengeIssueResult::Issued(challenge) => challenge,
    };
    let issued_at = time(&challenge.issued_at, "activationChallenge.issuedAt")?;
    let expires_at = time(&challenge.expires_at, "activationChallenge.expiresAt")?;
    let now = time(&request.now, "activationChallenge.now")?;
    let license_issued = time(
        &license.payload().validity.issued_at,
        "license.validity.issuedAt",
    )?;
    let not_before = time(
        license
            .payload()
            .validity
            .not_before
            .as_deref()
            .unwrap_or(&license.payload().validity.issued_at),
        "license.validity.notBefore",
    )?;
    let license_expiry = license
        .payload()
        .validity
        .expires_at
        .as_deref()
        .map(|value| time(value, "license.validity.expiresAt"))
        .transpose()?;
    if challenge.challenge_id.trim().is_empty()
        || challenge.challenge_id.len() > 256
        || issued_at < license_issued
        || issued_at < not_before
        || issued_at > now
        || expires_at <= issued_at
        || expires_at <= now
        || expires_at.as_millisecond() - issued_at.as_millisecond() > 300_000
        || license_expiry.is_some_and(|expiry| expires_at > expiry)
        || challenge.recipient_key_enrollment != request.recipient_key_enrollment
        || challenge.activation_scope != request.activation_scope
    {
        return Err(MajikLicensePolicyError::new("Activation state provider returned a challenge outside the requested context or V1 time bounds").into());
    }
    match request.recipient_key_enrollment {
        ActivationRecipientKeyEnrollment::PreEnrolled => {
            if challenge.nonce.is_some()
                || challenge.recipient_key_fingerprint.is_some()
                || challenge.recipient_key_binding_digest.is_some()
                || challenge.recipient_key_algorithms.is_some()
            {
                return Err(MajikLicensePolicyError::new("Pre-enrolled activation challenge must not contain first-time enrollment fields").into());
            }
        }
        ActivationRecipientKeyEnrollment::FirstTime => {
            if challenge
                .nonce
                .as_ref()
                .is_none_or(|nonce| nonce.len() != 32)
                || challenge.recipient_key_fingerprint.as_deref()
                    != Some(request.recipient_key_fingerprint.as_str())
                || challenge.recipient_key_binding_digest != request.recipient_key_binding_digest
                || challenge.recipient_key_algorithms != request.recipient_key_algorithms
            {
                return Err(MajikLicensePolicyError::new("First-time activation challenge does not match its persisted candidate key context").into());
            }
        }
    }
    Ok(ActivationChallengePreparationResult::Issued(challenge))
}

/// Inputs for building a canonical activation-time key-enrollment statement.
pub struct BuildActivationRecipientKeyProofStatementV1Options<'a> {
    pub license: &'a MajikLicense,
    pub factory: &'a MajikLicenseFactory,
    pub cbor: &'a dyn DeterministicCborCodec,
    pub subject_id: &'a str,
    pub authority: &'a ActivationAuthorityDescriptor,
    pub binding: &'a SubjectKeyBinding,
    pub challenge: &'a ActivationChallengeV1,
    pub proved_at: &'a str,
}

/// Build the canonical activation-time key-enrollment statement.
pub fn build_activation_recipient_key_proof_statement_v1(
    options: &BuildActivationRecipientKeyProofStatementV1Options<'_>,
) -> LifecycleResult<ActivationRecipientKeyProofStatementV1> {
    let license = options.license;
    let factory = options.factory;
    let cbor = options.cbor;
    let subject_id = options.subject_id;
    let authority = options.authority;
    let binding = options.binding;
    let challenge = options.challenge;
    let proved_at = options.proved_at;
    assert_enrollment_eligible(license, subject_id)?;
    if authority.authority_id.trim().is_empty()
        || authority.authority_id.len() > 256
        || authority.key_id.trim().is_empty()
        || authority.key_id.len() > 256
    {
        return Err(
            MajikLicenseInputError::new("Activation authority descriptor is invalid").into(),
        );
    }
    if binding.enrolled_at.is_some() || binding.enrollment_proof_id.is_some() {
        return Err(MajikLicensePolicyError::new(
            "First-time recipient binding must not contain issuer enrollment provenance",
        )
        .into());
    }
    let keys = canonical_binding_keys(binding)?;
    let algorithms = keys
        .iter()
        .map(|key| key.algorithm_id.clone())
        .collect::<Vec<_>>();
    let binding_digest =
        compute_activation_recipient_key_binding_digest_v1(binding, cbor, factory.limits())?;
    validate_first_time_challenge(
        challenge,
        binding,
        &binding_digest,
        &algorithms,
        &challenge.issued_at,
        license,
    )?;
    let issued = time(&challenge.issued_at, "activationChallenge.issuedAt")?;
    let expires = time(&challenge.expires_at, "activationChallenge.expiresAt")?;
    let proved = time(proved_at, "activationRecipientKeyProof.provedAt")?;
    if proved < issued || proved >= expires {
        return Err(MajikLicensePolicyError::new(
            "Activation enrollment proof timestamp is outside the challenge window",
        )
        .into());
    }
    Ok(ActivationRecipientKeyProofStatementV1 {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
        purpose: "enroll-recipient-key-at-activation".to_owned(),
        license_id: license.payload().license_id.clone(),
        finalized_license_digest: sha256_digest(&factory.to_cbor(license)?),
        issuer_id: license.payload().issuer.issuer_id.clone(),
        activation_authority: authority.clone(),
        subject_id: subject_id.to_owned(),
        recipient_key_fingerprint: binding.fingerprint.clone(),
        recipient_key_binding_digest: binding_digest,
        required_algorithms: algorithms,
        challenge_id: challenge.challenge_id.clone(),
        nonce: challenge.nonce.clone().ok_or_else(|| {
            MajikLicenseInputError::new("First-time activation challenge nonce is missing")
        })?,
        challenge_issued_at: challenge.issued_at.clone(),
        challenge_expires_at: challenge.expires_at.clone(),
        proved_at: proved_at.to_owned(),
    })
}

/// Inputs for creating a transient first-time recipient key proof.
pub struct CreateActivationRecipientKeyProofV1Options<'a> {
    pub statement: BuildActivationRecipientKeyProofStatementV1Options<'a>,
    pub signer: &'a dyn ActivationEnrollmentSigningProvider,
    pub allow_experimental: bool,
}

/// Create a transient first-time recipient key proof using a local non-exporting signer.
pub fn create_activation_recipient_key_proof_v1(
    options: &CreateActivationRecipientKeyProofV1Options<'_>,
) -> LifecycleResult<ActivationRecipientKeyProofV1> {
    let statement = build_activation_recipient_key_proof_statement_v1(&options.statement)?;
    let challenge = options.statement.challenge;
    let proved_at = options.statement.proved_at;
    let payload = encode_activation_recipient_key_proof_statement_v1(
        &statement,
        options.statement.cbor,
        options.statement.factory.limits(),
    )?;
    let signature = options
        .signer
        .sign_detached(&ActivationEnrollmentSigningRequest {
            payload,
            domain: MJKLIC_V1_ACTIVATION_ENROLLMENT_DOMAIN,
            required_algorithms: statement.required_algorithms.clone(),
            timestamp: proved_at.to_owned(),
            valid_until: challenge.expires_at.clone(),
            allow_experimental: options.allow_experimental,
        })
        .map_err(|_| {
            MajikLicenseAuthorizationError::new(
                "Local recipient key could not prove activation-time key possession",
            )
        })?;
    Ok(ActivationRecipientKeyProofV1 {
        challenge: challenge.clone(),
        proved_at: proved_at.to_owned(),
        signature,
    })
}

/// Inputs for verifying first-time recipient-key possession against durable activation state.
pub struct VerifyActivationRecipientKeyProofV1Options<'a> {
    pub statement: BuildActivationRecipientKeyProofStatementV1Options<'a>,
    pub expected_challenge: &'a ActivationChallengeV1,
    pub proof: &'a ActivationRecipientKeyProofV1,
    pub signature: &'a dyn MajikSignatureAdapter,
    pub now: &'a str,
    pub allow_experimental: bool,
}

/// Verify first-time proof against the exact challenge loaded from durable activation state.
pub fn verify_activation_recipient_key_proof_v1(
    options: &VerifyActivationRecipientKeyProofV1Options<'_>,
) -> LifecycleResult<bool> {
    if &options.proof.challenge != options.expected_challenge {
        return Ok(false);
    }
    let statement = build_activation_recipient_key_proof_statement_v1(
        &BuildActivationRecipientKeyProofStatementV1Options {
            license: options.statement.license,
            factory: options.statement.factory,
            cbor: options.statement.cbor,
            subject_id: options.statement.subject_id,
            authority: options.statement.authority,
            binding: options.statement.binding,
            challenge: options.expected_challenge,
            proved_at: &options.proof.proved_at,
        },
    )?;
    let now = options.now;
    let proof = options.proof;
    let signature = options.signature;
    let expected_challenge = options.expected_challenge;
    let current = time(now, "activationEnrollment.now")?;
    let issued = time(
        &expected_challenge.issued_at,
        "activationEnrollment.challenge.issuedAt",
    )?;
    let expires = time(
        &expected_challenge.expires_at,
        "activationEnrollment.challenge.expiresAt",
    )?;
    let proved = time(&proof.proved_at, "activationEnrollment.provedAt")?;
    if current < issued || current >= expires || proved > current {
        return Ok(false);
    }
    let mut algorithms = statement.required_algorithms.clone();
    algorithms.sort();
    let resolved = signature.resolve_algorithms(ResolveSignatureAlgorithmsRequest {
        requested: Some(algorithms.clone()),
        allow_experimental: options.allow_experimental,
    })?;
    let mut resolved_ids = resolved.algorithm_ids;
    resolved_ids.sort();
    if resolved_ids != algorithms {
        return Ok(false);
    }
    let expected_signer = signer_from_binding(options.statement.binding, &algorithms)?;
    let payload = encode_activation_recipient_key_proof_statement_v1(
        &statement,
        options.statement.cbor,
        options.statement.factory.limits(),
    )?;
    Ok(
        signature.verify_detached(&MajikSignatureDetachedVerifyRequest {
            record: proof.signature.clone(),
            payload,
            domain: MJKLIC_V1_ACTIVATION_ENROLLMENT_DOMAIN.to_owned(),
            required_algorithms: algorithms,
            expected_signer,
            allow_experimental: options.allow_experimental,
            expected_timestamp: proof.proved_at.clone(),
            expected_valid_until: Some(expected_challenge.expires_at.clone()),
            now: Some(now.to_owned()),
        }),
    )
}
