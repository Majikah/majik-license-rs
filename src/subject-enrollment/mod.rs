//! Pre-issuance subject-key enrollment proof and challenge-state contracts.
//!
//! Durable challenge storage remains a host responsibility. This module builds
//! the exact MJKLIC V1 statement and detached proof bytes used by issuer flows.

use crate::adapters::majik_signature::{to_cbor_value, ExternalCborValue};
use crate::core::cbor::{DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS};
use crate::core::errors::{
    MajikLicenseAuthorizationError, MajikLicenseInputError, MajikLicensePolicyError,
};
use crate::core::limits::LicenseLimits;
use crate::core::types::common::JsonObject;
use crate::core::types::key::{PublicKeyEncoding, SubjectKeyBinding};
use crate::core::types::payload::LicensePayloadV1;
use crate::core::types::proofs::LicenseDigest;
use crate::core::types::subject_enrollment::{
    SubjectEnrollmentChallengeConsumptionRequest, SubjectEnrollmentChallengeConsumptionResult,
    SubjectEnrollmentChallengeIssueRequest, SubjectEnrollmentChallengeV1, SubjectEnrollmentProofV1,
    SubjectEnrollmentStatementV1, MAX_SUBJECT_ENROLLMENT_CHALLENGE_AGE_SECONDS,
};
use crate::core::validation::guards::require_canonical_timestamp;
use crate::issuer::{LifecycleResult, MajikLicenseLifecycleError};
use crate::protocol::v1::canonical::MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jiff::Timestamp;
use majik_signature::core::hash::{HashAlgorithmId, MajikHash};
use std::error::Error;

/// Error source for a host-owned enrollment state provider.
pub type EnrollmentProviderError = Box<dyn Error + Send + Sync + 'static>;

/// Durable host-owned challenge store. Consumption must be atomic and idempotent
/// only for the exact same proof digest and complete challenge context.
pub trait SubjectEnrollmentStateProvider: Send + Sync {
    fn issue_challenge(
        &self,
        request: &SubjectEnrollmentChallengeIssueRequest,
    ) -> Result<SubjectEnrollmentChallengeV1, EnrollmentProviderError>;

    fn consume_challenge(
        &self,
        request: &SubjectEnrollmentChallengeConsumptionRequest,
    ) -> Result<SubjectEnrollmentChallengeConsumptionResult, EnrollmentProviderError>;
}

/// Exact detached-signing request used to prove possession of a proposed key.
pub struct SubjectEnrollmentSigningRequest {
    pub payload: Vec<u8>,
    pub domain: &'static str,
    pub required_algorithms: Vec<String>,
    pub timestamp: String,
    pub valid_until: String,
    pub allow_experimental: bool,
}

/// Local non-exporting signing capability for generated or enrolled recipient keys.
pub trait SubjectEnrollmentSigningProvider: Send + Sync {
    fn sign_detached(
        &self,
        request: &SubjectEnrollmentSigningRequest,
    ) -> Result<JsonObject, EnrollmentProviderError>;
}

/// Inputs for reconstructing one issuer-bound subject enrollment statement.
pub struct BuildSubjectEnrollmentStatementV1Options<'a> {
    pub payload: &'a LicensePayloadV1,
    pub challenge: &'a SubjectEnrollmentChallengeV1,
    pub subject_id: &'a str,
    pub key_binding: &'a SubjectKeyBinding,
    pub required_algorithms: &'a [String],
    pub proved_at: &'a str,
    pub cbor: &'a dyn DeterministicCborCodec,
    pub limits: LicenseLimits,
}

/// Inputs for building and signing an enrollment proof through a non-exporting local key.
pub struct CreateSubjectEnrollmentProofV1Options<'a> {
    pub statement: BuildSubjectEnrollmentStatementV1Options<'a>,
    pub signing_provider: &'a dyn SubjectEnrollmentSigningProvider,
    pub allow_experimental: bool,
}

fn input_error(message: impl Into<String>) -> MajikLicenseLifecycleError {
    crate::core::errors::MajikLicenseInputError::new(message).into()
}

fn canonical_timestamp(value: &str, field: &str) -> LifecycleResult<Timestamp> {
    let json = serde_json::Value::String(value.to_owned());
    require_canonical_timestamp(&json, field)
        .map_err(|error| MajikLicenseLifecycleError::Validation(error.into()))?;
    value.parse::<Timestamp>().map_err(|error| {
        MajikLicenseInputError::new(format!("{field} is not a valid timestamp: {error}")).into()
    })
}

fn json_to_external(value: &serde_json::Value) -> LifecycleResult<ExternalCborValue> {
    match value {
        serde_json::Value::Null => Ok(ExternalCborValue::Null),
        serde_json::Value::Bool(value) => Ok(ExternalCborValue::Bool(*value)),
        serde_json::Value::String(value) => Ok(ExternalCborValue::Text(value.clone())),
        serde_json::Value::Number(value) => {
            if let Some(value) = value.as_i64() {
                Ok(ExternalCborValue::Integer(value))
            } else if let Some(value) = value.as_u64() {
                Ok(ExternalCborValue::Integer(i64::try_from(value).map_err(
                    |_| {
                        input_error("Subject enrollment statement contains an out-of-range integer")
                    },
                )?))
            } else {
                Err(input_error(
                    "Subject enrollment statements permit safe integers only",
                ))
            }
        }
        serde_json::Value::Array(values) => values
            .iter()
            .map(json_to_external)
            .collect::<LifecycleResult<Vec<_>>>()
            .map(ExternalCborValue::Array),
        serde_json::Value::Object(values) => values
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

fn encode_value(
    value: &ExternalCborValue,
    cbor: &dyn DeterministicCborCodec,
    limits: LicenseLimits,
) -> LifecycleResult<Vec<u8>> {
    let cbor_value = to_cbor_value(value, limits)?;
    cbor.encode(&cbor_value, MJKLIC_V1_CBOR_OPTIONS)
        .map_err(Into::into)
}

/// Reconstruct the canonical V1 statement from the issuer-signed draft payload
/// and the exact public-key binding named by the challenge.
pub fn build_subject_enrollment_statement_v1(
    options: &BuildSubjectEnrollmentStatementV1Options<'_>,
) -> LifecycleResult<SubjectEnrollmentStatementV1> {
    let payload = options.payload;
    let challenge = options.challenge;
    if options.subject_id.trim().is_empty()
        || options.subject_id.chars().count() > 256
        || options.key_binding.fingerprint.trim().is_empty()
        || options.key_binding.fingerprint.chars().count() > 256
        || challenge.challenge_id.trim().is_empty()
        || challenge.challenge_id.len() > 256
        || challenge.nonce.len() != 32
    {
        return Err(input_error(
            "Subject enrollment requires bounded subject/key/challenge IDs and a 32-byte nonce",
        ));
    }
    if !payload
        .subjects
        .iter()
        .any(|subject| subject.subject_id == options.subject_id)
    {
        return Err(MajikLicensePolicyError::new(
            "Subject is not present in the enrollment payload",
        )
        .into());
    }
    let matches = payload
        .subjects
        .iter()
        .find(|subject| subject.subject_id == options.subject_id)
        .and_then(|subject| subject.key_bindings.as_ref())
        .map(|bindings| {
            bindings
                .iter()
                .filter(|binding| binding.fingerprint == options.key_binding.fingerprint)
                .count()
        })
        .unwrap_or(0);
    if matches != 1 {
        return Err(MajikLicensePolicyError::new(
            "Enrollment requires exactly one matching subject key binding in the draft",
        )
        .into());
    }
    if options.key_binding.enrolled_at.is_some()
        || options.key_binding.enrollment_proof_id.is_some()
    {
        return Err(MajikLicensePolicyError::new(
            "Draft enrollment provenance must not be supplied by the caller",
        )
        .into());
    }
    if options.required_algorithms.is_empty() {
        return Err(input_error(
            "Subject enrollment algorithm set must not be empty",
        ));
    }
    let mut algorithms = options.required_algorithms.to_vec();
    algorithms.sort();
    algorithms.dedup();
    if algorithms.len() != options.required_algorithms.len() {
        return Err(input_error(
            "Subject enrollment algorithm set must contain unique identifiers",
        ));
    }

    let mut keys = options.key_binding.keys.clone();
    if keys.len() != algorithms.len() {
        return Err(MajikLicensePolicyError::new(
            "Subject enrollment key binding must contain the complete exact algorithm set",
        )
        .into());
    }
    keys.sort_by(|left, right| left.algorithm_id.cmp(&right.algorithm_id));
    for (key, algorithm) in keys.iter().zip(&algorithms) {
        if key.algorithm_id != *algorithm
            || key.key_id != *algorithm
            || key.encoding != PublicKeyEncoding::Base64Url
        {
            return Err(MajikLicensePolicyError::new(
                "Subject enrollment key binding contains an unsupported or mismatched key descriptor",
            )
            .into());
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(key.public_key.as_bytes())
            .map_err(|error| {
                MajikLicenseInputError::new(format!(
                    "Subject enrollment public key is invalid Base64url: {error}"
                ))
            })?;
        if URL_SAFE_NO_PAD.encode(&decoded) != key.public_key {
            return Err(input_error(
                "Subject enrollment public keys must use canonical unpadded Base64url",
            ));
        }
    }

    let issued_at =
        canonical_timestamp(&challenge.issued_at, "subjectEnrollmentChallenge.issuedAt")?;
    let expires_at = canonical_timestamp(
        &challenge.expires_at,
        "subjectEnrollmentChallenge.expiresAt",
    )?;
    let proved_at = canonical_timestamp(options.proved_at, "subjectEnrollmentProof.provedAt")?;
    let license_issued =
        canonical_timestamp(&payload.validity.issued_at, "payload.validity.issuedAt")?;
    let not_before = payload
        .validity
        .not_before
        .as_deref()
        .unwrap_or(&payload.validity.issued_at);
    let license_not_before = canonical_timestamp(not_before, "payload.validity.notBefore")?;
    let license_expires = payload
        .validity
        .expires_at
        .as_deref()
        .map(|value| canonical_timestamp(value, "payload.validity.expiresAt"))
        .transpose()?;
    let challenge_age_ms = expires_at.as_millisecond() - issued_at.as_millisecond();
    if expires_at <= issued_at
        || challenge_age_ms > (MAX_SUBJECT_ENROLLMENT_CHALLENGE_AGE_SECONDS as i64) * 1_000
        || issued_at < license_issued
        || issued_at < license_not_before
        || license_expires.is_some_and(|expiry| expires_at > expiry)
        || proved_at < issued_at
        || proved_at >= expires_at
    {
        return Err(MajikLicensePolicyError::new(
            "Subject enrollment challenge or proof timestamp is outside the license/challenge window",
        )
        .into());
    }

    let keys_value = serde_json::to_value(&keys).map_err(|error| {
        input_error(format!(
            "Unable to serialize subject enrollment key set: {error}"
        ))
    })?;
    let keys_external = json_to_external(&keys_value)?;
    let key_set_bytes = encode_value(&keys_external, options.cbor, options.limits)?;
    let key_set_hash = MajikHash::digest(&key_set_bytes, HashAlgorithmId::Sha256).to_json();
    let mut audiences = payload.audience.clone();
    audiences.sort();

    Ok(SubjectEnrollmentStatementV1 {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
        purpose: "enroll-license-subject-key".to_owned(),
        license_id: payload.license_id.clone(),
        issuer_id: payload.issuer.issuer_id.clone(),
        issuer_key_id: payload.issuer.key_id.clone(),
        audiences,
        subject_id: options.subject_id.to_owned(),
        subject_key_fingerprint: options.key_binding.fingerprint.clone(),
        subject_key_set_digest: LicenseDigest {
            algorithm: key_set_hash
                .alg
                .strip_prefix("hash:")
                .unwrap_or(&key_set_hash.alg)
                .to_owned(),
            value: key_set_hash.hash,
        },
        required_algorithms: algorithms,
        challenge_id: challenge.challenge_id.clone(),
        nonce: challenge.nonce.clone(),
        challenge_issued_at: challenge.issued_at.clone(),
        challenge_expires_at: challenge.expires_at.clone(),
        proved_at: options.proved_at.to_owned(),
    })
}

/// Encode an enrollment statement using the MJKLIC V1 deterministic-CBOR profile.
/// The nonce is mapped to a CBOR byte string, not an integer array.
pub fn encode_subject_enrollment_statement_v1(
    statement: &SubjectEnrollmentStatementV1,
    cbor: &dyn DeterministicCborCodec,
    limits: LicenseLimits,
) -> LifecycleResult<Vec<u8>> {
    if statement.protocol_version != 1
        || statement.payload_schema_version != 1
        || statement.container_version != 1
        || statement.purpose != "enroll-license-subject-key"
        || statement.nonce.len() != 32
    {
        return Err(input_error(
            "Subject enrollment statement must identify MJKLIC V1 and contain a 32-byte nonce",
        ));
    }
    let value = serde_json::to_value(statement).map_err(|error| {
        input_error(format!("Unable to serialize enrollment statement: {error}"))
    })?;
    let mut external = json_to_external(&value)?;
    let ExternalCborValue::Map(fields) = &mut external else {
        unreachable!()
    };
    let nonce = fields
        .iter_mut()
        .find_map(|(key, value)| match key {
            ExternalCborValue::Text(name) if name == "nonce" => Some(value),
            _ => None,
        })
        .ok_or_else(|| input_error("Subject enrollment statement nonce is missing"))?;
    *nonce = ExternalCborValue::Bytes(statement.nonce.clone());
    encode_value(&external, cbor, limits)
}

/// Build and sign an enrollment proof without exposing private-key material.
pub fn create_subject_enrollment_proof_v1(
    options: &CreateSubjectEnrollmentProofV1Options<'_>,
) -> LifecycleResult<SubjectEnrollmentProofV1> {
    let statement = build_subject_enrollment_statement_v1(&options.statement)?;
    let payload = encode_subject_enrollment_statement_v1(
        &statement,
        options.statement.cbor,
        options.statement.limits,
    )?;
    let signature = options
        .signing_provider
        .sign_detached(&SubjectEnrollmentSigningRequest {
            payload,
            domain: MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN,
            required_algorithms: statement.required_algorithms.clone(),
            timestamp: statement.proved_at.clone(),
            valid_until: statement.challenge_expires_at.clone(),
            allow_experimental: options.allow_experimental,
        })
        .map_err(|error| {
            MajikLicenseAuthorizationError::new(format!(
                "Subject key could not prove possession for enrollment: {error}"
            ))
        })?;
    Ok(SubjectEnrollmentProofV1 {
        challenge: options.statement.challenge.clone(),
        proved_at: statement.proved_at,
        signature,
    })
}
