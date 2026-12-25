//! Subject-session proof-of-possession for finalized MJKLIC V1 licenses.
//!
//! Challenge persistence and one-time consumption are delegated to a host
//! provider. These helpers do not establish issuer trust; call them only after
//! the caller has independently verified issuer trust and finalization.

use crate::adapters::majik_signature::{
    to_cbor_value, ExternalCborValue, MajikSignatureAdapter, MajikSignatureDetachedVerifyRequest,
    ResolveSignatureAlgorithmsRequest,
};
use crate::core::cbor::{DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS};
use crate::core::errors::{
    MajikLicenseAuthorizationError, MajikLicenseConfigurationError, MajikLicenseInputError,
    MajikLicensePolicyError,
};
use crate::core::limits::LicenseLimits;
use crate::core::model::MajikLicense;
use crate::core::types::key::{PublicKeyEncoding, SignerDescriptor};
pub use crate::core::types::subject_proof::{
    SubjectSessionChallengeConsumptionRequest, SubjectSessionChallengeConsumptionResult,
    SubjectSessionChallengeIssueRequest, SubjectSessionChallengeV1,
    SubjectSessionProofStateProvider, SubjectSessionProofStatementV1, SubjectSessionProofV1,
};
use crate::core::utils::digests::sha256_digest;
use crate::core::validation::guards::require_canonical_timestamp;
use crate::factory::MajikLicenseFactory;
use crate::issuer::{LifecycleResult, MajikLicenseLifecycleError};
use crate::protocol::v1::canonical::MJKLIC_V1_SUBJECT_SESSION_DOMAIN;
use crate::protocol::v1::wire::MajikLicenseV1WireMapper;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jiff::Timestamp;
use majik_signature::protocol::v2::types::MultiSigEnvelopeV2JSON;
use majik_signature::{MajikSignatureEnvelopeV2, MajikSignatureRecordV2};
use serde_json::{Map, Value};
use std::collections::HashSet;

/// Local/non-exporting signing capability for a subject-session statement.
pub trait SubjectSessionSigningProvider: Send + Sync {
    fn sign_detached(
        &self,
        payload: &[u8],
        required_algorithms: &[String],
        timestamp: &str,
        valid_until: &str,
        allow_experimental: bool,
    ) -> Result<Map<String, Value>, Box<dyn std::error::Error + Send + Sync>>;
}

/// Inputs for verifying a proof and atomically consuming its challenge.
pub struct VerifySubjectSessionProofV1Options<'a> {
    pub license: &'a MajikLicense,
    pub factory: &'a MajikLicenseFactory,
    pub cbor: &'a dyn DeterministicCborCodec,
    pub signature: &'a dyn MajikSignatureAdapter,
    pub state: &'a dyn SubjectSessionProofStateProvider,
    pub proof: &'a SubjectSessionProofV1,
    pub subject_id: &'a str,
    pub audience: &'a str,
    pub now: &'a str,
    pub allow_experimental: bool,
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
        Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                Ok(ExternalCborValue::Integer(value))
            } else if let Some(value) = number.as_u64() {
                Ok(ExternalCborValue::Integer(i64::try_from(value).map_err(
                    |_| {
                        MajikLicenseInputError::new(
                            "Proof statement integer is outside the supported range",
                        )
                    },
                )?))
            } else {
                Err(
                    MajikLicenseInputError::new("Proof statements permit safe integers only")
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

fn signature_envelope(license: &MajikLicense) -> LifecycleResult<MajikSignatureEnvelopeV2> {
    let value =
        serde_json::to_value(&license.document().proofs.signature_envelope).map_err(|error| {
            MajikLicenseInputError::new(format!("Unable to serialize signature envelope: {error}"))
        })?;
    let json: MultiSigEnvelopeV2JSON = serde_json::from_value(value).map_err(|error| {
        MajikLicenseInputError::new(format!("Invalid Majik Signature V2 envelope: {error}"))
    })?;
    MajikSignatureEnvelopeV2::from_json(json).map_err(|error| {
        MajikLicenseInputError::new(format!("Invalid Majik Signature V2 envelope: {error}")).into()
    })
}

fn issuer_algorithms(license: &MajikLicense) -> LifecycleResult<Vec<String>> {
    let envelope = signature_envelope(license)?;
    let records = envelope
        .signatures()
        .iter()
        .filter(|record| record.signer_id() == license.payload().issuer.signer_id)
        .collect::<Vec<&MajikSignatureRecordV2>>();
    if records.len() != 1 {
        return Err(MajikLicensePolicyError::new(
            "Finalized license must contain exactly one issuer signature record",
        )
        .into());
    }
    let algorithms = records[0].algorithms();
    let mut seen = HashSet::with_capacity(algorithms.len());
    if algorithms.is_empty()
        || algorithms
            .iter()
            .any(|item| item.trim().is_empty() || !seen.insert(item))
    {
        return Err(MajikLicensePolicyError::new(
            "Issuer algorithm set must be unique and non-empty",
        )
        .into());
    }
    Ok(algorithms)
}

fn canonical_payload_bytes(
    license: &MajikLicense,
    cbor: &dyn DeterministicCborCodec,
) -> LifecycleResult<Vec<u8>> {
    let wire = MajikLicenseV1WireMapper::new().payload_to_wire(license.payload())?;
    cbor.encode(&wire, MJKLIC_V1_CBOR_OPTIONS)
        .map_err(Into::into)
}

fn signer_from_binding(
    fingerprint: &str,
    keys: &[crate::core::types::key::PublicKeyDescriptor],
    algorithms: &[String],
) -> LifecycleResult<SignerDescriptor> {
    if fingerprint.trim().is_empty()
        || fingerprint.len() > 256
        || keys.len() != algorithms.len()
        || keys.is_empty()
    {
        return Err(MajikLicensePolicyError::new(
            "Subject key binding does not match the required algorithm set",
        )
        .into());
    }
    let mut descriptors = keys.to_vec();
    descriptors.sort_by(|left, right| left.algorithm_id.cmp(&right.algorithm_id));
    let mut expected = algorithms.to_vec();
    expected.sort();
    let mut seen = HashSet::with_capacity(descriptors.len());
    for (descriptor, algorithm) in descriptors.iter().zip(expected.iter()) {
        if descriptor.algorithm_id != *algorithm
            || descriptor.key_id != descriptor.algorithm_id
            || descriptor.encoding != PublicKeyEncoding::Base64Url
            || !seen.insert(descriptor.algorithm_id.as_str())
        {
            return Err(MajikLicensePolicyError::new(
                "Subject key binding has a duplicate, unsupported, or mismatched key descriptor",
            )
            .into());
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(descriptor.public_key.as_bytes())
            .map_err(|_| {
                MajikLicenseInputError::new("Subject public key is not canonical Base64url")
            })?;
        if URL_SAFE_NO_PAD.encode(&decoded) != descriptor.public_key {
            return Err(MajikLicenseInputError::new(
                "Subject public key is not canonical unpadded Base64url",
            )
            .into());
        }
    }
    Ok(SignerDescriptor {
        signer_id: fingerprint.to_owned(),
        keys: descriptors,
    })
}

fn validate_challenge(
    challenge: &SubjectSessionChallengeV1,
    now: &str,
    license: &MajikLicense,
    maximum_age_seconds: u64,
) -> LifecycleResult<()> {
    if challenge.challenge_id.trim().is_empty()
        || challenge.challenge_id.len() > 256
        || challenge.nonce.len() != 32
    {
        return Err(MajikLicenseInputError::new(
            "Subject-session challenge ID or nonce is malformed",
        )
        .into());
    }
    let issued = time(&challenge.issued_at, "subjectSessionChallenge.issuedAt")?;
    let expires = time(&challenge.expires_at, "subjectSessionChallenge.expiresAt")?;
    let current = time(now, "subjectSessionChallenge.now")?;
    let issued_license = time(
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
    let age = expires.as_millisecond() - issued.as_millisecond();
    if expires <= issued
        || age <= 0
        || age > (maximum_age_seconds as i64) * 1_000
        || issued < issued_license
        || issued < not_before
        || issued > current
        || expires <= current
        || license_expiry.is_some_and(|expiry| expires > expiry)
    {
        return Err(MajikLicensePolicyError::new("Subject-session challenge is outside the signed challenge and license validity windows").into());
    }
    Ok(())
}

fn build_statement(
    license: &MajikLicense,
    factory: &MajikLicenseFactory,
    cbor: &dyn DeterministicCborCodec,
    challenge: &SubjectSessionChallengeV1,
    subject_id: &str,
    audience: &str,
    proved_at: &str,
) -> LifecycleResult<SubjectSessionProofStatementV1> {
    if !license.is_finalized() {
        return Err(MajikLicensePolicyError::new(
            "A finalized license is required for a subject-session proof",
        )
        .into());
    }
    if subject_id.trim().is_empty() || audience.trim().is_empty() {
        return Err(MajikLicenseInputError::new("Subject ID and audience are required").into());
    }
    let maximum_age = match license.payload().subject_proof_policy.as_ref() {
        Some(crate::core::types::acceptance::SubjectProofPolicy::Session { max_age_seconds }) => {
            *max_age_seconds
        }
        _ => {
            return Err(MajikLicensePolicyError::new(
                "The signed license does not require subject-session proof",
            )
            .into())
        }
    };
    let subject = license
        .payload()
        .subjects
        .iter()
        .find(|item| item.subject_id == subject_id)
        .ok_or_else(|| MajikLicensePolicyError::new("Subject is not licensed by this document"))?;
    if !license
        .payload()
        .audience
        .iter()
        .any(|item| item == audience)
    {
        return Err(MajikLicensePolicyError::new("Audience is not granted by this license").into());
    }
    let bindings = subject.key_bindings.as_deref().unwrap_or_default();
    if bindings.len() != 1 {
        return Err(MajikLicensePolicyError::new(
            "Session proof requires exactly one issuer-authenticated subject key binding",
        )
        .into());
    }
    let issued = time(&challenge.issued_at, "subjectSessionChallenge.issuedAt")?;
    let expires = time(&challenge.expires_at, "subjectSessionChallenge.expiresAt")?;
    let proved = time(proved_at, "subjectSessionProof.provedAt")?;
    validate_challenge(challenge, &challenge.issued_at, license, maximum_age)?;
    if proved < issued || proved >= expires {
        return Err(MajikLicensePolicyError::new(
            "Subject-session proof timestamp is outside the challenge window",
        )
        .into());
    }
    let algorithms = issuer_algorithms(license)?;
    let payload_bytes = canonical_payload_bytes(license, cbor)?;
    let license_bytes = factory.to_cbor(license)?;
    Ok(SubjectSessionProofStatementV1 {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
        purpose: "prove-license-session".to_owned(),
        license_id: license.payload().license_id.clone(),
        issuer_id: license.payload().issuer.issuer_id.clone(),
        issuer_key_id: license.payload().issuer.key_id.clone(),
        finalized_license_digest: sha256_digest(&license_bytes),
        payload_digest: sha256_digest(&payload_bytes),
        audience: audience.to_owned(),
        subject_id: subject_id.to_owned(),
        subject_key_fingerprint: bindings[0].fingerprint.clone(),
        required_algorithms: algorithms,
        challenge_id: challenge.challenge_id.clone(),
        nonce: challenge.nonce.clone(),
        challenge_issued_at: challenge.issued_at.clone(),
        challenge_expires_at: challenge.expires_at.clone(),
        proved_at: proved_at.to_owned(),
    })
}

/// Encode a session statement with the nonce represented as a CBOR byte string.
pub fn encode_subject_session_proof_statement_v1(
    statement: &SubjectSessionProofStatementV1,
    cbor: &dyn DeterministicCborCodec,
    limits: LicenseLimits,
) -> LifecycleResult<Vec<u8>> {
    if statement.protocol_version != 1
        || statement.payload_schema_version != 1
        || statement.container_version != 1
        || statement.purpose != "prove-license-session"
        || statement.nonce.len() != 32
    {
        return Err(MajikLicenseInputError::new(
            "Subject-session statement must identify MJKLIC V1 and contain a 32-byte nonce",
        )
        .into());
    }
    let json = serde_json::to_value(statement).map_err(|error| {
        MajikLicenseInputError::new(format!("Unable to serialize session statement: {error}"))
    })?;
    let mut external = json_to_external(&json)?;
    let ExternalCborValue::Map(entries) = &mut external else {
        return Err(
            MajikLicenseInputError::new("Subject-session statement must encode as a map").into(),
        );
    };
    let nonce = entries
        .iter_mut()
        .find_map(|(key, value)| match key {
            ExternalCborValue::Text(name) if name == "nonce" => Some(value),
            _ => None,
        })
        .ok_or_else(|| MajikLicenseInputError::new("Subject-session statement nonce is missing"))?;
    *nonce = ExternalCborValue::Bytes(statement.nonce.clone());
    let value = to_cbor_value(&external, limits)?;
    cbor.encode(&value, MJKLIC_V1_CBOR_OPTIONS)
        .map_err(Into::into)
}

/// Internal parameters for issuing a context-bound subject-session challenge.
struct IssueSubjectSessionChallengeOptions<'a> {
    license: &'a MajikLicense,
    factory: &'a MajikLicenseFactory,
    cbor: &'a dyn DeterministicCborCodec,
    state: &'a dyn SubjectSessionProofStateProvider,
    subject_id: &'a str,
    audience: &'a str,
    now: &'a str,
    allow_compound: bool,
}

/// Issue a context-bound session challenge through durable host-owned state.
fn issue_subject_session_challenge_inner(
    options: &IssueSubjectSessionChallengeOptions<'_>,
) -> LifecycleResult<SubjectSessionChallengeV1> {
    let license = options.license;
    let factory = options.factory;
    let cbor = options.cbor;
    let state = options.state;
    let subject_id = options.subject_id;
    let audience = options.audience;
    let now = options.now;
    if !license.is_finalized() {
        return Err(MajikLicensePolicyError::new(
            "A finalized license is required to issue a session challenge",
        )
        .into());
    }
    let max_age_seconds = match license.payload().subject_proof_policy.as_ref() {
        Some(crate::core::types::acceptance::SubjectProofPolicy::Session { max_age_seconds }) => {
            *max_age_seconds
        }
        _ => {
            return Err(MajikLicensePolicyError::new(
                "Subject-session proof is not required by this license",
            )
            .into())
        }
    };
    if !options.allow_compound
        && license
            .payload()
            .device_binding_policy
            .as_ref()
            .is_some_and(|policy| {
                matches!(
                    policy,
                    crate::core::types::device::DeviceBindingPolicy::RegisteredKey { .. }
                )
            })
    {
        return Err(MajikLicensePolicyError::new(
            "This license also requires device proof; prepare both proof challenges together",
        )
        .into());
    }
    let subject = license
        .payload()
        .subjects
        .iter()
        .find(|item| item.subject_id == subject_id)
        .ok_or_else(|| MajikLicensePolicyError::new("Subject is not licensed by this document"))?;
    let bindings = subject.key_bindings.as_deref().unwrap_or_default();
    if bindings.len() != 1 {
        return Err(MajikLicensePolicyError::new(
            "Session proof requires exactly one issuer-authenticated subject key binding",
        )
        .into());
    }
    if !license
        .payload()
        .audience
        .iter()
        .any(|item| item == audience)
    {
        return Err(MajikLicensePolicyError::new("Audience is not granted by this license").into());
    }
    let request = SubjectSessionChallengeIssueRequest {
        license_id: license.payload().license_id.clone(),
        finalized_license_digest: sha256_digest(&factory.to_cbor(license)?),
        payload_digest: sha256_digest(&canonical_payload_bytes(license, cbor)?),
        issuer_id: license.payload().issuer.issuer_id.clone(),
        issuer_key_id: license.payload().issuer.key_id.clone(),
        subject_id: subject_id.to_owned(),
        audience: audience.to_owned(),
        subject_key_fingerprint: bindings[0].fingerprint.clone(),
        required_algorithms: issuer_algorithms(license)?,
        max_age_seconds,
        now: now.to_owned(),
    };
    let challenge = state.issue_challenge(&request).map_err(|_| {
        MajikLicenseConfigurationError::new(
            "Subject-session challenge state provider is unavailable",
        )
    })?;
    validate_challenge(&challenge, now, license, max_age_seconds)?;
    Ok(challenge)
}

/// Issue a subject-session challenge when no additional device challenge is required.
pub fn issue_subject_session_challenge_v1(
    license: &MajikLicense,
    factory: &MajikLicenseFactory,
    cbor: &dyn DeterministicCborCodec,
    state: &dyn SubjectSessionProofStateProvider,
    subject_id: &str,
    audience: &str,
    now: &str,
) -> LifecycleResult<SubjectSessionChallengeV1> {
    issue_subject_session_challenge_inner(&IssueSubjectSessionChallengeOptions {
        license,
        factory,
        cbor,
        state,
        subject_id,
        audience,
        now,
        allow_compound: false,
    })
}

pub(crate) fn issue_subject_session_challenge_for_combined_v1(
    license: &MajikLicense,
    factory: &MajikLicenseFactory,
    cbor: &dyn DeterministicCborCodec,
    state: &dyn SubjectSessionProofStateProvider,
    subject_id: &str,
    audience: &str,
    now: &str,
) -> LifecycleResult<SubjectSessionChallengeV1> {
    issue_subject_session_challenge_inner(&IssueSubjectSessionChallengeOptions {
        license,
        factory,
        cbor,
        state,
        subject_id,
        audience,
        now,
        allow_compound: true,
    })
}

/// Inputs for creating a detached subject-session proof with a non-exporting signer.
pub struct CreateSubjectSessionProofV1Options<'a> {
    pub license: &'a MajikLicense,
    pub factory: &'a MajikLicenseFactory,
    pub cbor: &'a dyn DeterministicCborCodec,
    pub challenge: &'a SubjectSessionChallengeV1,
    pub subject_id: &'a str,
    pub audience: &'a str,
    pub proved_at: &'a str,
    pub signer: &'a dyn SubjectSessionSigningProvider,
    pub allow_experimental: bool,
}

/// Create a detached subject-session proof through a non-exporting signing capability.
pub fn create_subject_session_proof_v1(
    options: &CreateSubjectSessionProofV1Options<'_>,
) -> LifecycleResult<SubjectSessionProofV1> {
    let statement = build_statement(
        options.license,
        options.factory,
        options.cbor,
        options.challenge,
        options.subject_id,
        options.audience,
        options.proved_at,
    )?;
    let payload = encode_subject_session_proof_statement_v1(
        &statement,
        options.cbor,
        options.factory.limits(),
    )?;
    let signature = options
        .signer
        .sign_detached(
            &payload,
            &statement.required_algorithms,
            options.proved_at,
            &options.challenge.expires_at,
            options.allow_experimental,
        )
        .map_err(|_| {
            MajikLicenseAuthorizationError::new(
                "Local subject key could not create a session proof",
            )
        })?;
    Ok(SubjectSessionProofV1 {
        challenge: options.challenge.clone(),
        proved_at: options.proved_at.to_owned(),
        signature,
    })
}

/// Verify a detached proof and consume its challenge only after cryptographic success.
pub fn verify_subject_session_proof_v1(
    options: &VerifySubjectSessionProofV1Options<'_>,
) -> LifecycleResult<()> {
    let max_age = match options.license.payload().subject_proof_policy.as_ref() {
        Some(crate::core::types::acceptance::SubjectProofPolicy::Session { max_age_seconds }) => {
            *max_age_seconds
        }
        _ => {
            return Err(MajikLicensePolicyError::new(
                "Session proof is not required by this license",
            )
            .into())
        }
    };
    validate_challenge(
        &options.proof.challenge,
        options.now,
        options.license,
        max_age,
    )?;
    let now = time(options.now, "subjectSessionProof.now")?;
    let proved = time(&options.proof.proved_at, "subjectSessionProof.provedAt")?;
    let issued = time(
        &options.proof.challenge.issued_at,
        "subjectSessionProof.challenge.issuedAt",
    )?;
    let expires = time(
        &options.proof.challenge.expires_at,
        "subjectSessionProof.challenge.expiresAt",
    )?;
    if proved < issued
        || proved > now
        || proved >= expires
        || now.as_millisecond() - proved.as_millisecond() > (max_age as i64) * 1_000
    {
        return Err(MajikLicensePolicyError::new(
            "Subject-session proof is stale or outside its challenge window",
        )
        .into());
    }
    let statement = build_statement(
        options.license,
        options.factory,
        options.cbor,
        &options.proof.challenge,
        options.subject_id,
        options.audience,
        &options.proof.proved_at,
    )?;
    let binding = options
        .license
        .payload()
        .subjects
        .iter()
        .find(|item| item.subject_id == options.subject_id)
        .and_then(|subject| subject.key_bindings.as_ref())
        .and_then(|bindings| (bindings.len() == 1).then(|| bindings[0].clone()))
        .ok_or_else(|| {
            MajikLicensePolicyError::new("Subject key binding is missing or ambiguous")
        })?;
    let expected_signer = signer_from_binding(
        &binding.fingerprint,
        &binding.keys,
        &statement.required_algorithms,
    )?;
    let resolved = options
        .signature
        .resolve_algorithms(ResolveSignatureAlgorithmsRequest {
            requested: Some(statement.required_algorithms.clone()),
            allow_experimental: options.allow_experimental,
        })?;
    let mut expected = statement.required_algorithms.clone();
    let mut resolved_ids = resolved.algorithm_ids;
    expected.sort();
    resolved_ids.sort();
    if expected != resolved_ids {
        return Err(MajikLicensePolicyError::new(
            "Resolved algorithms differ from the issuer-required session set",
        )
        .into());
    }
    let payload = encode_subject_session_proof_statement_v1(
        &statement,
        options.cbor,
        options.factory.limits(),
    )?;
    if !options
        .signature
        .verify_detached(&MajikSignatureDetachedVerifyRequest {
            record: options.proof.signature.clone(),
            payload,
            domain: MJKLIC_V1_SUBJECT_SESSION_DOMAIN.to_owned(),
            required_algorithms: statement.required_algorithms.clone(),
            expected_signer,
            allow_experimental: options.allow_experimental,
            expected_timestamp: options.proof.proved_at.clone(),
            expected_valid_until: Some(options.proof.challenge.expires_at.clone()),
            now: Some(options.now.to_owned()),
        })
    {
        return Err(MajikLicenseAuthorizationError::new(
            "Subject-session detached signature is invalid",
        )
        .into());
    }

    let signature_external = json_to_external(&Value::Object(options.proof.signature.clone()))?;
    let signature_cbor = to_cbor_value(&signature_external, options.factory.limits())?;
    let signature_bytes = options
        .cbor
        .encode(&signature_cbor, MJKLIC_V1_CBOR_OPTIONS)?;
    let request = SubjectSessionChallengeConsumptionRequest {
        license_id: statement.license_id,
        finalized_license_digest: statement.finalized_license_digest,
        payload_digest: statement.payload_digest,
        issuer_id: statement.issuer_id,
        issuer_key_id: statement.issuer_key_id,
        subject_id: statement.subject_id,
        audience: statement.audience,
        subject_key_fingerprint: statement.subject_key_fingerprint,
        required_algorithms: statement.required_algorithms,
        max_age_seconds: max_age,
        now: options.now.to_owned(),
        challenge: options.proof.challenge.clone(),
        proved_at: options.proof.proved_at.clone(),
        proof_digest: sha256_digest(&signature_bytes),
    };
    match options.state.consume_challenge(&request).map_err(|_| {
        MajikLicenseConfigurationError::new(
            "Subject-session challenge state provider is unavailable",
        )
    })? {
        SubjectSessionChallengeConsumptionResult::Consumed
        | SubjectSessionChallengeConsumptionResult::AlreadyConsumed => Ok(()),
        SubjectSessionChallengeConsumptionResult::ChallengeNotFound => Err(
            MajikLicenseAuthorizationError::new("Subject-session challenge was not found").into(),
        ),
        SubjectSessionChallengeConsumptionResult::ChallengeExpired => {
            Err(MajikLicenseAuthorizationError::new("Subject-session challenge has expired").into())
        }
        SubjectSessionChallengeConsumptionResult::ChallengeBindingMismatch => Err(
            MajikLicenseAuthorizationError::new("Subject-session challenge context does not match")
                .into(),
        ),
        SubjectSessionChallengeConsumptionResult::ReplayDetected => Err(
            MajikLicenseAuthorizationError::new("Subject-session proof replay was detected").into(),
        ),
    }
}
