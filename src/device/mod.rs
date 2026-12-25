//! Registered-device proof-of-possession and device registry orchestration.
//!
//! Device identity is obtained from an independent host registry. A fingerprint
//! alone is never accepted as proof; the detached signature is verified before
//! the durable challenge provider is asked to atomically consume the challenge.

use crate::adapters::majik_signature::{
    to_cbor_value, ExternalCborValue, MajikSignatureAdapter, MajikSignatureDetachedVerifyRequest,
    ResolveSignatureAlgorithmsRequest,
};
use crate::core::cbor::{DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS};
use crate::core::errors::{
    MajikLicenseAuthorizationError, MajikLicenseConfigurationError, MajikLicenseInputError,
    MajikLicensePolicyError,
};
use crate::core::model::MajikLicense;
pub use crate::core::types::device::{
    DeviceBindingPolicy, DeviceKeyRegistryProvider, DeviceKeyRegistryResolutionRequest,
    DeviceProofChallengeConsumptionRequest, DeviceProofChallengeConsumptionResult,
    DeviceProofChallengeContextV1, DeviceProofChallengeIssueRequest, DeviceProofChallengeV1,
    DeviceProofSigningProvider, DeviceProofSigningRequest, DeviceProofStateProvider,
    DeviceProofStatementV1, DeviceProofV1, RegisteredDeviceKeyStatus, RegisteredDeviceKeyV1,
    RequiredProofChallengesV1, MAX_DEVICE_PROOF_CHALLENGE_AGE_SECONDS,
};
use crate::core::types::key::{PublicKeyEncoding, SignerDescriptor};
use crate::core::utils::digests::sha256_digest;
use crate::core::validation::guards::require_canonical_timestamp;
use crate::factory::MajikLicenseFactory;
use crate::issuer::{LifecycleResult, MajikLicenseLifecycleError};
use crate::protocol::v1::canonical::MJKLIC_V1_DEVICE_SESSION_DOMAIN;
use crate::protocol::v1::wire::MajikLicenseV1WireMapper;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jiff::Timestamp;
use serde_json::Value;
use std::collections::HashSet;

/// Host-owned dependencies required to issue and verify registered-device proofs.
pub struct DeviceProofServiceOptions<'a> {
    pub factory: &'a MajikLicenseFactory,
    pub cbor: &'a dyn DeterministicCborCodec,
    pub signature: &'a dyn MajikSignatureAdapter,
    pub registry: &'a dyn DeviceKeyRegistryProvider,
    pub state: &'a dyn DeviceProofStateProvider,
    pub allow_experimental: bool,
}

/// A successfully resolved and structurally validated trusted device key.
#[derive(Debug, Clone)]
pub struct ResolvedRegisteredDeviceV1 {
    pub registration: RegisteredDeviceKeyV1,
    pub signer: SignerDescriptor,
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
                            "Device proof integer is outside the supported range",
                        )
                    },
                )?))
            } else {
                Err(MajikLicenseInputError::new(
                    "Device proof values must contain safe integers only",
                )
                .into())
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

fn canonical_payload_bytes(
    license: &MajikLicense,
    cbor: &dyn DeterministicCborCodec,
) -> LifecycleResult<Vec<u8>> {
    let wire = MajikLicenseV1WireMapper::new().payload_to_wire(license.payload())?;
    cbor.encode(&wire, MJKLIC_V1_CBOR_OPTIONS)
        .map_err(Into::into)
}

struct ResolveDeviceRegistrationOptions<'a> {
    license: &'a MajikLicense,
    registry: &'a dyn DeviceKeyRegistryProvider,
    signature: &'a dyn MajikSignatureAdapter,
    subject_id: &'a str,
    audience: &'a str,
    fingerprint: &'a str,
    now: &'a str,
    allow_experimental: bool,
}

fn resolve_device_registration(
    options: &ResolveDeviceRegistrationOptions<'_>,
) -> LifecycleResult<ResolvedRegisteredDeviceV1> {
    let license = options.license;
    let registry = options.registry;
    let signature = options.signature;
    let subject_id = options.subject_id;
    let audience = options.audience;
    let fingerprint = options.fingerprint;
    let now = options.now;
    let allow_experimental = options.allow_experimental;
    if fingerprint.trim().is_empty() || fingerprint.len() > 256 {
        return Err(MajikLicenseInputError::new(
            "Device fingerprint must be a bounded non-empty string",
        )
        .into());
    }
    let policy = license.payload().device_binding_policy.as_ref();
    let Some(DeviceBindingPolicy::RegisteredKey {
        required,
        allowed_fingerprints,
    }) = policy
    else {
        return Err(MajikLicensePolicyError::new(
            "The license does not require registered-device proof",
        )
        .into());
    };
    if !required {
        return Err(MajikLicensePolicyError::new(
            "Registered-device policy must be marked required",
        )
        .into());
    }
    if allowed_fingerprints
        .as_ref()
        .is_some_and(|items| !items.iter().any(|item| item == fingerprint))
    {
        return Err(MajikLicenseAuthorizationError::new(
            "Device fingerprint is outside the issuer-signed allowlist",
        )
        .into());
    }
    if !license
        .payload()
        .audience
        .iter()
        .any(|item| item == audience)
        || !license
            .payload()
            .subjects
            .iter()
            .any(|item| item.subject_id == subject_id)
    {
        return Err(MajikLicenseAuthorizationError::new(
            "Requested subject or audience is not licensed",
        )
        .into());
    }
    let registration = registry
        .resolve_registered_device(&DeviceKeyRegistryResolutionRequest {
            subject_id: subject_id.to_owned(),
            device_key_fingerprint: fingerprint.to_owned(),
            issuer_id: license.payload().issuer.issuer_id.clone(),
            license_id: license.payload().license_id.clone(),
            audience: audience.to_owned(),
            now: now.to_owned(),
        })
        .map_err(|_| MajikLicenseConfigurationError::new("Trusted device registry is unavailable"))?
        .ok_or_else(|| {
            MajikLicenseAuthorizationError::new("Registered device key was not found")
        })?;

    if registration.subject_id != subject_id
        || registration.fingerprint != fingerprint
        || registration.device_id.trim().is_empty()
        || registration.device_id.len() > 256
        || registration.signer_id.trim().is_empty()
        || registration.signer_id.len() > 256
    {
        return Err(MajikLicenseAuthorizationError::new(
            "Trusted device registration does not match the requested subject and fingerprint",
        )
        .into());
    }
    match registration.status {
        RegisteredDeviceKeyStatus::Active => {}
        RegisteredDeviceKeyStatus::Retired => {
            return Err(
                MajikLicenseAuthorizationError::new("Registered device key is retired").into(),
            )
        }
        RegisteredDeviceKeyStatus::Revoked => {
            return Err(
                MajikLicenseAuthorizationError::new("Registered device key is revoked").into(),
            )
        }
    }
    let now_ts = time(now, "deviceProof.now")?;
    let registered_at = time(
        &registration.registered_at,
        "registeredDeviceKey.registeredAt",
    )?;
    if registered_at > now_ts {
        return Err(
            MajikLicensePolicyError::new("Device registration timestamp is in the future").into(),
        );
    }
    if registration
        .revoked_at
        .as_deref()
        .map(|value| time(value, "registeredDeviceKey.revokedAt"))
        .transpose()?
        .is_some_and(|revoked_at| revoked_at <= now_ts)
    {
        return Err(MajikLicenseAuthorizationError::new("Registered device key is revoked").into());
    }
    if registration.keys.is_empty()
        || registration.keys.len() > 32
        || registration.required_algorithms.is_empty()
        || registration.required_algorithms.len() > 32
    {
        return Err(MajikLicensePolicyError::new(
            "Trusted device registration has an invalid public-key set",
        )
        .into());
    }
    let mut keys = registration.keys.clone();
    keys.sort_by(|left, right| left.algorithm_id.cmp(&right.algorithm_id));
    let mut algorithms = registration.required_algorithms.clone();
    algorithms.sort();
    let mut unique = HashSet::with_capacity(algorithms.len());
    if algorithms
        .iter()
        .any(|algorithm| algorithm.trim().is_empty() || !unique.insert(algorithm))
        || keys.len() != algorithms.len()
    {
        return Err(
            MajikLicensePolicyError::new("Trusted device algorithm set is malformed").into(),
        );
    }
    for (key, algorithm) in keys.iter().zip(algorithms.iter()) {
        if key.algorithm_id != *algorithm
            || key.key_id != key.algorithm_id
            || key.encoding != PublicKeyEncoding::Base64Url
        {
            return Err(MajikLicensePolicyError::new(
                "Trusted device public-key descriptors do not match its required algorithms",
            )
            .into());
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(key.public_key.as_bytes())
            .map_err(|_| {
                MajikLicenseInputError::new("Trusted device public key is not canonical Base64url")
            })?;
        if URL_SAFE_NO_PAD.encode(&decoded) != key.public_key {
            return Err(MajikLicenseInputError::new(
                "Trusted device public key is not canonical unpadded Base64url",
            )
            .into());
        }
    }
    let resolved = signature.resolve_algorithms(ResolveSignatureAlgorithmsRequest {
        requested: Some(algorithms.clone()),
        allow_experimental,
    })?;
    let mut resolved_ids = resolved.algorithm_ids;
    resolved_ids.sort();
    if resolved_ids != algorithms {
        return Err(MajikLicensePolicyError::new(
            "Trusted device algorithm set is not supported exactly",
        )
        .into());
    }
    let signer = SignerDescriptor {
        signer_id: registration.signer_id.clone(),
        keys,
    };
    let mut normalized = registration;
    normalized.keys = signer.keys.clone();
    normalized.required_algorithms = algorithms;
    Ok(ResolvedRegisteredDeviceV1 {
        registration: normalized,
        signer,
    })
}

fn validate_device_challenge(
    challenge: &DeviceProofChallengeV1,
    now: &str,
    license: &MajikLicense,
    registered_at: &str,
) -> LifecycleResult<()> {
    if challenge.challenge_id.trim().is_empty()
        || challenge.challenge_id.len() > 256
        || challenge.nonce.len() != 32
    {
        return Err(
            MajikLicenseInputError::new("Device challenge ID or nonce is malformed").into(),
        );
    }
    let issued = time(&challenge.issued_at, "deviceChallenge.issuedAt")?;
    let expires = time(&challenge.expires_at, "deviceChallenge.expiresAt")?;
    let current = time(now, "deviceChallenge.now")?;
    let registered = time(registered_at, "registeredDeviceKey.registeredAt")?;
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
        || issued < registered
        || issued > current
        || expires <= issued
        || expires <= current
        || expires.as_millisecond() - issued.as_millisecond()
            > (MAX_DEVICE_PROOF_CHALLENGE_AGE_SECONDS as i64) * 1_000
        || license_expiry.is_some_and(|expiry| expires > expiry)
    {
        return Err(MajikLicensePolicyError::new(
            "Device challenge is outside its five-minute or license validity window",
        )
        .into());
    }
    Ok(())
}

fn device_key_set_digest(
    device: &RegisteredDeviceKeyV1,
    cbor: &dyn DeterministicCborCodec,
    limits: crate::core::limits::LicenseLimits,
) -> LifecycleResult<crate::core::types::proofs::LicenseDigest> {
    let mut keys = device.keys.clone();
    keys.sort_by(|left, right| {
        left.algorithm_id
            .cmp(&right.algorithm_id)
            .then(left.key_id.cmp(&right.key_id))
    });
    let value = serde_json::to_value(keys).map_err(|error| {
        MajikLicenseInputError::new(format!("Unable to serialize device key set: {error}"))
    })?;
    let external = json_to_external(&value)?;
    let wire = to_cbor_value(&external, limits)?;
    let bytes = cbor.encode(&wire, MJKLIC_V1_CBOR_OPTIONS)?;
    Ok(sha256_digest(&bytes))
}

struct BuildDeviceProofStatementV1Options<'a> {
    license: &'a MajikLicense,
    factory: &'a MajikLicenseFactory,
    cbor: &'a dyn DeterministicCborCodec,
    challenge: &'a DeviceProofChallengeV1,
    device: &'a RegisteredDeviceKeyV1,
    subject_id: &'a str,
    audience: &'a str,
    proved_at: &'a str,
}

fn build_device_statement(
    options: &BuildDeviceProofStatementV1Options<'_>,
) -> LifecycleResult<DeviceProofStatementV1> {
    let license = options.license;
    let factory = options.factory;
    let cbor = options.cbor;
    let challenge = options.challenge;
    let device = options.device;
    let subject_id = options.subject_id;
    let audience = options.audience;
    let proved_at = options.proved_at;
    if !license.is_finalized() {
        return Err(MajikLicensePolicyError::new(
            "A finalized license is required for a device proof",
        )
        .into());
    }
    let proved = time(proved_at, "deviceProof.provedAt")?;
    validate_device_challenge(
        challenge,
        &challenge.issued_at,
        license,
        &device.registered_at,
    )?;
    let issued = time(&challenge.issued_at, "deviceProof.challenge.issuedAt")?;
    let expires = time(&challenge.expires_at, "deviceProof.challenge.expiresAt")?;
    if proved < issued || proved >= expires {
        return Err(MajikLicensePolicyError::new(
            "Device proof timestamp is outside the challenge window",
        )
        .into());
    }
    if !license
        .payload()
        .audience
        .iter()
        .any(|item| item == audience)
        || !license
            .payload()
            .subjects
            .iter()
            .any(|item| item.subject_id == subject_id)
    {
        return Err(MajikLicenseAuthorizationError::new(
            "Device proof subject or audience is not licensed",
        )
        .into());
    }
    let payload_bytes = canonical_payload_bytes(license, cbor)?;
    let license_bytes = factory.to_cbor(license)?;
    let key_set_digest = device_key_set_digest(device, cbor, factory.limits())?;
    Ok(DeviceProofStatementV1 {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
        purpose: "prove-license-device-session".to_owned(),
        license_id: license.payload().license_id.clone(),
        issuer_id: license.payload().issuer.issuer_id.clone(),
        issuer_key_id: license.payload().issuer.key_id.clone(),
        finalized_license_digest: sha256_digest(&license_bytes),
        payload_digest: sha256_digest(&payload_bytes),
        audience: audience.to_owned(),
        subject_id: subject_id.to_owned(),
        device_id: device.device_id.clone(),
        device_signer_id: device.signer_id.clone(),
        device_key_set_digest: key_set_digest,
        device_key_fingerprint: device.fingerprint.clone(),
        required_algorithms: device.required_algorithms.clone(),
        challenge_id: challenge.challenge_id.clone(),
        nonce: challenge.nonce.clone(),
        challenge_issued_at: challenge.issued_at.clone(),
        challenge_expires_at: challenge.expires_at.clone(),
        proved_at: proved_at.to_owned(),
    })
}

/// Encode a device statement while mapping its nonce to a CBOR byte string.
pub fn encode_device_proof_statement_v1(
    statement: &DeviceProofStatementV1,
    cbor: &dyn DeterministicCborCodec,
    limits: crate::core::limits::LicenseLimits,
) -> LifecycleResult<Vec<u8>> {
    if statement.protocol_version != 1
        || statement.payload_schema_version != 1
        || statement.container_version != 1
        || statement.purpose != "prove-license-device-session"
        || statement.nonce.len() != 32
    {
        return Err(MajikLicenseInputError::new(
            "Device statement has an unsupported version, purpose, or nonce",
        )
        .into());
    }
    let value = serde_json::to_value(statement).map_err(|error| {
        MajikLicenseInputError::new(format!("Unable to serialize device statement: {error}"))
    })?;
    let mut external = json_to_external(&value)?;
    let ExternalCborValue::Map(entries) = &mut external else {
        return Err(MajikLicenseInputError::new("Device statement must encode as a map").into());
    };
    let nonce = entries
        .iter_mut()
        .find_map(|(key, value)| match key {
            ExternalCborValue::Text(name) if name == "nonce" => Some(value),
            _ => None,
        })
        .ok_or_else(|| MajikLicenseInputError::new("Device statement nonce is missing"))?;
    *nonce = ExternalCborValue::Bytes(statement.nonce.clone());
    let wire = to_cbor_value(&external, limits)?;
    cbor.encode(&wire, MJKLIC_V1_CBOR_OPTIONS)
        .map_err(Into::into)
}

/// Resolve a trusted registry record and issue a fresh device challenge.
fn issue_device_proof_challenge_inner(
    options: &DeviceProofServiceOptions<'_>,
    license: &MajikLicense,
    subject_id: &str,
    audience: &str,
    device_fingerprint: &str,
    now: &str,
    allow_compound: bool,
) -> LifecycleResult<DeviceProofChallengeV1> {
    if !license.is_finalized() {
        return Err(MajikLicensePolicyError::new(
            "A finalized license is required to issue a device challenge",
        )
        .into());
    }
    if !allow_compound
        && license
            .payload()
            .subject_proof_policy
            .as_ref()
            .is_some_and(|policy| {
                matches!(
                    policy,
                    crate::core::types::acceptance::SubjectProofPolicy::Session { .. }
                )
            })
    {
        return Err(MajikLicensePolicyError::new("This license also requires subject-session proof; prepare both proof challenges together").into());
    }
    let device = resolve_device_registration(&ResolveDeviceRegistrationOptions {
        license,
        registry: options.registry,
        signature: options.signature,
        subject_id,
        audience,
        fingerprint: device_fingerprint,
        now,
        allow_experimental: options.allow_experimental,
    })?;
    let request = DeviceProofChallengeIssueRequest {
        context: DeviceProofChallengeContextV1 {
            license_id: license.payload().license_id.clone(),
            finalized_license_digest: sha256_digest(&options.factory.to_cbor(license)?),
            payload_digest: sha256_digest(&canonical_payload_bytes(license, options.cbor)?),
            issuer_id: license.payload().issuer.issuer_id.clone(),
            issuer_key_id: license.payload().issuer.key_id.clone(),
            subject_id: subject_id.to_owned(),
            audience: audience.to_owned(),
            device_id: device.registration.device_id.clone(),
            device_signer_id: device.registration.signer_id.clone(),
            device_key_set_digest: device_key_set_digest(
                &device.registration,
                options.cbor,
                options.factory.limits(),
            )?,
            device_key_fingerprint: device.registration.fingerprint.clone(),
            required_algorithms: device.registration.required_algorithms.clone(),
        },
        now: now.to_owned(),
    };
    let challenge = options.state.issue_challenge(&request).map_err(|_| {
        MajikLicenseConfigurationError::new("Device proof state provider is unavailable")
    })?;
    validate_device_challenge(&challenge, now, license, &device.registration.registered_at)?;
    Ok(challenge)
}

/// Issue a device challenge when no additional subject-session challenge is required.
pub fn issue_device_proof_challenge_v1(
    options: &DeviceProofServiceOptions<'_>,
    license: &MajikLicense,
    subject_id: &str,
    audience: &str,
    device_fingerprint: &str,
    now: &str,
) -> LifecycleResult<DeviceProofChallengeV1> {
    issue_device_proof_challenge_inner(
        options,
        license,
        subject_id,
        audience,
        device_fingerprint,
        now,
        false,
    )
}

pub(crate) fn issue_device_proof_challenge_for_combined_v1(
    options: &DeviceProofServiceOptions<'_>,
    license: &MajikLicense,
    subject_id: &str,
    audience: &str,
    device_fingerprint: &str,
    now: &str,
) -> LifecycleResult<DeviceProofChallengeV1> {
    issue_device_proof_challenge_inner(
        options,
        license,
        subject_id,
        audience,
        device_fingerprint,
        now,
        true,
    )
}

/// Inputs for creating a detached registered-device proof.
pub struct CreateDeviceProofV1Options<'a> {
    pub license: &'a MajikLicense,
    pub subject_id: &'a str,
    pub audience: &'a str,
    pub device_fingerprint: &'a str,
    pub challenge: &'a DeviceProofChallengeV1,
    pub proved_at: &'a str,
    pub signer: &'a dyn DeviceProofSigningProvider,
}

/// Create a detached registered-device proof using a local device key handle.
pub fn create_device_proof_v1(
    options: &DeviceProofServiceOptions<'_>,
    request: &CreateDeviceProofV1Options<'_>,
) -> LifecycleResult<DeviceProofV1> {
    let device = resolve_device_registration(&ResolveDeviceRegistrationOptions {
        license: request.license,
        registry: options.registry,
        signature: options.signature,
        subject_id: request.subject_id,
        audience: request.audience,
        fingerprint: request.device_fingerprint,
        now: request.proved_at,
        allow_experimental: options.allow_experimental,
    })?;
    let statement = build_device_statement(&BuildDeviceProofStatementV1Options {
        license: request.license,
        factory: options.factory,
        cbor: options.cbor,
        challenge: request.challenge,
        device: &device.registration,
        subject_id: request.subject_id,
        audience: request.audience,
        proved_at: request.proved_at,
    })?;
    let payload =
        encode_device_proof_statement_v1(&statement, options.cbor, options.factory.limits())?;
    let signature = request
        .signer
        .sign_detached(&DeviceProofSigningRequest {
            payload,
            domain: MJKLIC_V1_DEVICE_SESSION_DOMAIN,
            required_algorithms: statement.required_algorithms,
            timestamp: request.proved_at.to_owned(),
            valid_until: request.challenge.expires_at.clone(),
            allow_experimental: options.allow_experimental,
        })
        .map_err(|_| {
            MajikLicenseAuthorizationError::new(
                "Local registered-device key could not create a proof",
            )
        })?;
    Ok(DeviceProofV1 {
        challenge: request.challenge.clone(),
        proved_at: request.proved_at.to_owned(),
        signature,
    })
}

/// Inputs for verifying a detached registered-device proof.
pub struct VerifyDeviceProofV1Options<'a> {
    pub license: &'a MajikLicense,
    pub subject_id: &'a str,
    pub audience: &'a str,
    pub device_fingerprint: &'a str,
    pub proof: &'a DeviceProofV1,
    pub now: &'a str,
}

/// Verify a device signature against the current trusted registry entry; consume state only after verification.
pub fn verify_device_proof_v1(
    options: &DeviceProofServiceOptions<'_>,
    request: &VerifyDeviceProofV1Options<'_>,
) -> LifecycleResult<()> {
    let license = request.license;
    let subject_id = request.subject_id;
    let audience = request.audience;
    let device_fingerprint = request.device_fingerprint;
    let proof = request.proof;
    let now = request.now;
    let device = resolve_device_registration(&ResolveDeviceRegistrationOptions {
        license,
        registry: options.registry,
        signature: options.signature,
        subject_id,
        audience,
        fingerprint: device_fingerprint,
        now,
        allow_experimental: options.allow_experimental,
    })?;
    validate_device_challenge(
        &proof.challenge,
        now,
        license,
        &device.registration.registered_at,
    )?;
    let current = time(now, "deviceProof.now")?;
    let proved = time(&proof.proved_at, "deviceProof.provedAt")?;
    let issued = time(&proof.challenge.issued_at, "deviceProof.challenge.issuedAt")?;
    let expires = time(
        &proof.challenge.expires_at,
        "deviceProof.challenge.expiresAt",
    )?;
    if proved < issued
        || proved > current
        || proved >= expires
        || current.as_millisecond() - proved.as_millisecond()
            > (MAX_DEVICE_PROOF_CHALLENGE_AGE_SECONDS as i64) * 1_000
    {
        return Err(MajikLicensePolicyError::new(
            "Device proof is stale or outside the challenge window",
        )
        .into());
    }
    let statement = build_device_statement(&BuildDeviceProofStatementV1Options {
        license,
        factory: options.factory,
        cbor: options.cbor,
        challenge: &proof.challenge,
        device: &device.registration,
        subject_id,
        audience,
        proved_at: &proof.proved_at,
    })?;
    let payload =
        encode_device_proof_statement_v1(&statement, options.cbor, options.factory.limits())?;
    if !options
        .signature
        .verify_detached(&MajikSignatureDetachedVerifyRequest {
            record: proof.signature.clone(),
            payload,
            domain: MJKLIC_V1_DEVICE_SESSION_DOMAIN.to_owned(),
            required_algorithms: statement.required_algorithms.clone(),
            expected_signer: device.signer,
            allow_experimental: options.allow_experimental,
            expected_timestamp: proof.proved_at.clone(),
            expected_valid_until: Some(proof.challenge.expires_at.clone()),
            now: Some(now.to_owned()),
        })
    {
        return Err(MajikLicenseAuthorizationError::new(
            "Registered-device detached signature is invalid",
        )
        .into());
    }

    let signature_external = json_to_external(&Value::Object(proof.signature.clone()))?;
    let signature_cbor = to_cbor_value(&signature_external, options.factory.limits())?;
    let signature_bytes = options
        .cbor
        .encode(&signature_cbor, MJKLIC_V1_CBOR_OPTIONS)?;
    let context = DeviceProofChallengeContextV1 {
        license_id: license.payload().license_id.clone(),
        finalized_license_digest: sha256_digest(&options.factory.to_cbor(license)?),
        payload_digest: sha256_digest(&canonical_payload_bytes(license, options.cbor)?),
        issuer_id: license.payload().issuer.issuer_id.clone(),
        issuer_key_id: license.payload().issuer.key_id.clone(),
        subject_id: subject_id.to_owned(),
        audience: audience.to_owned(),
        device_id: device.registration.device_id.clone(),
        device_signer_id: device.registration.signer_id.clone(),
        device_key_set_digest: device_key_set_digest(
            &device.registration,
            options.cbor,
            options.factory.limits(),
        )?,
        device_key_fingerprint: device.registration.fingerprint.clone(),
        required_algorithms: device.registration.required_algorithms.clone(),
    };
    let request = DeviceProofChallengeConsumptionRequest {
        challenge_context: context,
        challenge: proof.challenge.clone(),
        proved_at: proof.proved_at.clone(),
        now: now.to_owned(),
        proof_digest: sha256_digest(&signature_bytes),
    };
    match options.state.consume_challenge(&request).map_err(|_| {
        MajikLicenseConfigurationError::new("Device proof state provider is unavailable")
    })? {
        DeviceProofChallengeConsumptionResult::Consumed
        | DeviceProofChallengeConsumptionResult::AlreadyConsumed => Ok(()),
        DeviceProofChallengeConsumptionResult::ChallengeNotFound => {
            Err(MajikLicenseAuthorizationError::new("Device challenge was not found").into())
        }
        DeviceProofChallengeConsumptionResult::ChallengeExpired => {
            Err(MajikLicenseAuthorizationError::new("Device challenge has expired").into())
        }
        DeviceProofChallengeConsumptionResult::ChallengeBindingMismatch => Err(
            MajikLicenseAuthorizationError::new("Device challenge context does not match").into(),
        ),
        DeviceProofChallengeConsumptionResult::ReplayDetected => {
            Err(MajikLicenseAuthorizationError::new("Device proof replay was detected").into())
        }
    }
}
