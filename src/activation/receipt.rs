//! Strict detached activation-receipt parsing and independent verification.

use crate::adapters::majik_signature::{
    MajikSignatureAdapter, MajikSignatureDetachedVerifyRequest, ResolveSignatureAlgorithmsRequest,
};
use crate::core::cbor::DeterministicCborCodec;
use crate::core::errors::MajikLicenseInputError;
use crate::core::types::activation::{
    ActivationAuthorityTrustProvider, ActivationReceiptV1, ActivationReceiptVerificationContext,
    ActivationReceiptVerificationResult, ActivationReceiptVerifier,
    ActivationRecipientKeyEnrollment, ActivationStateConsumptionRequest,
    ActivationStateConsumptionResult, ActivationStateProvider, TrustedActivationAuthority,
    TrustedActivationAuthorityStatus,
};
use crate::core::types::key::{PublicKeyEncoding, SignerDescriptor, SubjectKeyBinding};
use crate::core::validation::guards::require_canonical_timestamp;
use crate::issuer::{LifecycleResult, MajikLicenseLifecycleError};
use crate::protocol::v1::activation_receipt::encode_activation_receipt_statement_v1;
use crate::protocol::v1::canonical::MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jiff::Timestamp;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::Arc;

const RECEIPT_KEYS: &[&str] = &["format", "version", "statement", "authoritySignature"];
const STATEMENT_KEYS: &[&str] = &[
    "protocolVersion",
    "payloadSchemaVersion",
    "containerVersion",
    "purpose",
    "licenseId",
    "finalizedLicenseDigest",
    "issuerId",
    "activationAuthority",
    "subjectId",
    "recipientKeyBinding",
    "recipientKeyFingerprint",
    "requiredAlgorithms",
    "deviceKeyFingerprint",
    "activationId",
    "challengeId",
    "activatedAt",
    "expiresAt",
    "seatReference",
    "activationScope",
];
const STATEMENT_REQUIRED: &[&str] = &[
    "protocolVersion",
    "payloadSchemaVersion",
    "containerVersion",
    "purpose",
    "licenseId",
    "finalizedLicenseDigest",
    "issuerId",
    "activationAuthority",
    "subjectId",
    "recipientKeyBinding",
    "recipientKeyFingerprint",
    "requiredAlgorithms",
    "activationId",
    "challengeId",
    "activatedAt",
];
const BINDING_KEYS: &[&str] = &["fingerprint", "keys", "enrolledAt", "enrollmentProofId"];
const KEY_KEYS: &[&str] = &["keyId", "algorithmId", "encoding", "publicKey"];

fn exact_keys(
    value: &Value,
    allowed: &[&str],
    required: &[&str],
    field: &str,
) -> LifecycleResult<()> {
    let object = value
        .as_object()
        .ok_or_else(|| MajikLicenseInputError::new(format!("{field} must be an object")))?;
    if object.keys().any(|key| !allowed.contains(&key.as_str()))
        || required.iter().any(|key| !object.contains_key(*key))
    {
        return Err(MajikLicenseInputError::new(format!(
            "{field} has missing or unexpected fields"
        ))
        .into());
    }
    Ok(())
}

fn string_field(value: &Value, field: &str, maximum: usize) -> LifecycleResult<()> {
    match value.as_str() {
        Some(text) if !text.trim().is_empty() && text.len() <= maximum => Ok(()),
        _ => Err(MajikLicenseInputError::new(format!(
            "{field} must be a bounded non-empty string"
        ))
        .into()),
    }
}

/// Parse untrusted activation receipt JSON, rejecting unknown fields and detaching all owned data.
pub fn parse_activation_receipt_v1(input: &Value) -> LifecycleResult<ActivationReceiptV1> {
    exact_keys(input, RECEIPT_KEYS, RECEIPT_KEYS, "activationReceipt")?;
    if input.get("format").and_then(Value::as_str) != Some("MJKLIC-ACTIVATION-RECEIPT")
        || input.get("version").and_then(Value::as_u64) != Some(1)
    {
        return Err(MajikLicenseInputError::new(
            "Activation receipt format or version is unsupported",
        )
        .into());
    }
    let statement = input
        .get("statement")
        .ok_or_else(|| MajikLicenseInputError::new("Activation receipt statement is missing"))?;
    exact_keys(
        statement,
        STATEMENT_KEYS,
        STATEMENT_REQUIRED,
        "activationReceipt.statement",
    )?;
    for (field, maximum) in [
        ("licenseId", 256),
        ("issuerId", 256),
        ("subjectId", 256),
        ("recipientKeyFingerprint", 256),
        ("activationId", 256),
        ("challengeId", 256),
    ] {
        string_field(&statement[field], field, maximum)?;
    }
    for field in ["activatedAt"] {
        let value = statement[field]
            .as_str()
            .ok_or_else(|| MajikLicenseInputError::new(format!("{field} must be a timestamp")))?;
        let json = Value::String(value.to_owned());
        require_canonical_timestamp(&json, field)
            .map_err(|error| MajikLicenseLifecycleError::Validation(error.into()))?;
    }
    for field in ["expiresAt"] {
        if let Some(value) = statement.get(field) {
            let text = value.as_str().ok_or_else(|| {
                MajikLicenseInputError::new(format!("{field} must be a timestamp"))
            })?;
            let json = Value::String(text.to_owned());
            require_canonical_timestamp(&json, field)
                .map_err(|error| MajikLicenseLifecycleError::Validation(error.into()))?;
        }
    }
    for (field, maximum) in [
        ("seatReference", 256),
        ("activationScope", 256),
        ("deviceKeyFingerprint", 256),
    ] {
        if let Some(value) = statement.get(field) {
            string_field(value, field, maximum)?;
        }
    }
    if statement["protocolVersion"].as_u64() != Some(1)
        || statement["payloadSchemaVersion"].as_u64() != Some(1)
        || statement["containerVersion"].as_u64() != Some(1)
        || statement["purpose"].as_str() != Some("activate-license")
    {
        return Err(MajikLicenseInputError::new(
            "Activation receipt protocol version or purpose is unsupported",
        )
        .into());
    }
    if statement["recipientKeyBinding"]["fingerprint"] != statement["recipientKeyFingerprint"] {
        return Err(MajikLicenseInputError::new(
            "Activation receipt recipient-key binding fingerprint does not match the statement fingerprint",
        ).into());
    }

    let digest = &statement["finalizedLicenseDigest"];
    exact_keys(
        digest,
        &["algorithm", "value"],
        &["algorithm", "value"],
        "finalizedLicenseDigest",
    )?;
    string_field(&digest["algorithm"], "finalizedLicenseDigest.algorithm", 64)?;
    string_field(&digest["value"], "finalizedLicenseDigest.value", 256)?;

    let authority = &statement["activationAuthority"];
    exact_keys(
        authority,
        &["authorityId", "keyId"],
        &["authorityId", "keyId"],
        "activationAuthority",
    )?;
    string_field(
        &authority["authorityId"],
        "activationAuthority.authorityId",
        256,
    )?;
    string_field(&authority["keyId"], "activationAuthority.keyId", 256)?;

    let binding = &statement["recipientKeyBinding"];
    exact_keys(
        binding,
        BINDING_KEYS,
        &["fingerprint", "keys"],
        "recipientKeyBinding",
    )?;
    string_field(
        &binding["fingerprint"],
        "recipientKeyBinding.fingerprint",
        256,
    )?;
    let keys = binding["keys"]
        .as_array()
        .ok_or_else(|| MajikLicenseInputError::new("recipientKeyBinding.keys must be an array"))?;
    if keys.is_empty() || keys.len() > 32 {
        return Err(MajikLicenseInputError::new(
            "Activation recipient binding must contain 1-32 keys",
        )
        .into());
    }
    let mut algorithms = HashSet::with_capacity(keys.len());
    let mut key_ids = HashSet::with_capacity(keys.len());
    for (index, key) in keys.iter().enumerate() {
        exact_keys(
            key,
            KEY_KEYS,
            KEY_KEYS,
            &format!("recipientKeyBinding.keys[{index}]"),
        )?;
        string_field(&key["keyId"], "recipientKeyBinding.keyId", 256)?;
        string_field(&key["algorithmId"], "recipientKeyBinding.algorithmId", 128)?;
        string_field(&key["publicKey"], "recipientKeyBinding.publicKey", 8192)?;
        if key["encoding"].as_str() != Some("base64url")
            || key["keyId"] != key["algorithmId"]
            || !algorithms.insert(key["algorithmId"].as_str().unwrap_or_default())
            || !key_ids.insert(key["keyId"].as_str().unwrap_or_default())
        {
            return Err(MajikLicenseInputError::new(
                "Activation recipient public-key descriptor is not canonical",
            )
            .into());
        }
        let encoded = key["publicKey"].as_str().unwrap_or_default();
        let bytes = URL_SAFE_NO_PAD.decode(encoded.as_bytes()).map_err(|_| {
            MajikLicenseInputError::new("Activation recipient public key is invalid Base64url")
        })?;
        if URL_SAFE_NO_PAD.encode(&bytes) != encoded {
            return Err(MajikLicenseInputError::new(
                "Activation recipient public key must use canonical unpadded Base64url",
            )
            .into());
        }
    }
    if binding.get("enrolledAt").is_some() {
        let value = binding["enrolledAt"].as_str().ok_or_else(|| {
            MajikLicenseInputError::new("recipientKeyBinding.enrolledAt must be a timestamp")
        })?;
        let json = Value::String(value.to_owned());
        require_canonical_timestamp(&json, "recipientKeyBinding.enrolledAt")
            .map_err(|error| MajikLicenseLifecycleError::Validation(error.into()))?;
    }
    if let Some(value) = binding.get("enrollmentProofId") {
        string_field(value, "recipientKeyBinding.enrollmentProofId", 256)?;
    }

    let algorithms = statement["requiredAlgorithms"].as_array().ok_or_else(|| {
        MajikLicenseInputError::new("Activation requiredAlgorithms must be an array")
    })?;
    if algorithms.is_empty() || algorithms.len() > 32 {
        return Err(MajikLicenseInputError::new(
            "Activation algorithm set must contain 1-32 entries",
        )
        .into());
    }
    let mut unique = HashSet::with_capacity(algorithms.len());
    for (index, algorithm) in algorithms.iter().enumerate() {
        string_field(algorithm, &format!("requiredAlgorithms[{index}]"), 128)?;
        if !unique.insert(algorithm.as_str().unwrap_or_default()) {
            return Err(MajikLicenseInputError::new(
                "Activation algorithm set contains duplicates",
            )
            .into());
        }
    }

    let signature = input
        .get("authoritySignature")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            MajikLicenseInputError::new("Activation authority signature must be an object")
        })?;
    if signature.is_empty() {
        return Err(MajikLicenseInputError::new(
            "Activation authority signature must not be empty",
        )
        .into());
    }
    serde_json::from_value(input.clone()).map_err(|error| {
        MajikLicenseInputError::new(format!("Activation receipt data shape is invalid: {error}"))
            .into()
    })
}

fn time(value: &str, field: &str) -> Result<Timestamp, &'static str> {
    let json = Value::String(value.to_owned());
    require_canonical_timestamp(&json, field).map_err(|_| "ACTIVATION_TIMESTAMP_INVALID")?;
    value
        .parse::<Timestamp>()
        .map_err(|_| "ACTIVATION_TIMESTAMP_INVALID")
}

fn stable_binding_matches(left: &SubjectKeyBinding, right: &SubjectKeyBinding) -> bool {
    if left.fingerprint != right.fingerprint
        || left.enrolled_at != right.enrolled_at
        || left.enrollment_proof_id != right.enrollment_proof_id
        || left.keys.len() != right.keys.len()
    {
        return false;
    }
    let mut left_keys = left.keys.clone();
    let mut right_keys = right.keys.clone();
    left_keys.sort_by(|a, b| {
        a.algorithm_id
            .cmp(&b.algorithm_id)
            .then(a.key_id.cmp(&b.key_id))
    });
    right_keys.sort_by(|a, b| {
        a.algorithm_id
            .cmp(&b.algorithm_id)
            .then(a.key_id.cmp(&b.key_id))
    });
    left_keys == right_keys
}

fn trusted_signer(
    trusted: &TrustedActivationAuthority,
    algorithms: &[String],
) -> Result<SignerDescriptor, &'static str> {
    if trusted.signer_id.trim().is_empty()
        || trusted.signer_id.len() > 256
        || trusted.keys.is_empty()
        || trusted.keys.len() > 32
        || algorithms.is_empty()
        || algorithms.len() > 32
    {
        return Err("ACTIVATION_AUTHORITY_KEY_INVALID");
    }

    let mut requested = algorithms.to_vec();
    requested.sort();
    if requested.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("ACTIVATION_AUTHORITY_KEY_INVALID");
    }

    // A trusted authority may publish a broader key set than a particular
    // receipt uses. Resolve the exact required subset, rejecting ambiguity.
    let mut keys = Vec::with_capacity(requested.len());
    for algorithm in requested {
        let mut matches = trusted
            .keys
            .iter()
            .filter(|key| key.algorithm_id == algorithm);
        let key = matches.next().ok_or("ACTIVATION_AUTHORITY_KEY_INVALID")?;
        if matches.next().is_some()
            || key.key_id != key.algorithm_id
            || key.encoding != PublicKeyEncoding::Base64Url
        {
            return Err("ACTIVATION_AUTHORITY_KEY_INVALID");
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(key.public_key.as_bytes())
            .map_err(|_| "ACTIVATION_AUTHORITY_KEY_INVALID")?;
        if URL_SAFE_NO_PAD.encode(&decoded) != key.public_key {
            return Err("ACTIVATION_AUTHORITY_KEY_INVALID");
        }
        keys.push(key.clone());
    }

    Ok(SignerDescriptor {
        signer_id: trusted.signer_id.clone(),
        keys,
    })
}

fn invalid(code: &str) -> ActivationReceiptVerificationResult {
    ActivationReceiptVerificationResult {
        valid: false,
        reason_code: Some(code.to_owned()),
    }
}

struct FirstTimeEnrollment {
    digest: crate::core::types::proofs::LicenseDigest,
    algorithms: Vec<String>,
}

fn verify_inner(
    receipt: &ActivationReceiptV1,
    context: &ActivationReceiptVerificationContext,
    cbor: &dyn DeterministicCborCodec,
    signature: &dyn MajikSignatureAdapter,
    trust: &dyn ActivationAuthorityTrustProvider,
    state: &dyn ActivationStateProvider,
    allow_experimental: bool,
) -> Result<(), &'static str> {
    let statement = &receipt.statement;
    if receipt.format != "MJKLIC-ACTIVATION-RECEIPT" || receipt.version != 1 {
        return Err("ACTIVATION_RECEIPT_VERSION_UNSUPPORTED");
    }
    if statement.license_id != context.license_id
        || statement.finalized_license_digest != context.finalized_license_digest
        || statement.issuer_id != context.issuer_id
        || statement.subject_id != context.subject_id
        || statement.recipient_key_fingerprint != context.recipient_key_fingerprint
        || statement.recipient_key_binding.fingerprint != statement.recipient_key_fingerprint
    {
        return Err("ACTIVATION_RECEIPT_CONTEXT_MISMATCH");
    }
    let now = time(&context.now, "activationContext.now")?;
    let license_issued = time(
        &context.license_issued_at,
        "activationContext.licenseIssuedAt",
    )?;
    let license_start = match context.license_not_before.as_deref() {
        Some(value) => time(value, "activationContext.licenseNotBefore")?.max(license_issued),
        None => license_issued,
    };
    let license_expiry = context
        .license_expires_at
        .as_deref()
        .map(|value| time(value, "activationContext.licenseExpiresAt"))
        .transpose()?;
    if now < license_start || license_expiry.is_some_and(|expiry| now >= expiry) {
        return Err("ACTIVATION_LICENSE_NOT_CURRENTLY_VALID");
    }
    let activated_at = time(&statement.activated_at, "activationReceipt.activatedAt")?;
    let receipt_expiry = statement
        .expires_at
        .as_deref()
        .map(|value| time(value, "activationReceipt.expiresAt"))
        .transpose()?;
    if activated_at < license_start
        || activated_at > now
        || license_expiry.is_some_and(|expiry| activated_at >= expiry)
        || receipt_expiry.is_some_and(|expiry| {
            expiry <= now
                || expiry <= activated_at
                || license_expiry.is_some_and(|license_end| expiry > license_end)
        })
    {
        return Err("ACTIVATION_RECEIPT_VALIDITY_INVALID");
    }
    if statement.device_key_fingerprint != context.device_key_fingerprint {
        return Err("ACTIVATION_DEVICE_KEY_MISMATCH");
    }

    let first_time = match context.recipient_key_enrollment {
        ActivationRecipientKeyEnrollment::FirstTime => {
            if context.expected_subject_key_binding.is_some()
                || statement.recipient_key_binding.enrolled_at.is_some()
                || statement
                    .recipient_key_binding
                    .enrollment_proof_id
                    .is_some()
            {
                return Err("ACTIVATION_FIRST_TIME_BINDING_HAS_ISSUER_PROVENANCE");
            }
            let digest =
                crate::activation::enrollment::compute_activation_recipient_key_binding_digest_v1(
                    &statement.recipient_key_binding,
                    cbor,
                    crate::core::limits::DEFAULT_LICENSE_LIMITS,
                )
                .map_err(|_| "ACTIVATION_RECIPIENT_KEY_BINDING_INVALID")?;
            let mut algorithms = statement
                .recipient_key_binding
                .keys
                .iter()
                .map(|key| key.algorithm_id.clone())
                .collect::<Vec<_>>();
            algorithms.sort();
            if algorithms.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err("ACTIVATION_RECIPIENT_KEY_ALGORITHM_SET_INVALID");
            }
            let signer = trusted_signer(
                &TrustedActivationAuthority {
                    authority_id: String::new(),
                    key_id: String::new(),
                    signer_id: statement.recipient_key_binding.fingerprint.clone(),
                    keys: statement.recipient_key_binding.keys.clone(),
                    status: TrustedActivationAuthorityStatus::Active,
                    not_before: None,
                    expires_at: None,
                    retired_at: None,
                    allowed_issuer_ids: None,
                },
                &algorithms,
            );
            if signer.is_err() {
                return Err("ACTIVATION_RECIPIENT_KEY_BINDING_INVALID");
            }
            let resolved = signature
                .resolve_algorithms(ResolveSignatureAlgorithmsRequest {
                    requested: Some(algorithms.clone()),
                    allow_experimental,
                })
                .map_err(|_| "ACTIVATION_RECIPIENT_KEY_ALGORITHM_UNSUPPORTED")?;
            if algorithms != resolved.algorithm_ids {
                return Err("ACTIVATION_RECIPIENT_KEY_ALGORITHM_SET_INVALID");
            }
            Some(FirstTimeEnrollment { digest, algorithms })
        }
        ActivationRecipientKeyEnrollment::PreEnrolled => {
            let expected = context
                .expected_subject_key_binding
                .as_ref()
                .ok_or("ACTIVATION_SUBJECT_KEY_BINDING_REQUIRED")?;
            if expected.fingerprint != context.recipient_key_fingerprint
                || !stable_binding_matches(&statement.recipient_key_binding, expected)
            {
                return Err("ACTIVATION_RECIPIENT_KEY_BINDING_MISMATCH");
            }
            None
        }
    };

    let algorithms = statement.required_algorithms.clone();
    let resolved = signature
        .resolve_algorithms(ResolveSignatureAlgorithmsRequest {
            requested: Some(algorithms.clone()),
            allow_experimental,
        })
        .map_err(|_| "ACTIVATION_ALGORITHM_UNSUPPORTED")?;
    if algorithms != resolved.algorithm_ids {
        return Err("ACTIVATION_ALGORITHM_SET_INVALID");
    }

    let authority = &statement.activation_authority;
    let trusted = trust
        .resolve(&authority.authority_id, &authority.key_id)
        .map_err(|_| "ACTIVATION_AUTHORITY_TRUST_UNAVAILABLE")?
        .ok_or("ACTIVATION_AUTHORITY_NOT_TRUSTED")?;
    if trusted.authority_id != authority.authority_id || trusted.key_id != authority.key_id {
        return Err("ACTIVATION_AUTHORITY_TRUST_INVALID");
    }
    match trusted.status {
        TrustedActivationAuthorityStatus::Revoked => return Err("ACTIVATION_AUTHORITY_REVOKED"),
        TrustedActivationAuthorityStatus::Active | TrustedActivationAuthorityStatus::Retired => {}
    }
    if trusted
        .allowed_issuer_ids
        .as_ref()
        .is_some_and(|ids| !ids.iter().any(|id| id == &context.issuer_id))
    {
        return Err("ACTIVATION_AUTHORITY_NOT_ALLOWED_FOR_ISSUER");
    }
    if let Some(value) = trusted.not_before.as_deref() {
        if activated_at < time(value, "trustedActivationAuthority.notBefore")? {
            return Err("ACTIVATION_AUTHORITY_NOT_YET_VALID");
        }
    }
    if let Some(value) = trusted.expires_at.as_deref() {
        if activated_at >= time(value, "trustedActivationAuthority.expiresAt")? {
            return Err("ACTIVATION_AUTHORITY_KEY_EXPIRED");
        }
    }
    match (trusted.status, trusted.retired_at.as_deref()) {
        (TrustedActivationAuthorityStatus::Retired, Some(value)) => {
            if activated_at >= time(value, "trustedActivationAuthority.retiredAt")? {
                return Err("ACTIVATION_AUTHORITY_RETIRED");
            }
        }
        (TrustedActivationAuthorityStatus::Retired, None) => {
            return Err("ACTIVATION_AUTHORITY_RETIRED")
        }
        (_, Some(value)) => {
            if activated_at >= time(value, "trustedActivationAuthority.retiredAt")? {
                return Err("ACTIVATION_AUTHORITY_RETIRED");
            }
        }
        _ => {}
    }
    let expected_signer = trusted_signer(&trusted, &resolved.algorithm_ids)?;
    let encoded = encode_activation_receipt_statement_v1(
        statement,
        cbor,
        crate::core::limits::DEFAULT_LICENSE_LIMITS,
    )
    .map_err(|_| "ACTIVATION_RECEIPT_INVALID")?;
    if !signature.verify_detached(&MajikSignatureDetachedVerifyRequest {
        record: receipt.authority_signature.clone(),
        payload: encoded,
        domain: MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN.to_owned(),
        required_algorithms: resolved.algorithm_ids,
        expected_signer,
        allow_experimental,
        expected_timestamp: statement.activated_at.clone(),
        expected_valid_until: statement.expires_at.clone(),
        now: Some(context.now.clone()),
    }) {
        return Err("ACTIVATION_RECEIPT_SIGNATURE_INVALID");
    }

    let state_request = ActivationStateConsumptionRequest {
        activation_authority: statement.activation_authority.clone(),
        challenge_id: statement.challenge_id.clone(),
        activation_id: statement.activation_id.clone(),
        license_id: context.license_id.clone(),
        finalized_license_digest: context.finalized_license_digest.clone(),
        issuer_id: context.issuer_id.clone(),
        subject_id: context.subject_id.clone(),
        recipient_key_fingerprint: context.recipient_key_fingerprint.clone(),
        required_algorithms: statement.required_algorithms.clone(),
        device_key_fingerprint: context.device_key_fingerprint.clone(),
        activated_at: statement.activated_at.clone(),
        expires_at: statement.expires_at.clone(),
        seat_reference: statement.seat_reference.clone(),
        activation_scope: statement.activation_scope.clone(),
        recipient_key_enrollment: context.recipient_key_enrollment,
        recipient_key_binding_digest: first_time.as_ref().map(|value| value.digest.clone()),
        recipient_key_algorithms: first_time.map(|value| value.algorithms),
    };
    match state
        .consume_challenge(&state_request)
        .map_err(|_| "ACTIVATION_STATE_UNAVAILABLE")?
    {
        ActivationStateConsumptionResult::Consumed
        | ActivationStateConsumptionResult::AlreadyActive => Ok(()),
        ActivationStateConsumptionResult::ChallengeNotFound => {
            Err("ACTIVATION_CHALLENGE_NOT_FOUND")
        }
        ActivationStateConsumptionResult::ChallengeExpired => Err("ACTIVATION_CHALLENGE_EXPIRED"),
        ActivationStateConsumptionResult::ChallengeBindingMismatch => {
            Err("ACTIVATION_CHALLENGE_BINDING_MISMATCH")
        }
        ActivationStateConsumptionResult::ReplayDetected => Err("ACTIVATION_REPLAY_DETECTED"),
        ActivationStateConsumptionResult::ActivationIdConflict => Err("ACTIVATION_ID_CONFLICT"),
        ActivationStateConsumptionResult::SeatLimitExceeded => {
            Err("ACTIVATION_SEAT_LIMIT_EXCEEDED")
        }
        ActivationStateConsumptionResult::SeatReservationInvalid => {
            Err("ACTIVATION_SEAT_RESERVATION_INVALID")
        }
    }
}

/// Concrete V1 verifier. It never trusts authority keys carried inside a receipt.
pub struct MajikLicenseActivationReceiptVerifierV1 {
    cbor: Arc<dyn DeterministicCborCodec>,
    signature: Arc<dyn MajikSignatureAdapter>,
    trust: Arc<dyn ActivationAuthorityTrustProvider>,
    state: Arc<dyn ActivationStateProvider>,
    allow_experimental: bool,
}

impl MajikLicenseActivationReceiptVerifierV1 {
    pub fn new(
        cbor: Arc<dyn DeterministicCborCodec>,
        signature: Arc<dyn MajikSignatureAdapter>,
        trust: Arc<dyn ActivationAuthorityTrustProvider>,
        state: Arc<dyn ActivationStateProvider>,
        allow_experimental: bool,
    ) -> Result<Self, MajikLicenseLifecycleError> {
        Ok(Self {
            cbor,
            signature,
            trust,
            state,
            allow_experimental,
        })
    }

    /// Verify an untrusted JSON receipt after strict parsing and detached-state validation.
    pub fn verify_json(
        &self,
        input: &Value,
        context: &ActivationReceiptVerificationContext,
    ) -> ActivationReceiptVerificationResult {
        let receipt = match parse_activation_receipt_v1(input) {
            Ok(value) => value,
            Err(_) => return invalid("ACTIVATION_RECEIPT_INVALID"),
        };
        self.verify(&receipt, context)
    }
}

impl ActivationReceiptVerifier for MajikLicenseActivationReceiptVerifierV1 {
    fn verify(
        &self,
        receipt: &ActivationReceiptV1,
        context: &ActivationReceiptVerificationContext,
    ) -> ActivationReceiptVerificationResult {
        let value = match serde_json::to_value(receipt) {
            Ok(value) => value,
            Err(_) => return invalid("ACTIVATION_RECEIPT_INVALID"),
        };
        let detached = match parse_activation_receipt_v1(&value) {
            Ok(value) => value,
            Err(_) => return invalid("ACTIVATION_RECEIPT_INVALID"),
        };
        match verify_inner(
            &detached,
            context,
            self.cbor.as_ref(),
            self.signature.as_ref(),
            self.trust.as_ref(),
            self.state.as_ref(),
            self.allow_experimental,
        ) {
            Ok(()) => ActivationReceiptVerificationResult {
                valid: true,
                reason_code: None,
            },
            Err(code) => invalid(code),
        }
    }
}
