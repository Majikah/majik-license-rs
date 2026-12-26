//! Full MJKLIC V1 verification with independent trust and fail-closed policy gates.

use crate::adapters::majik_signature::{
    to_cbor_value, ExternalCborValue, MajikSignatureAdapter, MajikSignatureDetachedVerifyRequest,
    MajikSignatureVerifyRequest, ResolveSignatureAlgorithmsRequest,
};
use crate::core::cbor::{DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS};
use crate::core::model::MajikLicense;
use crate::core::types::acceptance::{RecipientAcceptancePolicy, SubjectProofPolicy};
use crate::core::types::activation::{
    ActivationReceiptVerificationContext, ActivationReceiptVerifier,
    ActivationRecipientKeyEnrollment, ActivationStatus, LicenseActivationPolicyV1,
};
use crate::core::types::constraints::LicenseConstraint;
use crate::core::types::extensions::{
    CriticalExtensionEvaluationContext, CriticalExtensionEvaluator,
};
use crate::core::types::issuer::{IssuerTrustProvider, TrustedIssuerKey, TrustedIssuerKeyStatus};
use crate::core::types::key::{
    PublicKeyDescriptor, PublicKeyEncoding, SignerDescriptor, SubjectKeyBinding,
};
use crate::core::types::options::VerificationOptions;
use crate::core::types::payload::LicensePayloadV1;
use crate::core::types::proofs::{LicenseDigest, RecipientAcceptanceStatementV1};
use crate::core::types::result::{
    VerificationCheck, VerificationCheckStatus, VerificationChecks, VerificationIssue,
    VerificationResult,
};
use crate::core::types::revocation::{
    RevocationCheckContext, RevocationProvider, RevocationStatusValue,
    DEFAULT_REVOCATION_STATUS_MAX_AGE_SECONDS, MAX_REVOCATION_STATUS_MAX_AGE_SECONDS,
};
use crate::core::utils::digests::sha256_digest;
use crate::core::validation::guards::require_canonical_timestamp;
use crate::device::{DeviceKeyRegistryProvider, DeviceProofStateProvider};
use crate::factory::MajikLicenseFactory;
use crate::protocol::v1::canonical::{
    MJKLIC_V1_ACCEPTANCE_DOMAIN, MJKLIC_V1_FINALIZATION_DOMAIN, MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
};
use crate::protocol::v1::wire::MajikLicenseV1WireMapper;
use crate::subject_proof::SubjectSessionProofStateProvider;
use crate::verifier::{
    proof_verification_error_code, verify_required_proofs_v1, RequiredProofEvidenceV1,
    RequiredProofVerificationServiceOptions,
};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use jiff::Timestamp;
use majik_signature::protocol::v2::types::MultiSigEnvelopeV2JSON;
use majik_signature::{ExpectedSignerV2, MajikSignatureEnvelopeV2, SignerKeyEntry};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// Accepted inputs for full V1 verification.
pub enum LicenseVerificationInput<'a> {
    License(&'a MajikLicense),
    Document(&'a crate::core::types::document::MjklicDocumentV1),
    Json(&'a Value),
    Cbor(&'a [u8]),
}

/// All host-owned dependencies used by the full verifier.
pub struct MajikLicenseVerifierV1ServiceOptions<'a> {
    pub factory: &'a MajikLicenseFactory,
    pub cbor: &'a dyn DeterministicCborCodec,
    pub signature: &'a dyn MajikSignatureAdapter,
    pub issuer_trust: &'a dyn IssuerTrustProvider,
    pub activation_receipt_verifier: Option<&'a dyn ActivationReceiptVerifier>,
    pub revocation_provider: Option<&'a dyn RevocationProvider>,
    pub critical_extension_evaluator: Option<&'a dyn CriticalExtensionEvaluator>,
    pub subject_session_state: Option<&'a dyn SubjectSessionProofStateProvider>,
    pub device_key_registry: Option<&'a dyn DeviceKeyRegistryProvider>,
    pub device_proof_state: Option<&'a dyn DeviceProofStateProvider>,
    pub allow_experimental: bool,
}

/// Concrete full verifier. It authenticates issuer trust and signatures before
/// accepting any issuer-supplied public key or applying runtime policy.
pub struct MajikLicenseVerifierV1Service<'a> {
    options: MajikLicenseVerifierV1ServiceOptions<'a>,
}

impl<'a> MajikLicenseVerifierV1Service<'a> {
    pub fn new(options: MajikLicenseVerifierV1ServiceOptions<'a>) -> Self {
        Self { options }
    }

    /// Verify a license and return each independent check and authorization gate.
    pub fn verify_detailed(
        &self,
        input: LicenseVerificationInput<'_>,
        options: &VerificationOptions,
    ) -> VerificationResult {
        let mut checks = initial_checks();
        let mut issues = Vec::new();
        let license = match self.parse_input(input) {
            Ok(license) => license,
            Err(message) => {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::Structure,
                    "DOCUMENT_INVALID",
                    &message,
                );
                checks.version = VerificationCheckStatus::Failed;
                return finish(checks, issues, false, ActivationStatus::Invalid);
            }
        };
        checks.structure = VerificationCheckStatus::Passed;
        checks.version = VerificationCheckStatus::Passed;

        let payload = license.payload();
        let finalized = license.is_finalized();
        let activation_required = payload.activation_policy == LicenseActivationPolicyV1::Required;
        let pending_activation_status = if activation_required {
            ActivationStatus::Required
        } else {
            ActivationStatus::NotRequired
        };

        if !finalized {
            checks.seal = VerificationCheckStatus::Failed;
            checks.finalization_attestation = VerificationCheckStatus::Failed;
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::FinalizationAttestation,
                "LICENSE_PENDING",
                "An unfinalized pending license is never usable.",
            );
            return finish(checks, issues, false, pending_activation_status);
        }

        let now = options
            .now
            .clone()
            .unwrap_or_else(|| format!("{:.3}", Timestamp::now()));
        let now_value = Value::String(now.clone());
        if require_canonical_timestamp(&now_value, "verification.now").is_err() {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::Validity,
                "VERIFICATION_TIME_INVALID",
                "Verification time must be a canonical ISO-8601 UTC timestamp.",
            );
            return finish(checks, issues, true, pending_activation_status);
        }
        let now_time = match parse_timestamp(&now, "verification.now") {
            Ok(value) => value,
            Err(_) => {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::Validity,
                    "VERIFICATION_TIME_INVALID",
                    "Verification time must be a canonical ISO-8601 UTC timestamp.",
                );
                return finish(checks, issues, true, pending_activation_status);
            }
        };

        let issued_at =
            match parse_timestamp(&payload.validity.issued_at, "payload.validity.issuedAt") {
                Ok(value) => value,
                Err(_) => {
                    add_issue(
                        &mut checks,
                        &mut issues,
                        VerificationCheck::Validity,
                        "LICENSE_VALIDITY_INVALID",
                        "License validity timestamps are malformed.",
                    );
                    return finish(checks, issues, true, pending_activation_status);
                }
            };
        let not_before_value = payload
            .validity
            .not_before
            .as_deref()
            .unwrap_or(&payload.validity.issued_at);
        let not_before = match parse_timestamp(not_before_value, "payload.validity.notBefore") {
            Ok(value) => value,
            Err(_) => {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::Validity,
                    "LICENSE_VALIDITY_INVALID",
                    "License validity timestamps are malformed.",
                );
                return finish(checks, issues, true, pending_activation_status);
            }
        };
        let expires_at = match payload.validity.expires_at.as_deref() {
            Some(value) => match parse_timestamp(value, "payload.validity.expiresAt") {
                Ok(parsed) => Some(parsed),
                Err(_) => {
                    add_issue(
                        &mut checks,
                        &mut issues,
                        VerificationCheck::Validity,
                        "LICENSE_VALIDITY_INVALID",
                        "License validity timestamps are malformed.",
                    );
                    return finish(checks, issues, true, pending_activation_status);
                }
            },
            None => None,
        };
        if issued_at > now_time {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::Validity,
                "LICENSE_NOT_YET_ISSUED",
                "License issuance time is in the future.",
            );
        }
        if not_before > now_time {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::Validity,
                "LICENSE_NOT_YET_VALID",
                "License is not yet within its validity window.",
            );
        }
        if expires_at.is_some_and(|expiry| now_time >= expiry) {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::Validity,
                "LICENSE_EXPIRED",
                "License has expired.",
            );
        }
        if checks.validity != VerificationCheckStatus::Failed {
            checks.validity = VerificationCheckStatus::Passed;
        }

        if let Some(audience) = options.audience.as_deref() {
            if payload.audience.iter().any(|item| item == audience) {
                checks.audience = VerificationCheckStatus::Passed;
            } else {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::Audience,
                    "AUDIENCE_MISMATCH",
                    "License is not issued for the requested application audience.",
                );
            }
        }
        if let Some(subject_id) = options.subject_id.as_deref() {
            if payload
                .subjects
                .iter()
                .any(|subject| subject.subject_id == subject_id)
            {
                checks.subject = VerificationCheckStatus::Passed;
            } else {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::Subject,
                    "SUBJECT_NOT_LICENSED",
                    "The requested subject is not present in this license.",
                );
            }
        }

        // Resolve issuer identity from an independent trust source before using any
        // public keys or signer IDs embedded in the license.
        let trusted = match self
            .options
            .issuer_trust
            .resolve(&payload.issuer.issuer_id, &payload.issuer.key_id)
        {
            Ok(Some(value)) => value,
            Ok(None) => {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::IssuerTrust,
                    "ISSUER_NOT_TRUSTED",
                    "The license issuer key is not present in the configured trust store.",
                );
                return finish(checks, issues, true, pending_activation_status);
            }
            Err(_) => {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::IssuerTrust,
                    "ISSUER_TRUST_UNAVAILABLE",
                    "Unable to resolve issuer trust from the configured trust provider.",
                );
                return finish(checks, issues, true, pending_activation_status);
            }
        };
        if trusted.issuer_id != payload.issuer.issuer_id
            || trusted.key_id != payload.issuer.key_id
            || trusted.signer_id != payload.issuer.signer_id
        {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::IssuerTrust,
                "ISSUER_DESCRIPTOR_MISMATCH",
                "License issuer identity does not match the independently trusted issuer key.",
            );
            return finish(checks, issues, true, pending_activation_status);
        }
        if trusted.status == TrustedIssuerKeyStatus::Revoked {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::IssuerTrust,
                "ISSUER_KEY_REVOKED",
                "The issuer signing key is revoked.",
            );
            return finish(checks, issues, true, pending_activation_status);
        }
        if trusted.not_before.as_deref().is_some_and(|value| {
            match parse_timestamp(value, "trustedIssuer.notBefore") {
                Ok(bound) => issued_at < bound,
                Err(_) => true,
            }
        }) {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::IssuerTrust,
                "ISSUER_KEY_VALIDITY",
                "Issuer key was not valid at the license issuance time.",
            );
            return finish(checks, issues, true, pending_activation_status);
        }
        if trusted.expires_at.as_deref().is_some_and(|value| {
            match parse_timestamp(value, "trustedIssuer.expiresAt") {
                Ok(bound) => issued_at >= bound,
                Err(_) => true,
            }
        }) {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::IssuerTrust,
                "ISSUER_KEY_VALIDITY",
                "Issuer key had expired at the license issuance time.",
            );
            return finish(checks, issues, true, pending_activation_status);
        }
        checks.issuer_trust = VerificationCheckStatus::Passed;

        let envelope = license.document().proofs.signature_envelope.clone();
        let envelope_json = match serde_json::to_value(&envelope) {
            Ok(value) => value,
            Err(_) => {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::AlgorithmPolicy,
                    "SIGNATURE_ENVELOPE_INVALID",
                    "Majik Signature V2 envelope is malformed.",
                );
                return finish(checks, issues, true, pending_activation_status);
            }
        };
        let native_envelope =
            match serde_json::from_value::<MultiSigEnvelopeV2JSON>(envelope_json.clone())
                .ok()
                .and_then(|json| MajikSignatureEnvelopeV2::from_json(json).ok())
            {
                Some(value) => value,
                None => {
                    add_issue(
                        &mut checks,
                        &mut issues,
                        VerificationCheck::AlgorithmPolicy,
                        "SIGNATURE_ENVELOPE_INVALID",
                        "Majik Signature V2 envelope could not be decoded by the native verifier.",
                    );
                    return finish(checks, issues, true, pending_activation_status);
                }
            };
        if !native_envelope.verify_policy_integrity().valid {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::AlgorithmPolicy,
                "SIGNATURE_POLICY_INTEGRITY",
                "V2 envelope policy integrity verification failed.",
            );
            return finish(checks, issues, true, pending_activation_status);
        }
        let policy = envelope_json.get("policy").and_then(Value::as_object);
        let Some(policy) = policy else {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::AlgorithmPolicy,
                "SIGNATURE_POLICY_INVALID",
                "Envelope does not contain the required issuer-authenticated V2 policy.",
            );
            return finish(checks, issues, true, pending_activation_status);
        };
        let signers_rule = policy.get("signers").and_then(Value::as_object);
        let algorithms_rule = policy.get("algorithms").and_then(Value::as_object);
        if policy.get("version").and_then(Value::as_u64) != Some(1)
            || signers_rule
                .and_then(|value| value.get("mode"))
                .and_then(Value::as_str)
                != Some("allowlist")
            || algorithms_rule
                .and_then(|value| value.get("mode"))
                .and_then(Value::as_str)
                != Some("issuer")
            || policy.get("issuerSignerId").and_then(Value::as_str)
                != Some(trusted.signer_id.as_str())
        {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::AlgorithmPolicy,
                "SIGNATURE_POLICY_INVALID",
                "Envelope does not contain the required issuer-authenticated V2 policy.",
            );
            return finish(checks, issues, true, pending_activation_status);
        }

        let signatures = match envelope_json.get("signatures").and_then(Value::as_array) {
            Some(value) => value,
            None => {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::AlgorithmPolicy,
                    "SIGNATURE_ENVELOPE_INVALID",
                    "Majik Signature V2 envelope has no signature record array.",
                );
                return finish(checks, issues, true, pending_activation_status);
            }
        };
        let issuer_records: Vec<&Value> = signatures
            .iter()
            .filter(|record| {
                record.get("signerId").and_then(Value::as_str) == Some(trusted.signer_id.as_str())
            })
            .collect();
        if issuer_records.len() != 1 {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::IssuerSignature,
                "ISSUER_SIGNATURE_COUNT",
                "Envelope must contain exactly one issuer signature record.",
            );
            return finish(checks, issues, true, pending_activation_status);
        }
        let issuer_record = issuer_records[0];
        let supplied_algorithms = match signature_record_algorithms(issuer_record) {
            Some(value) if !value.is_empty() => value,
            _ => {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::AlgorithmPolicy,
                    "ISSUER_ALGORITHM_POLICY",
                    "Issuer algorithm policy is missing or malformed.",
                );
                return finish(checks, issues, true, pending_activation_status);
            }
        };
        let resolved =
            match self
                .options
                .signature
                .resolve_algorithms(ResolveSignatureAlgorithmsRequest {
                    requested: Some(supplied_algorithms.clone()),
                    allow_experimental: self.options.allow_experimental,
                }) {
                Ok(value) => value.algorithm_ids,
                Err(_) => {
                    add_issue(
                        &mut checks,
                        &mut issues,
                        VerificationCheck::AlgorithmPolicy,
                        "ISSUER_ALGORITHM_POLICY",
                        "Issuer algorithm policy contains an unsupported or invalid algorithm.",
                    );
                    return finish(checks, issues, true, pending_activation_status);
                }
            };
        if supplied_algorithms != resolved
            || issuer_record.get("validUntil").and_then(Value::as_str)
                != payload.validity.expires_at.as_deref()
        {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::AlgorithmPolicy,
                "ISSUER_ALGORITHM_POLICY",
                "Issuer algorithm set or signature validity does not match the signed license policy.",
            );
            return finish(checks, issues, true, pending_activation_status);
        }
        let required_algorithms = resolved;

        let issuer_signer = match signer_from_trusted_key(&trusted, &required_algorithms) {
            Ok(value) => value,
            Err(_) => {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::AlgorithmPolicy,
                    "SIGNER_ALLOWLIST_INVALID",
                    "Trusted issuer public-key descriptors are incomplete or non-canonical.",
                );
                return finish(checks, issues, true, pending_activation_status);
            }
        };

        let mut subject_signers: HashMap<String, (String, SignerDescriptor, SubjectKeyBinding)> =
            HashMap::new();
        if !matches!(&payload.acceptance_policy, RecipientAcceptancePolicy::None) {
            for subject in &payload.subjects {
                let Some(fingerprint) = subject.acceptance_key_binding_fingerprint.as_deref()
                else {
                    add_issue(
                        &mut checks,
                        &mut issues,
                        VerificationCheck::AlgorithmPolicy,
                        "SIGNER_ALLOWLIST_INVALID",
                        "A subject is missing its issuer-designated acceptance key.",
                    );
                    return finish(checks, issues, true, pending_activation_status);
                };
                let matches: Vec<&SubjectKeyBinding> = subject
                    .key_bindings
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .filter(|binding| binding.fingerprint == fingerprint)
                    .collect();
                if matches.len() != 1 {
                    add_issue(
                        &mut checks,
                        &mut issues,
                        VerificationCheck::AlgorithmPolicy,
                        "SIGNER_ALLOWLIST_INVALID",
                        "A subject acceptance-key binding is missing or ambiguous.",
                    );
                    return finish(checks, issues, true, pending_activation_status);
                }
                let binding = matches[0].clone();
                let descriptor = match signer_from_binding(&binding, &required_algorithms) {
                    Ok(value) => value,
                    Err(_) => {
                        add_issue(
                            &mut checks,
                            &mut issues,
                            VerificationCheck::AlgorithmPolicy,
                            "SIGNER_ALLOWLIST_INVALID",
                            "Subject acceptance-key binding does not contain the exact issuer-required algorithm set.",
                        );
                        return finish(checks, issues, true, pending_activation_status);
                    }
                };
                if subject_signers
                    .insert(
                        fingerprint.to_owned(),
                        (subject.subject_id.clone(), descriptor, binding),
                    )
                    .is_some()
                {
                    add_issue(
                        &mut checks,
                        &mut issues,
                        VerificationCheck::AlgorithmPolicy,
                        "SIGNER_ALLOWLIST_INVALID",
                        "Subject signer fingerprints must be unique.",
                    );
                    return finish(checks, issues, true, pending_activation_status);
                }
            }
        }
        let mut signer_ids = HashSet::new();
        if !signer_ids.insert(issuer_signer.signer_id.clone())
            || subject_signers
                .values()
                .any(|(_, signer, _)| !signer_ids.insert(signer.signer_id.clone()))
        {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::AlgorithmPolicy,
                "SIGNER_ALLOWLIST_INVALID",
                "Issuer and recipient signer fingerprints must be unique.",
            );
            return finish(checks, issues, true, pending_activation_status);
        }

        // Compare the complete public-key signer set, not only signer IDs. This
        // mirrors the source verifier's independent trust and descriptor check.
        let allowed_signers = signers_rule.and_then(|value| value.get("allowedSigners"));
        let mut expected_signers = vec![issuer_signer.clone()];
        expected_signers.extend(
            subject_signers
                .values()
                .map(|(_, signer, _)| signer.clone()),
        );
        if !signer_allowlist_matches(allowed_signers, &expected_signers) {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::AlgorithmPolicy,
                "SIGNER_ALLOWLIST_INVALID",
                "V2 signer allowlist does not exactly match the independently trusted issuer and issuer-bound recipient key descriptors.",
            );
            return finish(checks, issues, true, pending_activation_status);
        }

        let canonical_payload = match self.payload_bytes(payload) {
            Ok(value) => value,
            Err(_) => {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::IssuerSignature,
                    "PAYLOAD_CANONICALIZATION_FAILED",
                    "Unable to canonicalize the issuer-signed V1 payload.",
                );
                return finish(checks, issues, true, pending_activation_status);
            }
        };
        let issuer_valid = self.options.signature.verify(&MajikSignatureVerifyRequest {
            envelope: envelope.clone(),
            payload: canonical_payload.clone(),
            domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN.to_owned(),
            required_algorithms: required_algorithms.clone(),
            expected_signer: issuer_signer.clone(),
            allow_experimental: self.options.allow_experimental,
            expected_timestamp: Some(payload.validity.issued_at.clone()),
            now: Some(now.clone()),
        });
        if !issuer_valid {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::IssuerSignature,
                "ISSUER_SIGNATURE_INVALID",
                "Issuer signature over the canonical V1 payload is invalid.",
            );
            return finish(checks, issues, true, pending_activation_status);
        }
        checks.issuer_signature = VerificationCheckStatus::Passed;
        checks.algorithm_policy = VerificationCheckStatus::Passed;

        let payload_digest = sha256_digest(&canonical_payload);
        let mut accepted_subject_ids = HashSet::new();
        for record in signatures {
            let signer_id = record
                .get("signerId")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if signer_id == trusted.signer_id {
                continue;
            }
            let Some((subject_id, descriptor, binding)) = subject_signers.get(signer_id) else {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::RecipientAcceptance,
                    "RECIPIENT_SIGNER_UNEXPECTED",
                    "Envelope contains an unexpected or duplicate recipient acceptance signer.",
                );
                return finish(checks, issues, true, pending_activation_status);
            };
            if !accepted_subject_ids.insert(subject_id.clone()) {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::RecipientAcceptance,
                    "RECIPIENT_SIGNER_UNEXPECTED",
                    "Envelope contains an unexpected or duplicate recipient acceptance signer.",
                );
                return finish(checks, issues, true, pending_activation_status);
            }
            let Some(timestamp) = record.get("timestamp").and_then(Value::as_str) else {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::RecipientAcceptance,
                    "ACCEPTANCE_TIMESTAMP_MISSING",
                    "Recipient acceptance record is missing its timestamp.",
                );
                return finish(checks, issues, true, pending_activation_status);
            };
            let accepted_at = match parse_timestamp(timestamp, "recipientAcceptance.timestamp") {
                Ok(value) => value,
                Err(_) => {
                    add_issue(
                        &mut checks,
                        &mut issues,
                        VerificationCheck::RecipientAcceptance,
                        "ACCEPTANCE_TIMESTAMP_INVALID",
                        "Recipient acceptance timestamp is malformed.",
                    );
                    return finish(checks, issues, true, pending_activation_status);
                }
            };
            if accepted_at > now_time
                || accepted_at < std::cmp::max(issued_at, not_before)
                || expires_at.is_some_and(|expiry| accepted_at >= expiry)
                || record.get("validUntil").and_then(Value::as_str)
                    != payload.validity.expires_at.as_deref()
            {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::RecipientAcceptance,
                    "ACCEPTANCE_TIME_INVALID",
                    "Recipient acceptance timestamp or validUntil is outside the license validity window.",
                );
                return finish(checks, issues, true, pending_activation_status);
            }

            let statement = RecipientAcceptanceStatementV1 {
                protocol_version: 1,
                payload_schema_version: 1,
                container_version: 1,
                purpose: "accept-license".to_owned(),
                license_id: payload.license_id.clone(),
                issuer_id: payload.issuer.issuer_id.clone(),
                issuer_key_id: payload.issuer.key_id.clone(),
                payload_digest: payload_digest.clone(),
                audience: payload.audience.clone(),
                subject_id: subject_id.clone(),
                subject_key_fingerprint: binding.fingerprint.clone(),
                required_algorithms: required_algorithms.clone(),
                accepted_at: timestamp.to_owned(),
            };
            let statement_bytes = match encode_json_value(
                &serde_json::to_value(statement).unwrap_or(Value::Null),
                self.options.factory.limits(),
                self.options.cbor,
            ) {
                Ok(value) => value,
                Err(_) => {
                    add_issue(
                        &mut checks,
                        &mut issues,
                        VerificationCheck::RecipientAcceptance,
                        "ACCEPTANCE_STATEMENT_INVALID",
                        "Recipient acceptance statement could not be encoded canonically.",
                    );
                    return finish(checks, issues, true, pending_activation_status);
                }
            };
            if !self.options.signature.verify(&MajikSignatureVerifyRequest {
                envelope: envelope.clone(),
                payload: statement_bytes,
                domain: MJKLIC_V1_ACCEPTANCE_DOMAIN.to_owned(),
                required_algorithms: required_algorithms.clone(),
                expected_signer: descriptor.clone(),
                allow_experimental: self.options.allow_experimental,
                expected_timestamp: Some(timestamp.to_owned()),
                now: Some(now.clone()),
            }) {
                add_issue(
                    &mut checks,
                    &mut issues,
                    VerificationCheck::RecipientAcceptance,
                    "ACCEPTANCE_SIGNATURE_INVALID",
                    "Recipient acceptance signature is invalid for the issuer-authenticated subject key.",
                );
                return finish(checks, issues, true, pending_activation_status);
            }
        }
        if signatures.len() != accepted_subject_ids.len() + 1 {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::RecipientAcceptance,
                "RECIPIENT_SIGNATURE_COUNT",
                "Envelope contains an unexpected number of signer records.",
            );
            return finish(checks, issues, true, pending_activation_status);
        }
        let acceptance_passed = match &payload.acceptance_policy {
            RecipientAcceptancePolicy::None => accepted_subject_ids.is_empty(),
            RecipientAcceptancePolicy::All => accepted_subject_ids.len() == payload.subjects.len(),
            RecipientAcceptancePolicy::Threshold { threshold } => {
                accepted_subject_ids.len() >= *threshold as usize
            }
        };
        if !acceptance_passed {
            add_issue(
                &mut checks,
                &mut issues,
                VerificationCheck::RecipientAcceptance,
                "ACCEPTANCE_POLICY_NOT_MET",
                "The finalized license does not contain the distinct subject acceptances required by its signed policy.",
            );
            return finish(checks, issues, true, pending_activation_status);
        }
        checks.recipient_acceptance = VerificationCheckStatus::Passed;

        if !self.verify_seal_and_finalization(
            &license,
            &envelope_json,
            &envelope,
            &issuer_signer,
            &required_algorithms,
            &canonical_payload,
            &now,
            now_time,
            std::cmp::max(issued_at, not_before),
            expires_at,
            &mut checks,
            &mut issues,
        ) {
            return finish(checks, issues, true, pending_activation_status);
        }

        self.evaluate_constraints(payload, options, &mut checks, &mut issues);
        self.evaluate_critical_extensions(payload, options, &now, &mut checks, &mut issues);
        self.evaluate_revocation(payload, options, &now, now_time, &mut checks, &mut issues);

        // Phase 7 proof verification is only reached after issuer trust,
        // authenticity, seal, and finalization have succeeded.
        let needs_session = matches!(
            payload.subject_proof_policy.as_ref(),
            Some(SubjectProofPolicy::Session { .. })
        );
        let needs_device = matches!(
            payload.device_binding_policy.as_ref(),
            Some(crate::core::types::device::DeviceBindingPolicy::RegisteredKey { .. })
        );
        if needs_session
            || needs_device
            || options.subject_session_proof.is_some()
            || options.device_proof.is_some()
        {
            let subject_id = options.subject_id.as_deref().unwrap_or_default();
            let audience = options.audience.as_deref().unwrap_or_default();
            let proof_options = RequiredProofVerificationServiceOptions {
                factory: self.options.factory,
                cbor: self.options.cbor,
                signature: self.options.signature,
                subject_session_state: self.options.subject_session_state,
                device_registry: self.options.device_key_registry,
                device_state: self.options.device_proof_state,
                allow_experimental: self.options.allow_experimental,
            };
            let evidence = RequiredProofEvidenceV1 {
                subject_session_proof: options.subject_session_proof.as_ref(),
                device_proof: options.device_proof.as_ref(),
            };
            if let Err(error) = verify_required_proofs_v1(
                &license,
                &proof_options,
                subject_id,
                audience,
                options.device_key_fingerprint.as_deref(),
                &evidence,
                &now,
            ) {
                if needs_device || options.device_proof.is_some() {
                    add_issue(
                        &mut checks,
                        &mut issues,
                        VerificationCheck::Device,
                        proof_verification_error_code(&error),
                        "Registered-device proof is missing, invalid, stale, replayed, or its trusted state provider is unavailable.",
                    );
                } else {
                    add_issue(
                        &mut checks,
                        &mut issues,
                        VerificationCheck::Subject,
                        proof_verification_error_code(&error),
                        "Subject-session proof is missing, invalid, stale, replayed, or its trusted state provider is unavailable.",
                    );
                }
            } else if needs_session {
                checks.subject = VerificationCheckStatus::Passed;
            }
            if needs_session {
                checks.subject = VerificationCheckStatus::Passed;
            }
            if needs_device {
                checks.device = VerificationCheckStatus::Passed;
            }
        }

        let mut activation_status = ActivationStatus::NotRequired;
        match payload.activation_policy {
            LicenseActivationPolicyV1::Required => {
                activation_status = ActivationStatus::Required;
                checks.activation = VerificationCheckStatus::Failed;
                match options.activation_receipt.as_ref() {
                    None => add_issue(
                        &mut checks,
                        &mut issues,
                        VerificationCheck::Activation,
                        "ACTIVATION_REQUIRED",
                        "This license requires a separate valid activation receipt before entitlements may be used.",
                    ),
                    Some(receipt) => {
                        if self.verify_activation_receipt(&license, receipt, options, &now, &mut activation_status) {
                            checks.activation = VerificationCheckStatus::Passed;
                        } else {
                            add_issue(
                                &mut checks,
                                &mut issues,
                                VerificationCheck::Activation,
                                "ACTIVATION_RECEIPT_INVALID",
                                "Activation receipt verification failed or does not bind this exact license and subject.",
                            );
                        }
                    }
                }
            }
            LicenseActivationPolicyV1::None => {
                if options.activation_receipt.is_some() {
                    activation_status = ActivationStatus::Invalid;
                    add_issue(
                        &mut checks,
                        &mut issues,
                        VerificationCheck::Activation,
                        "UNEXPECTED_ACTIVATION_RECEIPT",
                        "A license with activationPolicy none must not be supplied an activation receipt.",
                    );
                } else {
                    checks.activation = VerificationCheckStatus::NotApplicable;
                }
            }
        }

        finish(checks, issues, true, activation_status)
    }

    pub fn verify(
        &self,
        input: LicenseVerificationInput<'_>,
        options: &VerificationOptions,
    ) -> bool {
        self.verify_detailed(input, options).valid
    }

    fn parse_input(&self, input: LicenseVerificationInput<'_>) -> Result<MajikLicense, String> {
        match input {
            LicenseVerificationInput::License(license) => Ok(license.clone()),
            LicenseVerificationInput::Document(document) => {
                let value = serde_json::to_value(document).map_err(|error| error.to_string())?;
                self.options
                    .factory
                    .from_json(&value)
                    .map_err(|error| error.to_string())
            }
            LicenseVerificationInput::Json(value) => self
                .options
                .factory
                .from_json(value)
                .map_err(|error| error.to_string()),
            LicenseVerificationInput::Cbor(bytes) => self
                .options
                .factory
                .parse_cbor(bytes)
                .map_err(|error| error.to_string()),
        }
    }

    fn payload_bytes(&self, payload: &LicensePayloadV1) -> Result<Vec<u8>, String> {
        let wire = MajikLicenseV1WireMapper::new()
            .payload_to_wire(payload)
            .map_err(|error| error.to_string())?;
        self.options
            .cbor
            .encode(&wire, MJKLIC_V1_CBOR_OPTIONS)
            .map_err(|error| error.to_string())
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_seal_and_finalization(
        &self,
        license: &MajikLicense,
        envelope_json: &Value,
        envelope: &crate::core::types::proofs::MajikSignatureEnvelopeV2Data,
        issuer_signer: &SignerDescriptor,
        algorithms: &[String],
        canonical_payload: &[u8],
        now: &str,
        now_time: Timestamp,
        valid_from: Timestamp,
        expires_at: Option<Timestamp>,
        checks: &mut VerificationChecks,
        issues: &mut Vec<VerificationIssue>,
    ) -> bool {
        let seal = match envelope_json.get("seal").and_then(Value::as_object) {
            Some(value) => value,
            None => {
                add_issue(
                    checks,
                    issues,
                    VerificationCheck::Seal,
                    "ENVELOPE_SEAL_INVALID",
                    "Finalized license must have an envelope seal.",
                );
                return false;
            }
        };
        let hash = seal.get("hash").and_then(Value::as_object);
        let (Some(hash_algorithm), Some(hash_value), Some(seal_time), Some(sealed_by)) = (
            hash.and_then(|value| value.get("alg"))
                .and_then(Value::as_str),
            hash.and_then(|value| value.get("hash"))
                .and_then(Value::as_str),
            seal.get("timestamp").and_then(Value::as_str),
            seal.get("sealedBy").and_then(Value::as_str),
        ) else {
            add_issue(
                checks,
                issues,
                VerificationCheck::Seal,
                "ENVELOPE_SEAL_INVALID",
                "Finalized license seal metadata is malformed.",
            );
            return false;
        };
        if sealed_by != issuer_signer.signer_id {
            add_issue(
                checks,
                issues,
                VerificationCheck::Seal,
                "ENVELOPE_SEAL_INVALID",
                "Finalized license seal is not attributed to its independently trusted issuer.",
            );
            return false;
        }
        let seal_timestamp = match parse_timestamp(seal_time, "envelope.seal.timestamp") {
            Ok(value) => value,
            Err(_) => {
                add_issue(
                    checks,
                    issues,
                    VerificationCheck::Seal,
                    "ENVELOPE_SEAL_TIMESTAMP_INVALID",
                    "Envelope seal timestamp is malformed.",
                );
                return false;
            }
        };
        if seal_timestamp > now_time
            || seal_timestamp < valid_from
            || expires_at.is_some_and(|expiry| seal_timestamp >= expiry)
        {
            add_issue(
                checks,
                issues,
                VerificationCheck::Seal,
                "ENVELOPE_SEAL_TIME_INVALID",
                "Envelope seal timestamp is outside the license validity window.",
            );
            return false;
        }
        if !self.options.signature.verify_seal(envelope) {
            add_issue(
                checks,
                issues,
                VerificationCheck::Seal,
                "ENVELOPE_SEAL_INVALID",
                "Majik Signature V2 envelope seal verification failed.",
            );
            return false;
        }
        checks.seal = VerificationCheckStatus::Passed;

        let Some(attestation) = license.document().proofs.finalization_attestation.as_ref() else {
            add_issue(
                checks,
                issues,
                VerificationCheck::FinalizationAttestation,
                "FINALIZATION_ATTESTATION_MISSING",
                "Finalized license is missing its issuer finalization attestation.",
            );
            return false;
        };
        let statement = &attestation.statement;
        let finalized_at =
            match parse_timestamp(&statement.finalized_at, "finalization.finalizedAt") {
                Ok(value) => value,
                Err(_) => {
                    add_issue(
                        checks,
                        issues,
                        VerificationCheck::FinalizationAttestation,
                        "FINALIZATION_ATTESTATION_INVALID",
                        "Finalization statement timestamp is malformed.",
                    );
                    return false;
                }
            };
        let seal_hash_algorithm = hash_algorithm
            .strip_prefix("hash:")
            .unwrap_or(hash_algorithm);
        let expected_seal_hash = LicenseDigest {
            algorithm: seal_hash_algorithm.to_owned(),
            value: hash_value.to_owned(),
        };
        let statement_matches = statement.protocol_version == 1
            && statement.payload_schema_version == 1
            && statement.container_version == 1
            && statement.license_id == license.payload().license_id
            && statement.issuer_id == license.payload().issuer.issuer_id
            && statement.payload_digest == sha256_digest(canonical_payload)
            && statement.sealed_envelope_digest
                == native_envelope_digest(envelope_json).unwrap_or_else(|| LicenseDigest {
                    algorithm: String::new(),
                    value: String::new(),
                })
            && statement.seal_hash == expected_seal_hash
            && statement.seal_timestamp == seal_time
            && statement.sealed_by == issuer_signer.signer_id
            && statement.required_algorithms.as_slice() == algorithms
            && finalized_at >= seal_timestamp
            && finalized_at >= valid_from
            && finalized_at <= now_time
            && expires_at.is_none_or(|expiry| finalized_at < expiry);
        if !statement_matches {
            add_issue(checks, issues, VerificationCheck::FinalizationAttestation, "FINALIZATION_ATTESTATION_INVALID", "Finalization attestation does not bind the exact payload, sealed envelope, seal, and algorithm policy.");
            return false;
        }
        let statement_wire =
            match MajikLicenseV1WireMapper::new().finalization_statement_to_wire(statement) {
                Ok(value) => value,
                Err(_) => {
                    add_issue(
                        checks,
                        issues,
                        VerificationCheck::FinalizationAttestation,
                        "FINALIZATION_ATTESTATION_INVALID",
                        "Finalization statement could not be encoded.",
                    );
                    return false;
                }
            };
        let statement_bytes = match self
            .options
            .cbor
            .encode(&statement_wire, MJKLIC_V1_CBOR_OPTIONS)
        {
            Ok(value) => value,
            Err(_) => {
                add_issue(
                    checks,
                    issues,
                    VerificationCheck::FinalizationAttestation,
                    "FINALIZATION_ATTESTATION_INVALID",
                    "Finalization statement could not be encoded.",
                );
                return false;
            }
        };
        let valid = self
            .options
            .signature
            .verify_detached(&MajikSignatureDetachedVerifyRequest {
                record: attestation.issuer_signature.clone(),
                payload: statement_bytes,
                domain: MJKLIC_V1_FINALIZATION_DOMAIN.to_owned(),
                required_algorithms: algorithms.to_vec(),
                expected_signer: issuer_signer.clone(),
                allow_experimental: self.options.allow_experimental,
                expected_timestamp: statement.finalized_at.clone(),
                expected_valid_until: license.payload().validity.expires_at.clone(),
                now: Some(now.to_owned()),
            });
        if !valid {
            add_issue(checks, issues, VerificationCheck::FinalizationAttestation, "FINALIZATION_ATTESTATION_INVALID", "Issuer finalization signature does not authenticate the exact finalization statement.");
            return false;
        }
        checks.finalization_attestation = VerificationCheckStatus::Passed;
        true
    }

    fn evaluate_constraints(
        &self,
        payload: &LicensePayloadV1,
        options: &VerificationOptions,
        checks: &mut VerificationChecks,
        issues: &mut Vec<VerificationIssue>,
    ) {
        let constraints = payload.constraints.as_deref().unwrap_or_default();
        if constraints.is_empty() {
            checks.constraints = VerificationCheckStatus::Passed;
            return;
        }
        for constraint in constraints {
            match constraint {
                LicenseConstraint::MaxDevices {
                    maximum,
                    subject_id,
                } => {
                    if subject_id.as_deref().is_some_and(|scope| {
                        options
                            .subject_id
                            .as_deref()
                            .is_some_and(|selected| selected != scope)
                    }) {
                        continue;
                    }
                    match options.device_count {
                        None => add_issue(
                            checks,
                            issues,
                            VerificationCheck::Constraints,
                            "DEVICE_COUNT_REQUIRED",
                            "The max-devices constraint requires a trusted device count.",
                        ),
                        Some(count) if count > 9_007_199_254_740_991 => add_issue(
                            checks,
                            issues,
                            VerificationCheck::Constraints,
                            "DEVICE_COUNT_INVALID",
                            "Device count must be a non-negative safe integer.",
                        ),
                        Some(count) if count > *maximum => add_issue(
                            checks,
                            issues,
                            VerificationCheck::Constraints,
                            "MAX_DEVICES_EXCEEDED",
                            "The license device-count constraint has been exceeded.",
                        ),
                        Some(_) => {}
                    }
                }
                LicenseConstraint::MinimumVersion { version } => match options
                    .application_version
                    .as_deref()
                {
                    None => add_issue(
                        checks,
                        issues,
                        VerificationCheck::Constraints,
                        "APPLICATION_VERSION_REQUIRED",
                        "The minimum-version constraint requires the running application version.",
                    ),
                    Some(actual) => match compare_versions(actual, version) {
                        Some(ordering) if ordering.is_lt() => add_issue(
                            checks,
                            issues,
                            VerificationCheck::Constraints,
                            "MINIMUM_VERSION_NOT_MET",
                            "The running application version is below the license minimum.",
                        ),
                        None => add_issue(
                            checks,
                            issues,
                            VerificationCheck::Constraints,
                            "APPLICATION_VERSION_INVALID",
                            "Application versions must use numeric dotted components.",
                        ),
                        _ => {}
                    },
                },
                LicenseConstraint::MaximumVersion { version } => match options
                    .application_version
                    .as_deref()
                {
                    None => add_issue(
                        checks,
                        issues,
                        VerificationCheck::Constraints,
                        "APPLICATION_VERSION_REQUIRED",
                        "The maximum-version constraint requires the running application version.",
                    ),
                    Some(actual) => match compare_versions(actual, version) {
                        Some(ordering) if ordering.is_gt() => add_issue(
                            checks,
                            issues,
                            VerificationCheck::Constraints,
                            "MAXIMUM_VERSION_EXCEEDED",
                            "The running application version exceeds the license maximum.",
                        ),
                        None => add_issue(
                            checks,
                            issues,
                            VerificationCheck::Constraints,
                            "APPLICATION_VERSION_INVALID",
                            "Application versions must use numeric dotted components.",
                        ),
                        _ => {}
                    },
                },
                LicenseConstraint::RegionAllowlist { regions } => match options.region.as_deref() {
                    None => add_issue(
                        checks,
                        issues,
                        VerificationCheck::Constraints,
                        "REGION_REQUIRED",
                        "The region-allowlist constraint requires a trusted region.",
                    ),
                    Some(region) if !regions.iter().any(|value| value == region) => add_issue(
                        checks,
                        issues,
                        VerificationCheck::Constraints,
                        "REGION_NOT_ALLOWED",
                        "The current region is not permitted by the license.",
                    ),
                    _ => {}
                },
                LicenseConstraint::Custom { .. } => add_issue(
                    checks,
                    issues,
                    VerificationCheck::Constraints,
                    "CUSTOM_CONSTRAINT_UNSUPPORTED",
                    "Custom constraints require an application-specific policy evaluator.",
                ),
            }
        }
        if checks.constraints != VerificationCheckStatus::Failed {
            checks.constraints = VerificationCheckStatus::Passed;
        }
    }

    fn evaluate_critical_extensions(
        &self,
        payload: &LicensePayloadV1,
        options: &VerificationOptions,
        now: &str,
        checks: &mut VerificationChecks,
        issues: &mut Vec<VerificationIssue>,
    ) {
        let extensions = payload.extensions.as_deref().unwrap_or_default();
        let critical: Vec<_> = extensions.iter().filter(|item| item.critical).collect();
        if critical.is_empty() {
            checks.extensions = if extensions.is_empty() {
                VerificationCheckStatus::NotApplicable
            } else {
                VerificationCheckStatus::Passed
            };
            return;
        }
        let Some(evaluator) = self.options.critical_extension_evaluator else {
            add_issue(
                checks,
                issues,
                VerificationCheck::Extensions,
                "CRITICAL_EXTENSION_EVALUATOR_UNAVAILABLE",
                "Critical extensions require a trusted evaluator; verification fails closed.",
            );
            return;
        };
        let context = CriticalExtensionEvaluationContext {
            license_id: payload.license_id.clone(),
            issuer_id: payload.issuer.issuer_id.clone(),
            audience: options.audience.clone(),
            subject_id: options.subject_id.clone(),
            now: now.to_owned(),
        };
        for extension in critical {
            let supported = match evaluator.supports(&extension.namespace) {
                Ok(value) => value,
                Err(_) => {
                    add_issue(checks, issues, VerificationCheck::Extensions, "CRITICAL_EXTENSION_EVALUATION_FAILED", "Critical extension support could not be resolved by the configured trusted evaluator.");
                    return;
                }
            };
            if !supported {
                add_issue(checks, issues, VerificationCheck::Extensions, "CRITICAL_EXTENSION_UNSUPPORTED", "A critical extension namespace is not supported by the configured trusted evaluator.");
                return;
            }
            let result = match evaluator.evaluate(extension, &context) {
                Ok(value) => value,
                Err(_) => {
                    add_issue(
                        checks,
                        issues,
                        VerificationCheck::Extensions,
                        "CRITICAL_EXTENSION_EVALUATION_FAILED",
                        "A critical extension policy could not be evaluated.",
                    );
                    return;
                }
            };
            if result.reason_code.as_ref().is_some_and(|code| {
                code.is_empty()
                    || code.len() > 128
                    || !code.bytes().all(|byte| {
                        byte.is_ascii_uppercase()
                            || byte.is_ascii_digit()
                            || matches!(byte, b'_' | b'-' | b'.')
                    })
            }) {
                add_issue(
                    checks,
                    issues,
                    VerificationCheck::Extensions,
                    "CRITICAL_EXTENSION_EVALUATION_RESULT_INVALID",
                    "Critical extension evaluator returned a malformed result.",
                );
                return;
            }
            if !result.valid {
                add_issue(
                    checks,
                    issues,
                    VerificationCheck::Extensions,
                    result
                        .reason_code
                        .as_deref()
                        .unwrap_or("CRITICAL_EXTENSION_POLICY_FAILED"),
                    "A configured critical extension policy was not satisfied.",
                );
                return;
            }
        }
        checks.extensions = VerificationCheckStatus::Passed;
    }

    fn evaluate_revocation(
        &self,
        payload: &LicensePayloadV1,
        options: &VerificationOptions,
        now: &str,
        now_time: Timestamp,
        checks: &mut VerificationChecks,
        issues: &mut Vec<VerificationIssue>,
    ) {
        let Some(reference) = payload.revocation.as_ref() else {
            if options.require_revocation_check {
                add_issue(checks, issues, VerificationCheck::Revocation, "REVOCATION_REFERENCE_MISSING", "A revocation check was required but the license has no signed revocation reference.");
            } else {
                checks.revocation = VerificationCheckStatus::NotApplicable;
            }
            return;
        };
        let Some(provider) = self.options.revocation_provider else {
            add_issue(checks, issues, VerificationCheck::Revocation, "REVOCATION_PROVIDER_UNAVAILABLE", "A license with a revocation reference requires a configured trusted revocation provider.");
            return;
        };
        let maximum_age = options
            .maximum_revocation_status_age_seconds
            .unwrap_or(DEFAULT_REVOCATION_STATUS_MAX_AGE_SECONDS);
        if maximum_age == 0 || maximum_age > MAX_REVOCATION_STATUS_MAX_AGE_SECONDS {
            add_issue(
                checks,
                issues,
                VerificationCheck::Revocation,
                "REVOCATION_MAX_AGE_INVALID",
                "maximumRevocationStatusAgeSeconds must be between 1 and 86400 seconds.",
            );
            return;
        }
        let status = match provider.check(
            reference,
            &RevocationCheckContext {
                license_id: payload.license_id.clone(),
                issuer_id: payload.issuer.issuer_id.clone(),
                now: now.to_owned(),
                maximum_status_age_seconds: maximum_age,
            },
        ) {
            Ok(value) => value,
            Err(_) => {
                add_issue(
                    checks,
                    issues,
                    VerificationCheck::Revocation,
                    "REVOCATION_CHECK_FAILED",
                    "Unable to obtain fresh revocation status from the configured provider.",
                );
                return;
            }
        };
        let checked_at = parse_timestamp(&status.checked_at, "revocation.checkedAt");
        let expires_at = parse_timestamp(&status.expires_at, "revocation.expiresAt");
        let (Ok(checked_at), Ok(expires_at)) = (checked_at, expires_at) else {
            add_issue(
                checks,
                issues,
                VerificationCheck::Revocation,
                "REVOCATION_STATUS_STALE_OR_INVALID",
                "Revocation status timestamps are malformed.",
            );
            return;
        };
        let age = now_time
            .as_millisecond()
            .saturating_sub(checked_at.as_millisecond());
        if status.revocation_id != reference.revocation_id
            || status.license_id != payload.license_id
            || status.issuer_id != payload.issuer.issuer_id
        {
            add_issue(
                checks,
                issues,
                VerificationCheck::Revocation,
                "REVOCATION_STATUS_CONTEXT_MISMATCH",
                "Revocation status is bound to a different reference, license, or issuer.",
            );
        } else if checked_at > now_time
            || age > (maximum_age as i64) * 1_000
            || expires_at <= now_time
            || expires_at <= checked_at
        {
            add_issue(checks, issues, VerificationCheck::Revocation, "REVOCATION_STATUS_STALE_OR_INVALID", "Revocation status is future-dated, stale, expired, or has an invalid validity interval.");
        } else {
            match status.status {
                RevocationStatusValue::Good => checks.revocation = VerificationCheckStatus::Passed,
                RevocationStatusValue::Revoked => add_issue(
                    checks,
                    issues,
                    VerificationCheck::Revocation,
                    "LICENSE_REVOKED",
                    "The trusted revocation provider reports that this license is revoked.",
                ),
                RevocationStatusValue::Unknown => add_issue(
                    checks,
                    issues,
                    VerificationCheck::Revocation,
                    "REVOCATION_STATUS_UNKNOWN",
                    "The trusted provider could not establish a good revocation status.",
                ),
            }
        }
    }

    fn verify_activation_receipt(
        &self,
        license: &MajikLicense,
        receipt: &crate::core::types::activation::ActivationReceiptV1,
        options: &VerificationOptions,
        now: &str,
        activation_status: &mut ActivationStatus,
    ) -> bool {
        let Some(verifier) = self.options.activation_receipt_verifier else {
            *activation_status = ActivationStatus::Invalid;
            return false;
        };
        let Some(subject_id) = options.subject_id.as_deref() else {
            *activation_status = ActivationStatus::Invalid;
            return false;
        };
        let statement = &receipt.statement;
        let Some(subject) = license
            .payload()
            .subjects
            .iter()
            .find(|item| item.subject_id == subject_id)
        else {
            *activation_status = ActivationStatus::Invalid;
            return false;
        };
        let bindings = subject.key_bindings.as_deref().unwrap_or_default();
        let first_time = bindings.is_empty();
        let selected_binding: Option<SubjectKeyBinding> = if first_time {
            let allowed = matches!(
                &license.payload().acceptance_policy,
                RecipientAcceptancePolicy::None
            ) && matches!(
                license.payload().subject_proof_policy.as_ref(),
                None | Some(SubjectProofPolicy::None)
            );
            if !allowed
                || statement.recipient_key_binding.enrolled_at.is_some()
                || statement
                    .recipient_key_binding
                    .enrollment_proof_id
                    .is_some()
            {
                *activation_status = ActivationStatus::Invalid;
                return false;
            }
            Some(statement.recipient_key_binding.clone())
        } else {
            let matches: Vec<_> = bindings
                .iter()
                .filter(|binding| binding.fingerprint == statement.recipient_key_fingerprint)
                .collect();
            if matches.len() != 1 {
                *activation_status = ActivationStatus::Invalid;
                return false;
            }
            let binding = matches[0];
            if !stable_binding_matches(binding, &statement.recipient_key_binding) {
                *activation_status = ActivationStatus::Invalid;
                return false;
            }
            Some(binding.clone())
        };
        let exact_digest = match self.options.factory.to_cbor(license) {
            Ok(bytes) => sha256_digest(&bytes),
            Err(_) => {
                *activation_status = ActivationStatus::Invalid;
                return false;
            }
        };
        if receipt.format != "MJKLIC-ACTIVATION-RECEIPT"
            || receipt.version != 1
            || statement.purpose != "activate-license"
            || statement.license_id != license.payload().license_id
            || statement.issuer_id != license.payload().issuer.issuer_id
            || statement.subject_id != subject_id
            || statement.recipient_key_fingerprint != statement.recipient_key_binding.fingerprint
            || statement.finalized_license_digest != exact_digest
        {
            *activation_status = ActivationStatus::Invalid;
            return false;
        }
        let context = ActivationReceiptVerificationContext {
            license_id: license.payload().license_id.clone(),
            finalized_license_digest: exact_digest,
            issuer_id: license.payload().issuer.issuer_id.clone(),
            license_issued_at: license.payload().validity.issued_at.clone(),
            license_not_before: license.payload().validity.not_before.clone(),
            license_expires_at: license.payload().validity.expires_at.clone(),
            subject_id: subject_id.to_owned(),
            recipient_key_fingerprint: statement.recipient_key_fingerprint.clone(),
            expected_subject_key_binding: if first_time { None } else { selected_binding },
            recipient_key_enrollment: if first_time {
                ActivationRecipientKeyEnrollment::FirstTime
            } else {
                ActivationRecipientKeyEnrollment::PreEnrolled
            },
            device_key_fingerprint: options.device_key_fingerprint.clone(),
            now: now.to_owned(),
        };
        let result = verifier.verify(receipt, &context);
        if result.valid {
            *activation_status = ActivationStatus::Activated;
            true
        } else {
            *activation_status = ActivationStatus::Invalid;
            false
        }
    }
}

/// Thin verifier facade for applications that want boolean or throwing operations.
pub struct MajikLicenseVerifier<'a> {
    service: &'a MajikLicenseVerifierV1Service<'a>,
}

impl<'a> MajikLicenseVerifier<'a> {
    pub fn new(service: &'a MajikLicenseVerifierV1Service<'a>) -> Self {
        Self { service }
    }

    pub fn verify_detailed(
        &self,
        input: LicenseVerificationInput<'_>,
        options: &VerificationOptions,
    ) -> VerificationResult {
        self.service.verify_detailed(input, options)
    }

    pub fn verify(
        &self,
        input: LicenseVerificationInput<'_>,
        options: &VerificationOptions,
    ) -> bool {
        self.service.verify(input, options)
    }

    pub fn verify_or_throw(
        &self,
        input: LicenseVerificationInput<'_>,
        options: &VerificationOptions,
    ) -> Result<(), crate::core::errors::MajikLicenseVerificationError> {
        let result = self.service.verify_detailed(input, options);
        if result.valid {
            Ok(())
        } else {
            Err(crate::core::errors::MajikLicenseVerificationError::new(
                result,
            ))
        }
    }
}

fn initial_checks() -> VerificationChecks {
    VerificationChecks {
        structure: VerificationCheckStatus::Passed,
        version: VerificationCheckStatus::Passed,
        issuer_trust: VerificationCheckStatus::NotApplicable,
        issuer_signature: VerificationCheckStatus::NotApplicable,
        algorithm_policy: VerificationCheckStatus::NotApplicable,
        recipient_acceptance: VerificationCheckStatus::NotApplicable,
        validity: VerificationCheckStatus::NotApplicable,
        audience: VerificationCheckStatus::NotApplicable,
        subject: VerificationCheckStatus::NotApplicable,
        constraints: VerificationCheckStatus::NotApplicable,
        seal: VerificationCheckStatus::NotApplicable,
        finalization_attestation: VerificationCheckStatus::NotApplicable,
        activation: VerificationCheckStatus::NotApplicable,
        revocation: VerificationCheckStatus::NotApplicable,
        device: VerificationCheckStatus::NotApplicable,
        extensions: VerificationCheckStatus::NotApplicable,
    }
}

fn finish(
    checks: VerificationChecks,
    issues: Vec<VerificationIssue>,
    finalized: bool,
    activation_status: ActivationStatus,
) -> VerificationResult {
    let valid = issues
        .iter()
        .all(|issue| issue.check == VerificationCheck::Activation);
    let activation_passes = matches!(
        activation_status,
        ActivationStatus::NotRequired | ActivationStatus::Activated
    );
    let usable = valid
        && finalized
        && activation_passes
        && checks.device != VerificationCheckStatus::Failed
        && checks.revocation != VerificationCheckStatus::Failed;
    VerificationResult {
        valid,
        finalized,
        activation_status,
        usable,
        checks,
        issues,
    }
}

fn add_issue(
    checks: &mut VerificationChecks,
    issues: &mut Vec<VerificationIssue>,
    check: VerificationCheck,
    code: &str,
    message: &str,
) {
    set_check(checks, check, VerificationCheckStatus::Failed);
    issues.push(VerificationIssue {
        code: code.to_owned(),
        message: message.to_owned(),
        check,
        context: None,
    });
}

fn set_check(
    checks: &mut VerificationChecks,
    check: VerificationCheck,
    status: VerificationCheckStatus,
) {
    match check {
        VerificationCheck::Structure => checks.structure = status,
        VerificationCheck::Version => checks.version = status,
        VerificationCheck::IssuerTrust => checks.issuer_trust = status,
        VerificationCheck::IssuerSignature => checks.issuer_signature = status,
        VerificationCheck::AlgorithmPolicy => checks.algorithm_policy = status,
        VerificationCheck::RecipientAcceptance => checks.recipient_acceptance = status,
        VerificationCheck::Validity => checks.validity = status,
        VerificationCheck::Audience => checks.audience = status,
        VerificationCheck::Subject => checks.subject = status,
        VerificationCheck::Constraints => checks.constraints = status,
        VerificationCheck::Seal => checks.seal = status,
        VerificationCheck::FinalizationAttestation => checks.finalization_attestation = status,
        VerificationCheck::Activation => checks.activation = status,
        VerificationCheck::Revocation => checks.revocation = status,
        VerificationCheck::Device => checks.device = status,
        VerificationCheck::Extensions => checks.extensions = status,
    }
}

fn parse_timestamp(value: &str, field: &str) -> Result<Timestamp, String> {
    let json = Value::String(value.to_owned());
    require_canonical_timestamp(&json, field).map_err(|error| error.to_string())?;
    value
        .parse::<Timestamp>()
        .map_err(|error| error.to_string())
}

/// Extract the canonical algorithm set from one Majik Signature V2 record.
///
/// V2 records encode algorithms as sorted `signatures[].alg` entries. There
/// is no top-level `algorithms` property on a record.
fn signature_record_algorithms(record: &Value) -> Option<Vec<String>> {
    let entries = record.get("signatures")?.as_array()?;
    if entries.is_empty() {
        return None;
    }

    let algorithms = entries
        .iter()
        .map(|entry| {
            entry
                .get("alg")
                .and_then(Value::as_str)
                .filter(|algorithm| !algorithm.is_empty())
                .map(str::to_owned)
        })
        .collect::<Option<Vec<_>>>()?;

    // The V2 record schema requires a strictly sorted, duplicate-free set.
    if algorithms
        .windows(2)
        .any(|pair| pair[0].as_str() >= pair[1].as_str())
    {
        return None;
    }

    Some(algorithms)
}

fn signer_allowlist_matches(value: Option<&Value>, expected: &[SignerDescriptor]) -> bool {
    let Some(items) = value.and_then(Value::as_array) else {
        return false;
    };
    let Ok(mut actual) =
        serde_json::from_value::<Vec<ExpectedSignerV2>>(Value::Array(items.clone()))
    else {
        return false;
    };
    let mut expected_signers = Vec::with_capacity(expected.len());
    for descriptor in expected {
        let mut keys = Vec::with_capacity(descriptor.keys.len());
        for key in &descriptor.keys {
            let Ok(decoded) = URL_SAFE_NO_PAD.decode(key.public_key.as_bytes()) else {
                return false;
            };
            if URL_SAFE_NO_PAD.encode(&decoded) != key.public_key {
                return false;
            }
            keys.push(SignerKeyEntry {
                id: key.algorithm_id.clone(),
                public_key: STANDARD.encode(decoded),
            });
        }
        keys.sort_by(|left, right| left.id.cmp(&right.id));
        expected_signers.push(ExpectedSignerV2 {
            signer_id: descriptor.signer_id.clone(),
            keys,
        });
    }
    actual.sort_by(|left, right| left.signer_id.cmp(&right.signer_id));
    expected_signers.sort_by(|left, right| left.signer_id.cmp(&right.signer_id));
    for signer in &mut actual {
        signer.keys.sort_by(|left, right| left.id.cmp(&right.id));
    }
    actual == expected_signers
}

fn signer_from_trusted_key(
    trusted: &TrustedIssuerKey,
    algorithms: &[String],
) -> Result<SignerDescriptor, String> {
    signer_from_keys(&trusted.signer_id, &trusted.keys, algorithms)
}

fn signer_from_binding(
    binding: &SubjectKeyBinding,
    algorithms: &[String],
) -> Result<SignerDescriptor, String> {
    if binding.keys.len() != algorithms.len() {
        return Err("subject key binding must contain the exact required algorithm set".to_owned());
    }
    signer_from_keys(&binding.fingerprint, &binding.keys, algorithms)
}

fn signer_from_keys(
    signer_id: &str,
    descriptors: &[PublicKeyDescriptor],
    algorithms: &[String],
) -> Result<SignerDescriptor, String> {
    if signer_id.trim().is_empty()
        || signer_id.len() > 256
        || descriptors.is_empty()
        || descriptors.len() > 32
    {
        return Err("invalid signer descriptor".to_owned());
    }
    let mut requested = algorithms.to_vec();
    requested.sort();
    if requested.is_empty() || requested.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("invalid required algorithm set".to_owned());
    }
    let mut keys = Vec::with_capacity(requested.len());
    for algorithm in requested {
        let mut matches = descriptors
            .iter()
            .filter(|key| key.algorithm_id == algorithm);
        let key = matches
            .next()
            .ok_or_else(|| "missing required public key".to_owned())?;
        if matches.next().is_some()
            || key.key_id != key.algorithm_id
            || key.encoding != PublicKeyEncoding::Base64Url
        {
            return Err("non-canonical public-key descriptor".to_owned());
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(key.public_key.as_bytes())
            .map_err(|_| "invalid base64url public key".to_owned())?;
        if URL_SAFE_NO_PAD.encode(&bytes) != key.public_key {
            return Err("non-canonical base64url public key".to_owned());
        }
        keys.push(key.clone());
    }
    Ok(SignerDescriptor {
        signer_id: signer_id.to_owned(),
        keys,
    })
}

fn json_to_external(value: &Value) -> Result<ExternalCborValue, String> {
    match value {
        Value::Null => Ok(ExternalCborValue::Null),
        Value::Bool(value) => Ok(ExternalCborValue::Bool(*value)),
        Value::String(value) => Ok(ExternalCborValue::Text(value.clone())),
        Value::Number(value) => {
            if let Some(value) = value.as_i64() {
                Ok(ExternalCborValue::Integer(value))
            } else if let Some(value) = value.as_u64() {
                Ok(ExternalCborValue::Integer(
                    i64::try_from(value).map_err(|_| "integer outside signed range".to_owned())?,
                ))
            } else {
                Err("JSON values must use safe integer numbers".to_owned())
            }
        }
        Value::Array(values) => values
            .iter()
            .map(json_to_external)
            .collect::<Result<Vec<_>, _>>()
            .map(ExternalCborValue::Array),
        Value::Object(values) => values
            .iter()
            .map(|(key, value)| {
                Ok((
                    ExternalCborValue::Text(key.clone()),
                    json_to_external(value)?,
                ))
            })
            .collect::<Result<Vec<_>, String>>()
            .map(ExternalCborValue::Map),
    }
}

fn encode_json_value(
    value: &Value,
    limits: crate::core::limits::LicenseLimits,
    cbor: &dyn DeterministicCborCodec,
) -> Result<Vec<u8>, String> {
    let external = json_to_external(value)?;
    let wire = to_cbor_value(&external, limits).map_err(|error| error.to_string())?;
    cbor.encode(&wire, MJKLIC_V1_CBOR_OPTIONS)
        .map_err(|error| error.to_string())
}

fn native_envelope_digest(value: &Value) -> Option<LicenseDigest> {
    let json: MultiSigEnvelopeV2JSON = serde_json::from_value(value.clone()).ok()?;
    let native = MajikSignatureEnvelopeV2::from_json(json).ok()?;
    let bytes = native.to_cbor().ok()?;
    Some(sha256_digest(&bytes))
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

fn compare_versions(left: &str, right: &str) -> Option<std::cmp::Ordering> {
    fn parse(value: &str) -> Option<Vec<u64>> {
        if value.is_empty() {
            return None;
        }
        value
            .split('.')
            .map(|part| {
                if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                    None
                } else {
                    part.parse::<u64>()
                        .ok()
                        .filter(|number| *number <= 9_007_199_254_740_991)
                }
            })
            .collect()
    }
    let mut left = parse(left)?;
    let mut right = parse(right)?;
    let count = left.len().max(right.len());
    left.resize(count, 0);
    right.resize(count, 0);
    Some(left.cmp(&right))
}
