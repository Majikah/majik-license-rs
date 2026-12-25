//! Concrete issuer-side MJKLIC V1 lifecycle service.

use super::error::{LifecycleResult, MajikLicenseLifecycleError};
use super::types::{
    CreateSubjectEnrollmentChallengeOptions, IssueOptions, IssueWithGeneratedRecipientKeyOptions,
    MajikLicenseIssuerPort,
};
use crate::adapters::majik_key::SharedMajikKey;
use crate::adapters::majik_signature::{
    to_cbor_value, to_majik_signature_envelope_v2_data, ExternalCborValue, MajikSignatureAdapter,
    MajikSignatureSignRequest, MajikSignatureVerifyRequest, ResolveSignatureAlgorithmsRequest,
};
use crate::core::cbor::{DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS};
use crate::core::errors::{
    MajikLicenseAuthorizationError, MajikLicenseConfigurationError, MajikLicenseCryptoError,
    MajikLicenseInputError, MajikLicensePolicyError,
};
use crate::core::model::{MajikLicense, MajikLicenseDraft};
use crate::core::types::acceptance::RecipientAcceptancePolicy;
use crate::core::types::algorithm::SignatureAlgorithmPolicy;
use crate::core::types::key::{
    PublicKeyDescriptor, PublicKeyEncoding, SignerDescriptor, SubjectKeyBinding,
};
use crate::core::types::payload::LicensePayloadV1;
use crate::core::types::proofs::{
    LicenseDigest, MajikLicenseFinalizationStatementV1, RecipientAcceptanceStatementV1,
};
use crate::core::types::subject_enrollment::{
    SubjectEnrollmentChallengeConsumptionRequest, SubjectEnrollmentChallengeConsumptionResult,
    SubjectEnrollmentChallengeIssueRequest, SubjectEnrollmentChallengeV1,
    SubjectEnrollmentProofInputV1, SubjectEnrollmentStatementV1,
    MAX_SUBJECT_ENROLLMENT_CHALLENGE_AGE_SECONDS,
};
use crate::core::validation::guards::require_canonical_timestamp;
use crate::factory::MajikLicenseFactory;
use crate::protocol::v1::canonical::{
    DeterministicCborV1PayloadCanonicalizer, MJKLIC_V1_ACCEPTANCE_DOMAIN,
    MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN, MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN,
};
use crate::provisioning::{
    GeneratedRecipientKeyIssueResult, OneTimeRecipientProvisioningMaterial,
    RecipientKeyProvisioningRequest,
};
use crate::subject_enrollment::{
    build_subject_enrollment_statement_v1, encode_subject_enrollment_statement_v1,
    BuildSubjectEnrollmentStatementV1Options, SubjectEnrollmentSigningRequest,
    SubjectEnrollmentStateProvider,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jiff::Timestamp;
use majik_key::{KeyId, MajikKey};
use majik_signature::core::hash::{HashAlgorithmId, MajikHash};
use majik_signature::protocol::v2::types::MultiSigEnvelopeV2JSON;
use majik_signature::{
    EnvelopeAlgorithmRuleV2, EnvelopeSignerRuleV2, MajikSignatureEnvelopeV2, MajikSignatureRecordV2,
};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

const FINALIZATION_VERSION: (u8, u8, u8) = (1, 1, 1);

/// Dependencies and issuer identity for the concrete MJKLIC V1 issuer service.
pub struct MajikLicenseIssuerV1ServiceOptions {
    pub issuer_id: String,
    pub issuer_key_id: String,
    pub signing_key: SharedMajikKey,
    pub factory: MajikLicenseFactory,
    pub cbor: Arc<dyn DeterministicCborCodec>,
    pub signature_adapter: Arc<dyn MajikSignatureAdapter>,
    pub allow_experimental: bool,
    pub subject_enrollment_state_provider: Option<Arc<dyn SubjectEnrollmentStateProvider>>,
}

/// Synchronous issuer service. Host state and key-management boundaries are
/// injected; this type owns protocol validation and cryptographic orchestration.
pub struct MajikLicenseIssuerV1Service {
    issuer_id: String,
    issuer_key_id: String,
    signing_key: SharedMajikKey,
    factory: MajikLicenseFactory,
    cbor: Arc<dyn DeterministicCborCodec>,
    signature: Arc<dyn MajikSignatureAdapter>,
    canonicalizer: DeterministicCborV1PayloadCanonicalizer,
    allow_experimental: bool,
    enrollment_state: Option<Arc<dyn SubjectEnrollmentStateProvider>>,
}

impl MajikLicenseIssuerV1Service {
    pub fn new(options: MajikLicenseIssuerV1ServiceOptions) -> LifecycleResult<Self> {
        if options.issuer_id.trim().is_empty()
            || options.issuer_id.len() > 256
            || options.issuer_key_id.trim().is_empty()
            || options.issuer_key_id.len() > 256
        {
            return Err(MajikLicenseConfigurationError::new(
                "Issuer service requires non-empty bounded issuerId and issuerKeyId values",
            )
            .into());
        }
        if options.signing_key.lock().is_err() {
            return Err(MajikLicenseConfigurationError::new(
                "Issuer signing-key handle is poisoned",
            )
            .into());
        }
        Ok(Self {
            issuer_id: options.issuer_id,
            issuer_key_id: options.issuer_key_id,
            signing_key: options.signing_key,
            canonicalizer: DeterministicCborV1PayloadCanonicalizer::new(options.cbor.clone()),
            factory: options.factory,
            cbor: options.cbor,
            signature: options.signature_adapter,
            allow_experimental: options.allow_experimental,
            enrollment_state: options.subject_enrollment_state_provider,
        })
    }

    fn now() -> String {
        format!("{:.3}", Timestamp::now())
    }

    fn validate_timestamp(value: &str, field: &str) -> LifecycleResult<Timestamp> {
        let json = Value::String(value.to_owned());
        require_canonical_timestamp(&json, field)
            .map_err(|error| MajikLicenseLifecycleError::Validation(error.into()))?;
        value.parse::<Timestamp>().map_err(|error| {
            MajikLicenseInputError::new(format!("{field} is not a valid timestamp: {error}")).into()
        })
    }

    fn digest(bytes: &[u8]) -> LicenseDigest {
        let hash = MajikHash::digest(bytes, HashAlgorithmId::Sha256).to_json();
        LicenseDigest {
            algorithm: hash
                .alg
                .strip_prefix("hash:")
                .unwrap_or(&hash.alg)
                .to_owned(),
            value: hash.hash,
        }
    }

    fn json_error(message: &str, error: impl std::fmt::Display) -> MajikLicenseLifecycleError {
        MajikLicenseInputError::new(format!("{message}: {error}")).into()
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
                    let value = i64::try_from(value).map_err(|_| {
                        MajikLicenseInputError::new(
                            "CBOR integer exceeds the supported signed range",
                        )
                    })?;
                    Ok(ExternalCborValue::Integer(value))
                } else {
                    Err(MajikLicenseInputError::new(
                        "Lifecycle protocol statements permit safe integers only",
                    )
                    .into())
                }
            }
            Value::Array(values) => values
                .iter()
                .map(Self::json_to_external)
                .collect::<LifecycleResult<Vec<_>>>()
                .map(ExternalCborValue::Array),
            Value::Object(values) => values
                .iter()
                .map(|(key, value)| {
                    Ok((
                        ExternalCborValue::Text(key.clone()),
                        Self::json_to_external(value)?,
                    ))
                })
                .collect::<LifecycleResult<Vec<_>>>()
                .map(ExternalCborValue::Map),
        }
    }

    fn encode_external(&self, value: &ExternalCborValue, field: &str) -> LifecycleResult<Vec<u8>> {
        let cbor = to_cbor_value(value, self.factory.limits())?;
        self.cbor
            .encode(&cbor, MJKLIC_V1_CBOR_OPTIONS)
            .map_err(|error| {
                MajikLicenseInputError::new(format!("Unable to encode {field}: {error}")).into()
            })
    }

    fn encode_json_statement(&self, value: &Value, field: &str) -> LifecycleResult<Vec<u8>> {
        let external = Self::json_to_external(value)?;
        self.encode_external(&external, field)
    }

    fn payload_bytes(&self, payload: &LicensePayloadV1) -> LifecycleResult<Vec<u8>> {
        let value = serde_json::to_value(payload)
            .map_err(|error| Self::json_error("Unable to serialize the license payload", error))?;
        self.canonicalizer
            .encode(&value, self.factory.limits())
            .map_err(Into::into)
    }

    fn resolve_algorithms(
        &self,
        policy: Option<&SignatureAlgorithmPolicy>,
    ) -> LifecycleResult<(Vec<String>, bool)> {
        let allow_experimental = policy
            .and_then(|value| value.allow_experimental)
            .unwrap_or(false);
        if allow_experimental && !self.allow_experimental {
            return Err(MajikLicensePolicyError::new(
                "This issuer service is not configured to permit experimental signature algorithms",
            )
            .into());
        }
        let resolved = self
            .signature
            .resolve_algorithms(ResolveSignatureAlgorithmsRequest {
                requested: policy.and_then(|value| value.algorithms.clone()),
                allow_experimental,
            })?;
        let algorithms = resolved.algorithm_ids;
        let mut unique = HashSet::with_capacity(algorithms.len());
        if algorithms.is_empty() || algorithms.iter().any(|algorithm| !unique.insert(algorithm)) {
            return Err(MajikLicensePolicyError::new(
                "Issuer signature algorithm selection must be non-empty and unique",
            )
            .into());
        }
        Ok((algorithms, allow_experimental))
    }

    fn assert_issuer_identity(&self, payload: &LicensePayloadV1) -> LifecycleResult<()> {
        let key = self.signing_key.lock().map_err(|_| {
            MajikLicenseConfigurationError::new("Issuer signing-key handle is poisoned")
        })?;
        if payload.issuer.issuer_id != self.issuer_id
            || payload.issuer.key_id != self.issuer_key_id
            || payload.issuer.signer_id != key.fingerprint()
        {
            return Err(MajikLicenseAuthorizationError::new(
                "Draft issuer identity and signer descriptor do not match the configured issuer key",
            )
            .into());
        }
        Ok(())
    }

    fn signer_descriptor_from_key(
        &self,
        key: &MajikKey,
        algorithms: &[String],
    ) -> LifecycleResult<SignerDescriptor> {
        let mut keys = Vec::with_capacity(algorithms.len());
        for algorithm in algorithms {
            let key_id = KeyId::parse(algorithm).ok_or_else(|| {
                MajikLicensePolicyError::new(format!(
                    "No Majik Key identifier is registered for {algorithm}"
                ))
            })?;
            if !key.has_keys(&[key_id]) {
                return Err(MajikLicensePolicyError::new(format!(
                    "Issuer MajikKey is missing the required {algorithm} keypair"
                ))
                .into());
            }
            let public_key = key.get_public_key(key_id).map_err(|error| {
                MajikLicenseCryptoError::new(format!(
                    "Unable to read issuer public key for {algorithm}: {error}"
                ))
            })?;
            keys.push(PublicKeyDescriptor {
                key_id: algorithm.clone(),
                algorithm_id: algorithm.clone(),
                encoding: PublicKeyEncoding::Base64Url,
                public_key: URL_SAFE_NO_PAD.encode(public_key),
            });
        }
        Ok(SignerDescriptor {
            signer_id: key.fingerprint().to_owned(),
            keys,
        })
    }

    fn signer_descriptor_from_binding(
        binding: &SubjectKeyBinding,
        algorithms: &[String],
    ) -> LifecycleResult<SignerDescriptor> {
        if binding.fingerprint.trim().is_empty() || binding.fingerprint.len() > 256 {
            return Err(MajikLicenseInputError::new(
                "Subject key binding fingerprint must be a bounded non-empty string",
            )
            .into());
        }
        if binding.keys.len() != algorithms.len() {
            return Err(MajikLicensePolicyError::new(
                "Subject key binding must contain exactly the issuer-selected algorithm set",
            )
            .into());
        }
        let mut descriptors = Vec::with_capacity(binding.keys.len());
        let mut seen = HashSet::with_capacity(binding.keys.len());
        for descriptor in &binding.keys {
            if descriptor.key_id != descriptor.algorithm_id
                || !algorithms
                    .iter()
                    .any(|item| item == &descriptor.algorithm_id)
                || !seen.insert(descriptor.algorithm_id.as_str())
                || descriptor.encoding != PublicKeyEncoding::Base64Url
            {
                return Err(MajikLicensePolicyError::new(
                    "Subject key binding contains a duplicate, unsupported, or non-canonical key descriptor",
                )
                .into());
            }
            let decoded = URL_SAFE_NO_PAD
                .decode(descriptor.public_key.as_bytes())
                .map_err(|error| {
                    MajikLicenseInputError::new(format!(
                        "Subject public key for {} is invalid Base64url: {error}",
                        descriptor.algorithm_id
                    ))
                })?;
            if URL_SAFE_NO_PAD.encode(&decoded) != descriptor.public_key {
                return Err(MajikLicenseInputError::new(
                    "Subject public keys must use canonical unpadded Base64url",
                )
                .into());
            }
            descriptors.push(descriptor.clone());
        }
        descriptors.sort_by(|left, right| left.algorithm_id.cmp(&right.algorithm_id));
        let mut expected = algorithms.to_vec();
        expected.sort();
        let actual = descriptors
            .iter()
            .map(|descriptor| descriptor.algorithm_id.clone())
            .collect::<Vec<_>>();
        if actual != expected {
            return Err(MajikLicensePolicyError::new(
                "Subject key binding must contain the complete exact issuer-selected algorithm set",
            )
            .into());
        }
        Ok(SignerDescriptor {
            signer_id: binding.fingerprint.clone(),
            keys: descriptors,
        })
    }

    fn signer_allowlist(
        &self,
        payload: &LicensePayloadV1,
        algorithms: &[String],
    ) -> LifecycleResult<Vec<SignerDescriptor>> {
        let issuer = {
            let key = self.signing_key.lock().map_err(|_| {
                MajikLicenseConfigurationError::new("Issuer signing-key handle is poisoned")
            })?;
            self.signer_descriptor_from_key(&key, algorithms)?
        };
        let mut descriptors = vec![issuer];
        if !matches!(payload.acceptance_policy, RecipientAcceptancePolicy::None) {
            for subject in &payload.subjects {
                let fingerprint = subject
                    .acceptance_key_binding_fingerprint
                    .as_deref()
                    .ok_or_else(|| {
                        MajikLicensePolicyError::new(format!(
                            "Subject {} has no designated acceptance-key binding",
                            subject.subject_id
                        ))
                    })?;
                let matches = subject
                    .key_bindings
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .filter(|binding| binding.fingerprint == fingerprint)
                    .collect::<Vec<_>>();
                if matches.len() != 1 {
                    return Err(MajikLicensePolicyError::new(
                        "Each acceptance-enabled subject must have exactly one matching designated key binding",
                    )
                    .into());
                }
                descriptors.push(Self::signer_descriptor_from_binding(
                    matches[0], algorithms,
                )?);
            }
        }
        let mut seen = HashSet::with_capacity(descriptors.len());
        if descriptors
            .iter()
            .any(|descriptor| !seen.insert(descriptor.signer_id.as_str()))
        {
            return Err(MajikLicensePolicyError::new(
                "Issuer and recipient acceptance signer fingerprints must be unique",
            )
            .into());
        }
        descriptors.sort_by(|left, right| left.signer_id.cmp(&right.signer_id));
        Ok(descriptors)
    }

    fn parse_envelope(
        data: &crate::core::types::proofs::MajikSignatureEnvelopeV2Data,
    ) -> LifecycleResult<MajikSignatureEnvelopeV2> {
        let value = serde_json::to_value(data).map_err(|error| {
            Self::json_error("Unable to snapshot the V2 signature envelope", error)
        })?;
        let json: MultiSigEnvelopeV2JSON = serde_json::from_value(value).map_err(|error| {
            MajikLicenseInputError::new(format!("Invalid Majik Signature V2 envelope: {error}"))
        })?;
        MajikSignatureEnvelopeV2::from_json(json).map_err(|error| {
            MajikLicenseInputError::new(format!("Invalid Majik Signature V2 envelope: {error}"))
                .into()
        })
    }

    fn envelope_data(
        envelope: &MajikSignatureEnvelopeV2,
    ) -> LifecycleResult<crate::core::types::proofs::MajikSignatureEnvelopeV2Data> {
        let value = serde_json::to_value(envelope.to_json()).map_err(|error| {
            MajikLicenseCryptoError::new(format!(
                "Majik Signature V2 returned an invalid envelope value: {error}"
            ))
        })?;
        to_majik_signature_envelope_v2_data(&value).map_err(Into::into)
    }

    fn envelope_policy_signer_ids(
        envelope: &MajikSignatureEnvelopeV2,
    ) -> LifecycleResult<Vec<String>> {
        let policy = envelope.policy().ok_or_else(|| {
            MajikLicensePolicyError::new("MJKLIC pending envelope has no V2 policy")
        })?;
        if policy.version != 1 || !matches!(policy.algorithms, EnvelopeAlgorithmRuleV2::Issuer) {
            return Err(MajikLicensePolicyError::new(
                "MJKLIC V1 requires a V2 issuer-algorithm policy",
            )
            .into());
        }
        let EnvelopeSignerRuleV2::Allowlist { allowed_signers } = &policy.signers else {
            return Err(MajikLicensePolicyError::new(
                "MJKLIC V1 requires an explicit issuer-authenticated signer allowlist",
            )
            .into());
        };
        let mut ids = allowed_signers
            .iter()
            .map(|signer| signer.signer_id.clone())
            .collect::<Vec<_>>();
        ids.sort();
        if ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(MajikLicensePolicyError::new(
                "V2 envelope signer allowlist contains duplicate signer IDs",
            )
            .into());
        }
        Ok(ids)
    }

    fn assert_envelope_policy(
        envelope: &MajikSignatureEnvelopeV2,
        issuer_signer_id: &str,
        signer_allowlist: &[SignerDescriptor],
    ) -> LifecycleResult<()> {
        if envelope.is_sealed() || !envelope.verify_policy_integrity().valid {
            return Err(MajikLicenseAuthorizationError::new(
                "Pending V2 envelope must be unsealed and have a valid policy commitment",
            )
            .into());
        }
        let policy = envelope.policy().ok_or_else(|| {
            MajikLicensePolicyError::new("Pending V2 envelope is missing its policy")
        })?;
        if policy.issuer_signer_id != issuer_signer_id {
            return Err(MajikLicensePolicyError::new(
                "V2 envelope issuer signer does not match the configured/trusted issuer",
            )
            .into());
        }
        let mut expected = signer_allowlist
            .iter()
            .map(|descriptor| descriptor.signer_id.clone())
            .collect::<Vec<_>>();
        expected.sort();
        let actual = Self::envelope_policy_signer_ids(envelope)?;
        if actual != expected {
            return Err(MajikLicensePolicyError::new(
                "V2 signer allowlist must contain exactly the issuer and designated acceptance keys",
            )
            .into());
        }
        Ok(())
    }

    fn acceptance_statement(
        payload: &LicensePayloadV1,
        subject_id: &str,
        fingerprint: &str,
        algorithms: &[String],
        accepted_at: &str,
        canonical_payload: &[u8],
    ) -> RecipientAcceptanceStatementV1 {
        RecipientAcceptanceStatementV1 {
            protocol_version: 1,
            payload_schema_version: 1,
            container_version: 1,
            purpose: "accept-license".to_owned(),
            license_id: payload.license_id.clone(),
            issuer_id: payload.issuer.issuer_id.clone(),
            issuer_key_id: payload.issuer.key_id.clone(),
            payload_digest: Self::digest(canonical_payload),
            audience: payload.audience.clone(),
            subject_id: subject_id.to_owned(),
            subject_key_fingerprint: fingerprint.to_owned(),
            required_algorithms: algorithms.to_vec(),
            accepted_at: accepted_at.to_owned(),
        }
    }

    fn verify_pending_envelope(
        &self,
        payload: &LicensePayloadV1,
        envelope: &MajikSignatureEnvelopeV2,
        algorithms: &[String],
        allow_experimental: bool,
    ) -> LifecycleResult<(HashSet<String>, Vec<SignerDescriptor>)> {
        self.assert_issuer_identity(payload)?;
        let allowlist = self.signer_allowlist(payload, algorithms)?;
        let issuer_signer_id = allowlist
            .iter()
            .find(|descriptor| descriptor.signer_id == payload.issuer.signer_id)
            .map(|descriptor| descriptor.signer_id.as_str())
            .ok_or_else(|| MajikLicensePolicyError::new("Issuer signer descriptor is missing"))?;
        Self::assert_envelope_policy(envelope, issuer_signer_id, &allowlist)?;
        let issuer_record = envelope
            .signatures()
            .iter()
            .find(|record| record.signer_id() == issuer_signer_id)
            .ok_or_else(|| {
                MajikLicenseAuthorizationError::new(
                    "Pending envelope is missing its mandatory issuer signature",
                )
            })?;
        if !Self::same_algorithm_set(&issuer_record.algorithms(), algorithms)
            || issuer_record.valid_until() != payload.validity.expires_at.as_deref()
        {
            return Err(MajikLicensePolicyError::new(
                "Issuer signature algorithm set or validUntil does not match the payload",
            )
            .into());
        }

        let canonical_payload = self.payload_bytes(payload)?;
        let now = Self::now();
        let issuer_descriptor = allowlist
            .iter()
            .find(|descriptor| descriptor.signer_id == issuer_signer_id)
            .expect("issuer descriptor was found above")
            .clone();
        if !self.signature.verify(&MajikSignatureVerifyRequest {
            envelope: Self::envelope_data(envelope)?,
            payload: canonical_payload.clone(),
            domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN.to_owned(),
            required_algorithms: algorithms.to_vec(),
            expected_signer: issuer_descriptor,
            allow_experimental,
            expected_timestamp: Some(payload.validity.issued_at.clone()),
            now: Some(now.clone()),
        }) {
            return Err(MajikLicenseAuthorizationError::new(
                "Issuer license-payload signature verification failed",
            )
            .into());
        }

        let mut subjects_by_signer = HashMap::new();
        for subject in &payload.subjects {
            if let Some(fingerprint) = &subject.acceptance_key_binding_fingerprint {
                subjects_by_signer.insert(fingerprint.clone(), subject.subject_id.clone());
            }
        }
        let mut accepted_subjects = HashSet::new();
        for record in envelope.signatures() {
            if record.signer_id() == issuer_signer_id {
                continue;
            }
            let subject_id = subjects_by_signer
                .get(record.signer_id())
                .ok_or_else(|| {
                    MajikLicensePolicyError::new(
                        "Envelope contains a signer not designated by the issuer-signed payload",
                    )
                })?
                .clone();
            if !accepted_subjects.insert(subject_id.clone()) {
                return Err(MajikLicensePolicyError::new(
                    "Envelope contains duplicate acceptance records for one subject",
                )
                .into());
            }
            let subject = payload
                .subjects
                .iter()
                .find(|item| item.subject_id == subject_id)
                .ok_or_else(|| {
                    MajikLicensePolicyError::new(
                        "Recipient acceptance signer is not bound to a license subject",
                    )
                })?;
            let fingerprint = subject
                .acceptance_key_binding_fingerprint
                .as_deref()
                .ok_or_else(|| {
                    MajikLicensePolicyError::new(
                        "Recipient subject is missing its designated acceptance key",
                    )
                })?;
            let descriptor = allowlist
                .iter()
                .find(|item| item.signer_id == fingerprint)
                .ok_or_else(|| {
                    MajikLicensePolicyError::new(
                        "Recipient acceptance signer descriptor is missing",
                    )
                })?
                .clone();
            let accepted_at = record.timestamp();
            let accepted_timestamp =
                Self::validate_timestamp(accepted_at, "recipientAcceptance.timestamp")?;
            let issued_timestamp =
                Self::validate_timestamp(&payload.validity.issued_at, "payload.validity.issuedAt")?;
            let not_before = payload
                .validity
                .not_before
                .as_deref()
                .unwrap_or(&payload.validity.issued_at);
            let not_before_timestamp =
                Self::validate_timestamp(not_before, "payload.validity.notBefore")?;
            let acceptance_start = std::cmp::max(issued_timestamp, not_before_timestamp);
            if accepted_timestamp > Self::validate_timestamp(&now, "issuer.now")?
                || accepted_timestamp < acceptance_start
                || payload
                    .validity
                    .expires_at
                    .as_deref()
                    .map(|value| Self::validate_timestamp(value, "payload.validity.expiresAt"))
                    .transpose()?
                    .is_some_and(|expires| accepted_timestamp >= expires)
            {
                return Err(MajikLicensePolicyError::new(
                    "Recipient acceptance timestamp is outside the license acceptance window",
                )
                .into());
            }
            if record.valid_until() != payload.validity.expires_at.as_deref()
                || !Self::same_algorithm_set(&record.algorithms(), algorithms)
            {
                return Err(MajikLicensePolicyError::new(
                    "Recipient acceptance record must use the exact issuer algorithm and expiry policy",
                )
                .into());
            }
            let statement = Self::acceptance_statement(
                payload,
                &subject_id,
                fingerprint,
                algorithms,
                accepted_at,
                &canonical_payload,
            );
            let statement_value = serde_json::to_value(&statement).map_err(|error| {
                Self::json_error("Unable to serialize recipient acceptance statement", error)
            })?;
            let statement_bytes =
                self.encode_json_statement(&statement_value, "recipientAcceptanceStatement")?;
            if !self.signature.verify(&MajikSignatureVerifyRequest {
                envelope: Self::envelope_data(envelope)?,
                payload: statement_bytes,
                domain: MJKLIC_V1_ACCEPTANCE_DOMAIN.to_owned(),
                required_algorithms: algorithms.to_vec(),
                expected_signer: descriptor,
                allow_experimental,
                expected_timestamp: Some(accepted_at.to_owned()),
                now: Some(now.clone()),
            }) {
                return Err(MajikLicenseAuthorizationError::new(format!(
                    "Recipient acceptance signature verification failed for subject {subject_id}"
                ))
                .into());
            }
        }
        if envelope.signatures().len() != accepted_subjects.len() + 1 {
            return Err(MajikLicensePolicyError::new(
                "Pending envelope contains an unexpected number of signer records",
            )
            .into());
        }
        Ok((accepted_subjects, allowlist))
    }

    fn same_algorithm_set(left: &[String], right: &[String]) -> bool {
        let mut left = left.to_vec();
        let mut right = right.to_vec();
        left.sort();
        right.sort();
        left == right
    }

    fn subject_key_set_digest(
        &self,
        binding: &SubjectKeyBinding,
        algorithms: &[String],
    ) -> LifecycleResult<LicenseDigest> {
        let descriptor = Self::signer_descriptor_from_binding(binding, algorithms)?;
        let mut keys = descriptor.keys;
        keys.sort_by(|left, right| left.algorithm_id.cmp(&right.algorithm_id));
        let value = serde_json::to_value(keys).map_err(|error| {
            Self::json_error("Unable to serialize subject public-key set", error)
        })?;
        let bytes = self.encode_json_statement(&value, "subjectEnrollment.keySet")?;
        Ok(Self::digest(&bytes))
    }

    fn challenge_issue_request(
        &self,
        payload: &LicensePayloadV1,
        subject_id: &str,
        binding: &SubjectKeyBinding,
        algorithms: &[String],
        now: &str,
    ) -> LifecycleResult<SubjectEnrollmentChallengeIssueRequest> {
        let mut audiences = payload.audience.clone();
        audiences.sort();
        let mut required_algorithms = algorithms.to_vec();
        required_algorithms.sort();
        Ok(SubjectEnrollmentChallengeIssueRequest {
            issuer_id: payload.issuer.issuer_id.clone(),
            issuer_key_id: payload.issuer.key_id.clone(),
            license_id: payload.license_id.clone(),
            audiences,
            subject_id: subject_id.to_owned(),
            subject_key_fingerprint: binding.fingerprint.clone(),
            subject_key_set_digest: self.subject_key_set_digest(binding, algorithms)?,
            required_algorithms,
            now: now.to_owned(),
        })
    }

    fn validate_challenge(
        payload: &LicensePayloadV1,
        challenge: &SubjectEnrollmentChallengeV1,
        request: &SubjectEnrollmentChallengeIssueRequest,
    ) -> LifecycleResult<()> {
        if challenge.challenge_id.trim().is_empty()
            || challenge.challenge_id.len() > 256
            || challenge.nonce.len() != 32
        {
            return Err(MajikLicensePolicyError::new(
                "Subject enrollment challenge requires a bounded ID and exactly 32 nonce bytes",
            )
            .into());
        }
        let issued =
            Self::validate_timestamp(&challenge.issued_at, "subjectEnrollmentChallenge.issuedAt")?;
        let expires = Self::validate_timestamp(
            &challenge.expires_at,
            "subjectEnrollmentChallenge.expiresAt",
        )?;
        let now = Self::validate_timestamp(&request.now, "subjectEnrollmentChallenge.now")?;
        let start_ms = issued.as_millisecond();
        let end_ms = expires.as_millisecond();
        let now_ms = now.as_millisecond();
        let not_before = payload
            .validity
            .not_before
            .as_deref()
            .unwrap_or(&payload.validity.issued_at);
        let license_start =
            Self::validate_timestamp(&payload.validity.issued_at, "payload.validity.issuedAt")?;
        let not_before = Self::validate_timestamp(not_before, "payload.validity.notBefore")?;
        let expires_at = payload
            .validity
            .expires_at
            .as_deref()
            .map(|value| Self::validate_timestamp(value, "payload.validity.expiresAt"))
            .transpose()?;
        if challenge.issued_at != request.now
            || end_ms <= start_ms
            || end_ms - start_ms > (MAX_SUBJECT_ENROLLMENT_CHALLENGE_AGE_SECONDS as i64) * 1_000
            || issued < license_start
            || issued < not_before
            || expires_at.is_some_and(|limit| expires > limit)
            || now_ms >= end_ms
        {
            return Err(MajikLicensePolicyError::new(
                "Subject enrollment challenge has an invalid lifetime or license binding",
            )
            .into());
        }
        Ok(())
    }

    fn enrollment_statement(
        &self,
        payload: &LicensePayloadV1,
        challenge: &SubjectEnrollmentChallengeV1,
        subject_id: &str,
        binding: &SubjectKeyBinding,
        algorithms: &[String],
        proved_at: &str,
    ) -> LifecycleResult<SubjectEnrollmentStatementV1> {
        build_subject_enrollment_statement_v1(&BuildSubjectEnrollmentStatementV1Options {
            payload,
            challenge,
            subject_id,
            key_binding: binding,
            required_algorithms: algorithms,
            proved_at,
            cbor: self.cbor.as_ref(),
            limits: self.factory.limits(),
        })
    }

    fn encode_enrollment_statement(
        &self,
        statement: &SubjectEnrollmentStatementV1,
    ) -> LifecycleResult<Vec<u8>> {
        encode_subject_enrollment_statement_v1(statement, self.cbor.as_ref(), self.factory.limits())
    }

    fn challenge_for_binding(
        &self,
        payload: &LicensePayloadV1,
        subject_id: &str,
        binding: &SubjectKeyBinding,
        algorithms: &[String],
    ) -> LifecycleResult<SubjectEnrollmentChallengeV1> {
        let state = self.enrollment_state.as_ref().ok_or_else(|| {
            MajikLicenseConfigurationError::new(
                "A SubjectEnrollmentStateProvider is required for subject key enrollment",
            )
        })?;
        let now = Self::now();
        let request =
            self.challenge_issue_request(payload, subject_id, binding, algorithms, &now)?;
        let challenge = state.issue_challenge(&request).map_err(|_| {
            MajikLicenseConfigurationError::new(
                "The subject enrollment state provider could not issue a challenge",
            )
        })?;
        Self::validate_challenge(payload, &challenge, &request)?;
        Ok(challenge)
    }

    fn enroll_subject_key_bindings(
        &self,
        draft: &MajikLicenseDraft,
        supplied: &[SubjectEnrollmentProofInputV1],
        algorithms: &[String],
        allow_experimental: bool,
    ) -> LifecycleResult<LicensePayloadV1> {
        let payload = draft.payload();
        let mut expected = Vec::new();
        for subject in &payload.subjects {
            for binding in subject.key_bindings.as_deref().unwrap_or_default() {
                expected.push((subject.subject_id.clone(), binding.clone()));
            }
        }
        if expected.is_empty() {
            if !supplied.is_empty() {
                return Err(MajikLicensePolicyError::new(
                    "Subject enrollment proofs were supplied for a draft without subject key bindings",
                )
                .into());
            }
            return Ok(payload.clone());
        }
        let state = self.enrollment_state.as_ref().ok_or_else(|| {
            MajikLicenseConfigurationError::new(
                "A SubjectEnrollmentStateProvider is required before issuing a license with subject key bindings",
            )
        })?;
        if supplied.len() != expected.len() {
            return Err(MajikLicensePolicyError::new(
                "Exactly one subject enrollment proof is required for every subject key binding",
            )
            .into());
        }

        let mut proofs_by_binding: HashMap<(String, String), &SubjectEnrollmentProofInputV1> =
            HashMap::with_capacity(supplied.len());
        for proof in supplied {
            let key = (proof.subject_id.clone(), proof.key_fingerprint.clone());
            if proofs_by_binding.insert(key, proof).is_some() {
                return Err(MajikLicensePolicyError::new(
                    "Duplicate subject enrollment proof for one key binding",
                )
                .into());
            }
        }
        let expected_keys = expected
            .iter()
            .map(|(subject_id, binding)| (subject_id.clone(), binding.fingerprint.clone()))
            .collect::<HashSet<_>>();
        if proofs_by_binding
            .keys()
            .any(|key| !expected_keys.contains(key))
            || proofs_by_binding.len() != expected_keys.len()
        {
            return Err(MajikLicensePolicyError::new(
                "Enrollment proofs must match every and only the subject key bindings in the draft",
            )
            .into());
        }

        let mut enrollment = HashMap::<(String, String), (String, String)>::new();
        let mut challenge_ids = HashSet::with_capacity(expected.len());
        for (subject_id, binding) in &expected {
            if binding.enrolled_at.is_some() || binding.enrollment_proof_id.is_some() {
                return Err(MajikLicensePolicyError::new(
                    "Caller-supplied enrollment provenance cannot establish subject key possession",
                )
                .into());
            }
            let proof_input = proofs_by_binding
                .get(&(subject_id.clone(), binding.fingerprint.clone()))
                .ok_or_else(|| {
                    MajikLicensePolicyError::new("Subject enrollment proof is missing")
                })?;
            let challenge = &proof_input.proof.challenge;
            let proved_at = &proof_input.proof.proved_at;
            Self::validate_timestamp(proved_at, "subjectEnrollmentProof.provedAt")?;
            let request = self.challenge_issue_request(
                payload,
                subject_id,
                binding,
                algorithms,
                &challenge.issued_at,
            )?;
            Self::validate_challenge(payload, challenge, &request)?;
            let verification_now = Self::now();
            let now =
                Self::validate_timestamp(&verification_now, "subjectEnrollment.verificationNow")?;
            let issued = Self::validate_timestamp(
                &challenge.issued_at,
                "subjectEnrollmentChallenge.issuedAt",
            )?;
            let expires = Self::validate_timestamp(
                &challenge.expires_at,
                "subjectEnrollmentChallenge.expiresAt",
            )?;
            let proved = Self::validate_timestamp(proved_at, "subjectEnrollmentProof.provedAt")?;
            if now >= expires || proved > now || proved < issued {
                return Err(MajikLicensePolicyError::new(
                    "Subject enrollment proof is expired or outside its challenge window",
                )
                .into());
            }
            if !challenge_ids.insert(challenge.challenge_id.clone()) {
                return Err(MajikLicensePolicyError::new(
                    "Each subject key binding requires a distinct enrollment challenge",
                )
                .into());
            }

            let signer = Self::signer_descriptor_from_binding(binding, algorithms)?;
            let statement = self.enrollment_statement(
                payload, challenge, subject_id, binding, algorithms, proved_at,
            )?;
            let statement_bytes = self.encode_enrollment_statement(&statement)?;
            let signature_bytes = self.encode_json_statement(
                &Value::Object(proof_input.proof.signature.clone()),
                "subjectEnrollmentProof.signature",
            )?;
            let verified = self.signature.verify_detached(
                &crate::adapters::majik_signature::MajikSignatureDetachedVerifyRequest {
                    record: proof_input.proof.signature.clone(),
                    payload: statement_bytes,
                    domain: MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN.to_owned(),
                    required_algorithms: {
                        let mut canonical = algorithms.to_vec();
                        canonical.sort();
                        canonical
                    },
                    expected_signer: signer,
                    allow_experimental,
                    expected_timestamp: proved_at.clone(),
                    expected_valid_until: Some(challenge.expires_at.clone()),
                    now: Some(verification_now.clone()),
                },
            );
            if !verified {
                return Err(MajikLicenseAuthorizationError::new(
                    "Subject enrollment detached signature verification failed",
                )
                .into());
            }

            let consumed_at = Self::now();
            let consumed_timestamp =
                Self::validate_timestamp(&consumed_at, "subjectEnrollment.consumedAt")?;
            if consumed_timestamp >= expires {
                return Err(MajikLicensePolicyError::new(
                    "Subject enrollment challenge expired before atomic proof consumption",
                )
                .into());
            }
            let consumption = SubjectEnrollmentChallengeConsumptionRequest {
                issuer_id: request.issuer_id.clone(),
                issuer_key_id: request.issuer_key_id.clone(),
                license_id: request.license_id.clone(),
                audiences: request.audiences.clone(),
                subject_id: request.subject_id.clone(),
                subject_key_fingerprint: request.subject_key_fingerprint.clone(),
                subject_key_set_digest: request.subject_key_set_digest.clone(),
                required_algorithms: request.required_algorithms.clone(),
                challenge: challenge.clone(),
                proved_at: proved_at.clone(),
                consumed_at,
                proof_digest: Self::digest(&signature_bytes),
            };
            let consumed = state.consume_challenge(&consumption).map_err(|_| {
                MajikLicenseConfigurationError::new(
                    "The subject enrollment state provider could not consume the challenge",
                )
            })?;
            let authoritative = match consumed {
                SubjectEnrollmentChallengeConsumptionResult::Consumed { consumed_at }
                | SubjectEnrollmentChallengeConsumptionResult::AlreadyConsumed { consumed_at } => {
                    consumed_at
                }
                SubjectEnrollmentChallengeConsumptionResult::ChallengeNotFound
                | SubjectEnrollmentChallengeConsumptionResult::ChallengeExpired
                | SubjectEnrollmentChallengeConsumptionResult::ChallengeBindingMismatch
                | SubjectEnrollmentChallengeConsumptionResult::ReplayDetected => {
                    return Err(MajikLicensePolicyError::new(
                        "Subject enrollment challenge was not accepted by the state provider",
                    )
                    .into())
                }
            };
            let authoritative_time =
                Self::validate_timestamp(&authoritative, "subjectEnrollment.consumedAt")?;
            if authoritative_time < issued || authoritative_time >= expires {
                return Err(MajikLicensePolicyError::new(
                    "Enrollment state provider returned a consumption time outside the challenge window",
                )
                .into());
            }
            enrollment.insert(
                (subject_id.clone(), binding.fingerprint.clone()),
                (authoritative, challenge.challenge_id.clone()),
            );
        }

        let mut enrolled = payload.clone();
        for subject in &mut enrolled.subjects {
            if let Some(bindings) = &mut subject.key_bindings {
                for binding in bindings {
                    let (enrolled_at, proof_id) = enrollment
                        .get(&(subject.subject_id.clone(), binding.fingerprint.clone()))
                        .ok_or_else(|| {
                            MajikLicensePolicyError::new(
                                "Subject key binding is missing verified enrollment provenance",
                            )
                        })?;
                    binding.enrolled_at = Some(enrolled_at.clone());
                    binding.enrollment_proof_id = Some(proof_id.clone());
                }
            }
        }
        Ok(enrolled)
    }

    fn issue_with_algorithms(
        &self,
        draft: &MajikLicenseDraft,
        algorithms: &[String],
        allow_experimental: bool,
    ) -> LifecycleResult<MajikLicense> {
        let payload = draft.payload();
        self.assert_issuer_identity(payload)?;
        let key = self.signing_key.lock().map_err(|_| {
            MajikLicenseConfigurationError::new("Issuer signing-key handle is poisoned")
        })?;
        if key.is_locked() {
            return Err(MajikLicenseCryptoError::new(
                "Issuer MajikKey is locked; unlock it before issuing",
            )
            .into());
        }
        let now = Self::now();
        let now_timestamp = Self::validate_timestamp(&now, "issuer.now")?;
        if let Some(expires_at) = &payload.validity.expires_at {
            if now_timestamp >= Self::validate_timestamp(expires_at, "payload.validity.expiresAt")?
            {
                return Err(MajikLicensePolicyError::new(
                    "Cannot issue a license whose expiry is already in the past",
                )
                .into());
            }
        }
        drop(key);

        let canonical_payload = self.payload_bytes(payload)?;
        let signer_allowlist = self.signer_allowlist(payload, algorithms)?;
        let envelope = self.signature.sign(&MajikSignatureSignRequest {
            payload: canonical_payload,
            domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN.to_owned(),
            required_algorithms: algorithms.to_vec(),
            signer_allowlist,
            timestamp: Some(payload.validity.issued_at.clone()),
            valid_until: payload.validity.expires_at.clone(),
            allow_experimental,
        })?;

        let mut document = json!({
            "format": "MJKLIC",
            "protocolVersion": 1,
            "containerVersion": 1,
            "payload": payload,
            "proofs": { "signatureEnvelope": envelope },
        });
        if let Some(metadata) = draft.metadata() {
            document["metadata"] = serde_json::to_value(metadata)
                .map_err(|error| Self::json_error("Unable to serialize license metadata", error))?;
        }
        let pending = self.factory.from_json(&document)?;
        if matches!(payload.acceptance_policy, RecipientAcceptancePolicy::None) {
            self.finalize(&pending)
        } else {
            Ok(pending)
        }
    }

    fn finalize_pending(
        &self,
        pending: &MajikLicense,
        envelope: &MajikSignatureEnvelopeV2,
    ) -> LifecycleResult<MajikLicense> {
        let (accepted, algorithms, _) = self.verify_current_pending(pending, envelope)?;
        let policy = &pending.payload().acceptance_policy;
        match policy {
            RecipientAcceptancePolicy::None if !accepted.is_empty() => {
                return Err(MajikLicensePolicyError::new(
                    "Acceptance mode none must not contain recipient acceptance records",
                )
                .into());
            }
            RecipientAcceptancePolicy::All
                if accepted.len() != pending.payload().subjects.len() =>
            {
                return Err(MajikLicensePolicyError::new(
                    "Cannot finalize: every designated subject must accept the license",
                )
                .into());
            }
            RecipientAcceptancePolicy::Threshold { threshold }
                if accepted.len() < (*threshold as usize) =>
            {
                return Err(MajikLicensePolicyError::new(
                    "Cannot finalize: recipient acceptance threshold has not been reached",
                )
                .into());
            }
            _ => {}
        }

        let issuer_id = pending.payload().issuer.signer_id.clone();
        let sealed = self
            .signature
            .seal(&Self::envelope_data(envelope)?, &issuer_id)?;
        let sealed_envelope = Self::parse_envelope(&sealed.envelope)?;
        if !sealed_envelope.is_sealed() || !self.signature.verify_seal(&sealed.envelope) {
            return Err(MajikLicenseCryptoError::new(
                "Majik Signature V2 did not return a valid sealed envelope",
            )
            .into());
        }
        let sealed_bytes = sealed_envelope.to_cbor().map_err(|error| {
            MajikLicenseCryptoError::new(format!(
                "Unable to encode sealed Majik Signature V2 envelope: {error}"
            ))
        })?;
        let canonical_payload = self.payload_bytes(pending.payload())?;
        let finalized_at = Self::now();
        let (protocol_version, payload_schema_version, container_version) = FINALIZATION_VERSION;
        let statement = MajikLicenseFinalizationStatementV1 {
            protocol_version,
            payload_schema_version,
            container_version,
            license_id: pending.payload().license_id.clone(),
            issuer_id: pending.payload().issuer.issuer_id.clone(),
            payload_digest: Self::digest(&canonical_payload),
            sealed_envelope_digest: Self::digest(&sealed_bytes),
            seal_hash: LicenseDigest {
                algorithm: "sha3-512".to_owned(),
                value: sealed.seal_hash,
            },
            seal_timestamp: sealed.seal_timestamp,
            sealed_by: sealed.sealed_by,
            required_algorithms: algorithms.clone(),
            finalized_at: finalized_at.clone(),
        };
        let issuer_signature = self.signature.sign_finalization(
            &statement,
            &algorithms,
            pending.payload().validity.expires_at.as_deref(),
            self.allow_experimental,
        )?;
        let mut document = serde_json::to_value(pending.to_json())
            .map_err(|error| Self::json_error("Unable to snapshot pending license", error))?;
        document["proofs"]["signatureEnvelope"] = serde_json::to_value(sealed.envelope)
            .map_err(|error| Self::json_error("Unable to serialize sealed envelope", error))?;
        document["proofs"]["finalizationAttestation"] = json!({
            "statement": statement,
            "issuerSignature": issuer_signature,
        });
        self.factory.from_json(&document).map_err(Into::into)
    }

    fn verify_current_pending(
        &self,
        pending: &MajikLicense,
        envelope: &MajikSignatureEnvelopeV2,
    ) -> LifecycleResult<(HashSet<String>, Vec<String>, Vec<SignerDescriptor>)> {
        let issuer_record = envelope
            .signatures()
            .iter()
            .find(|record| record.signer_id() == pending.payload().issuer.signer_id)
            .ok_or_else(|| {
                MajikLicenseAuthorizationError::new(
                    "Pending envelope is missing its mandatory issuer signature",
                )
            })?;
        let policy = SignatureAlgorithmPolicy {
            algorithms: Some(issuer_record.algorithms()),
            allow_experimental: Some(self.allow_experimental),
        };
        let (algorithms, allow_experimental) = self.resolve_algorithms(Some(&policy))?;
        let (accepted, allowlist) = self.verify_pending_envelope(
            pending.payload(),
            envelope,
            &algorithms,
            allow_experimental,
        )?;
        Ok((accepted, algorithms, allowlist))
    }
}

impl MajikLicenseIssuerPort for MajikLicenseIssuerV1Service {
    fn issue(
        &self,
        draft: &MajikLicenseDraft,
        options: &IssueOptions,
    ) -> LifecycleResult<MajikLicense> {
        self.assert_issuer_identity(draft.payload())?;
        let (algorithms, allow_experimental) =
            self.resolve_algorithms(options.signature_policy.as_ref())?;
        let payload = self.enroll_subject_key_bindings(
            draft,
            &options.subject_enrollment_proofs,
            &algorithms,
            allow_experimental,
        )?;
        let payload_value = serde_json::to_value(payload).map_err(|error| {
            Self::json_error("Unable to serialize enrolled license payload", error)
        })?;
        let enrolled_draft = draft.with_payload(&payload_value)?;
        self.issue_with_algorithms(&enrolled_draft, &algorithms, allow_experimental)
    }

    fn create_subject_enrollment_challenge(
        &self,
        draft: &MajikLicenseDraft,
        options: &CreateSubjectEnrollmentChallengeOptions,
    ) -> LifecycleResult<SubjectEnrollmentChallengeV1> {
        if options.subject_id.trim().is_empty() || options.key_fingerprint.trim().is_empty() {
            return Err(MajikLicenseInputError::new(
                "Subject enrollment challenge requires subjectId and keyFingerprint",
            )
            .into());
        }
        self.assert_issuer_identity(draft.payload())?;
        let (algorithms, _) = self.resolve_algorithms(options.signature_policy.as_ref())?;
        let subject = draft
            .payload()
            .subjects
            .iter()
            .find(|item| item.subject_id == options.subject_id)
            .ok_or_else(|| {
                MajikLicensePolicyError::new("Subject is not present in the enrollment draft")
            })?;
        let matches = subject
            .key_bindings
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|binding| binding.fingerprint == options.key_fingerprint)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(MajikLicensePolicyError::new(
                "Enrollment challenge requires exactly one matching subject key binding",
            )
            .into());
        }
        let binding = matches[0];
        if binding.enrolled_at.is_some() || binding.enrollment_proof_id.is_some() {
            return Err(MajikLicensePolicyError::new(
                "Draft enrollment provenance must not be supplied by the caller",
            )
            .into());
        }
        Self::signer_descriptor_from_binding(binding, &algorithms)?;
        self.challenge_for_binding(draft.payload(), &options.subject_id, binding, &algorithms)
    }

    fn issue_with_generated_recipient_key(
        &self,
        draft: &MajikLicenseDraft,
        options: &IssueWithGeneratedRecipientKeyOptions<'_>,
    ) -> LifecycleResult<GeneratedRecipientKeyIssueResult> {
        if draft.payload().acceptance_policy != RecipientAcceptancePolicy::None
            || draft
                .payload()
                .subject_proof_policy
                .as_ref()
                .is_some_and(|policy| {
                    !matches!(
                        policy,
                        crate::core::types::acceptance::SubjectProofPolicy::None
                    )
                })
            || draft.payload().subjects.len() != 1
            || draft.payload().subjects[0].subject_id != options.subject_id
        {
            return Err(MajikLicensePolicyError::new(
                "Generated-recipient-key issuance requires one matching subject, acceptance mode none, and subjectProofPolicy omitted or none",
            )
            .into());
        }
        self.assert_issuer_identity(draft.payload())?;
        let (algorithms, allow_experimental) =
            self.resolve_algorithms(options.signature_policy.as_ref())?;
        let generated = options
            .provisioner
            .generate_recipient_key(&RecipientKeyProvisioningRequest {
                license_id: draft.payload().license_id.clone(),
                subject_id: options.subject_id.clone(),
                required_algorithms: algorithms.clone(),
            })
            .map_err(|_| {
                MajikLicenseConfigurationError::new(
                    "The configured recipient key provisioner could not generate a key",
                )
            })?;
        let mut recovery_material = Some(generated.recovery_material);
        let result = (|| -> LifecycleResult<GeneratedRecipientKeyIssueResult> {
            let material = recovery_material
                .as_ref()
                .expect("recovery material exists");
            if material.key_fingerprint() != generated.public_key_binding.fingerprint
                || generated.public_key_binding.fingerprint.trim().is_empty()
            {
                return Err(MajikLicenseConfigurationError::new(
                    "Recipient recovery handle and generated public-key binding must have matching fingerprints",
                )
                .into());
            }
            Self::signer_descriptor_from_binding(&generated.public_key_binding, &algorithms)?;
            let subject = &draft.payload().subjects[0];
            if subject
                .key_bindings
                .as_ref()
                .is_some_and(|bindings| !bindings.is_empty())
                || subject.acceptance_key_binding_fingerprint.is_some()
            {
                return Err(MajikLicensePolicyError::new(
                    "Generated-recipient-key issuance requires a subject with no pre-existing key bindings",
                )
                .into());
            }
            let mut payload_value = serde_json::to_value(draft.payload()).map_err(|error| {
                Self::json_error("Unable to snapshot generated-key draft", error)
            })?;
            let subjects = payload_value["subjects"]
                .as_array_mut()
                .ok_or_else(|| MajikLicenseInputError::new("Draft subjects must be an array"))?;
            let subject_value = subjects.get_mut(0).ok_or_else(|| {
                MajikLicensePolicyError::new("Generated-key draft subject is missing")
            })?;
            subject_value["keyBindings"] = json!([generated.public_key_binding]);
            let updated_draft = draft.with_payload(&payload_value)?;
            let challenge = self.create_subject_enrollment_challenge(
                &updated_draft,
                &CreateSubjectEnrollmentChallengeOptions {
                    subject_id: options.subject_id.clone(),
                    key_fingerprint: generated.public_key_binding.fingerprint.clone(),
                    signature_policy: options.signature_policy.clone(),
                },
            )?;
            let proved_at = Self::now();
            let statement = self.enrollment_statement(
                updated_draft.payload(),
                &challenge,
                &options.subject_id,
                &generated.public_key_binding,
                &algorithms,
                &proved_at,
            )?;
            let statement_bytes = self.encode_enrollment_statement(&statement)?;
            let signature = generated
                .signing_provider
                .sign_detached(&SubjectEnrollmentSigningRequest {
                    payload: statement_bytes,
                    domain: MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN,
                    required_algorithms: statement.required_algorithms.clone(),
                    timestamp: proved_at.clone(),
                    valid_until: challenge.expires_at.clone(),
                    allow_experimental,
                })
                .map_err(|_| {
                    MajikLicenseAuthorizationError::new(
                        "The generated recipient key could not prove possession",
                    )
                })?;
            let proof = crate::core::types::subject_enrollment::SubjectEnrollmentProofInputV1 {
                subject_id: options.subject_id.clone(),
                key_fingerprint: generated.public_key_binding.fingerprint.clone(),
                proof: crate::core::types::subject_enrollment::SubjectEnrollmentProofV1 {
                    challenge,
                    proved_at,
                    signature,
                },
            };
            let license = self.issue(
                &updated_draft,
                &IssueOptions {
                    signature_policy: options.signature_policy.clone(),
                    subject_enrollment_proofs: vec![proof],
                },
            )?;
            if !license.is_finalized() {
                return Err(MajikLicensePolicyError::new(
                    "Generated-recipient-key issuance must finalize immediately under acceptance mode none",
                )
                .into());
            }
            let mut license_payload = serde_json::to_value(license.payload()).map_err(|error| {
                Self::json_error("Unable to validate generated-key license payload", error)
            })?;
            let license_subjects = license_payload["subjects"].as_array_mut().ok_or_else(|| {
                MajikLicensePolicyError::new("Generated-key license subjects are malformed")
            })?;
            let license_subject = license_subjects.get_mut(0).ok_or_else(|| {
                MajikLicensePolicyError::new("Generated-key license subject is missing")
            })?;
            let bindings = license_subject["keyBindings"]
                .as_array_mut()
                .ok_or_else(|| {
                    MajikLicensePolicyError::new(
                        "Finalized generated-key license is missing key bindings",
                    )
                })?;
            let matches = bindings
                .iter()
                .filter(|binding| {
                    binding["fingerprint"].as_str()
                        == Some(generated.public_key_binding.fingerprint.as_str())
                })
                .count();
            if matches != 1 {
                return Err(MajikLicensePolicyError::new(
                    "Finalized license must contain exactly one generated public-key binding",
                )
                .into());
            }
            bindings.retain(|binding| {
                binding["fingerprint"].as_str()
                    != Some(generated.public_key_binding.fingerprint.as_str())
            });
            if bindings.is_empty() {
                license_subject
                    .as_object_mut()
                    .expect("subject is object")
                    .remove("keyBindings");
            }
            let original_payload = serde_json::to_value(draft.payload()).map_err(|error| {
                Self::json_error("Unable to compare generated-key draft", error)
            })?;
            if license_payload != original_payload {
                return Err(MajikLicensePolicyError::new(
                    "Generated-recipient-key issuance must preserve every draft claim and add only the provisioned public-key binding",
                )
                .into());
            }
            if license.metadata() != draft.metadata() {
                return Err(MajikLicensePolicyError::new(
                    "Generated-recipient-key issuance must preserve draft display metadata",
                )
                .into());
            }
            let recovery = OneTimeRecipientProvisioningMaterial::new(
                recovery_material
                    .take()
                    .expect("recovery handle remains available"),
            )
            .map_err(|error| MajikLicenseConfigurationError::new(error))?;
            Ok(GeneratedRecipientKeyIssueResult {
                license,
                public_key_binding: generated.public_key_binding.clone(),
                recipient_provisioning: recovery,
            })
        })();
        if result.is_err() {
            if let Some(mut material) = recovery_material.take() {
                material.dispose();
            }
        }
        result
    }

    fn collect_acceptance(
        &self,
        current_pending: &MajikLicense,
        recipient_response: &MajikLicense,
    ) -> LifecycleResult<MajikLicense> {
        if current_pending.is_finalized() || recipient_response.is_finalized() {
            return Err(MajikLicenseAuthorizationError::new(
                "Acceptance can only be collected from unsealed pending licenses",
            )
            .into());
        }
        if current_pending.payload() != recipient_response.payload() {
            return Err(MajikLicenseAuthorizationError::new(
                "Recipient response must preserve the exact issuer-signed license payload",
            )
            .into());
        }
        let current_envelope =
            Self::parse_envelope(&current_pending.document().proofs.signature_envelope)?;
        let response_envelope =
            Self::parse_envelope(&recipient_response.document().proofs.signature_envelope)?;
        let (current_accepted, _, _) =
            self.verify_current_pending(current_pending, &current_envelope)?;
        let (response_accepted, _, _) =
            self.verify_current_pending(recipient_response, &response_envelope)?;
        let existing = current_envelope
            .signatures()
            .iter()
            .map(|record| {
                let value = serde_json::to_value(record.to_json()).unwrap_or(Value::Null);
                (record.signer_id().to_owned(), value)
            })
            .collect::<HashMap<_, _>>();
        let mut new_records = Vec::<&MajikSignatureRecordV2>::new();
        for record in response_envelope.signatures() {
            if let Some(previous) = existing.get(record.signer_id()) {
                let current = serde_json::to_value(record.to_json()).map_err(|error| {
                    Self::json_error("Unable to compare recipient signature records", error)
                })?;
                if &current != previous {
                    return Err(MajikLicenseAuthorizationError::new(
                        "Recipient response attempts to replace an existing issuer or acceptance signature",
                    )
                    .into());
                }
            } else {
                new_records.push(record);
            }
        }
        if response_envelope.signatures().len() != existing.len() + 1 || new_records.len() != 1 {
            return Err(MajikLicensePolicyError::new(
                "A recipient response must contribute exactly one new eligible acceptance signature",
            )
            .into());
        }
        let new_record = new_records[0];
        if new_record.signer_id() == current_pending.payload().issuer.signer_id {
            return Err(MajikLicensePolicyError::new(
                "A recipient response cannot replace or add an issuer record",
            )
            .into());
        }
        let subject = current_pending
            .payload()
            .subjects
            .iter()
            .find(|subject| {
                subject.acceptance_key_binding_fingerprint.as_deref()
                    == Some(new_record.signer_id())
            })
            .ok_or_else(|| {
                MajikLicensePolicyError::new(
                    "New recipient signature is not from an issuer-designated subject key",
                )
            })?;
        if current_accepted.contains(&subject.subject_id)
            || !response_accepted.contains(&subject.subject_id)
        {
            return Err(MajikLicensePolicyError::new(
                "New recipient acceptance must belong to a distinct, previously unaccepted subject",
            )
            .into());
        }
        let merged = current_envelope
            .with_signature(new_record)
            .map_err(|error| {
                MajikLicenseCryptoError::new(format!(
                    "Unable to merge recipient acceptance signature: {error}"
                ))
            })?;
        let mut document = serde_json::to_value(current_pending.to_json())
            .map_err(|error| Self::json_error("Unable to snapshot pending license", error))?;
        document["proofs"]["signatureEnvelope"] =
            serde_json::to_value(Self::envelope_data(&merged)?)
                .map_err(|error| Self::json_error("Unable to serialize merged envelope", error))?;
        self.factory.from_json(&document).map_err(Into::into)
    }

    fn finalize(&self, pending: &MajikLicense) -> LifecycleResult<MajikLicense> {
        if pending.is_finalized() {
            return Err(MajikLicenseAuthorizationError::new("License is already finalized").into());
        }
        let envelope = Self::parse_envelope(&pending.document().proofs.signature_envelope)?;
        self.finalize_pending(pending, &envelope)
    }
}

/// Small user-facing issuer facade around a concrete lifecycle port.
#[derive(Clone)]
pub struct MajikLicenseIssuer {
    port: Arc<dyn MajikLicenseIssuerPort>,
}

impl MajikLicenseIssuer {
    pub fn new(port: Arc<dyn MajikLicenseIssuerPort>) -> Self {
        Self { port }
    }

    pub fn issue(
        &self,
        draft: &MajikLicenseDraft,
        options: &IssueOptions,
    ) -> LifecycleResult<MajikLicense> {
        self.port.issue(draft, options)
    }

    pub fn create_subject_enrollment_challenge(
        &self,
        draft: &MajikLicenseDraft,
        options: &CreateSubjectEnrollmentChallengeOptions,
    ) -> LifecycleResult<SubjectEnrollmentChallengeV1> {
        self.port
            .create_subject_enrollment_challenge(draft, options)
    }

    pub fn issue_with_generated_recipient_key(
        &self,
        draft: &MajikLicenseDraft,
        options: &IssueWithGeneratedRecipientKeyOptions<'_>,
    ) -> LifecycleResult<GeneratedRecipientKeyIssueResult> {
        self.port.issue_with_generated_recipient_key(draft, options)
    }

    pub fn collect_acceptance(
        &self,
        current_pending: &MajikLicense,
        recipient_response: &MajikLicense,
    ) -> LifecycleResult<MajikLicense> {
        self.port
            .collect_acceptance(current_pending, recipient_response)
    }

    pub fn finalize(&self, pending: &MajikLicense) -> LifecycleResult<MajikLicense> {
        self.port.finalize(pending)
    }
}
