//! Concrete recipient-side MJKLIC V1 acceptance service.

use super::types::{MajikLicenseRecipientPort, RecipientAcceptOptions};
use crate::adapters::majik_key::MajikKeyProvider;
use crate::adapters::majik_signature::{
    to_cbor_value, to_majik_signature_envelope_v2_data, ExternalCborValue, MajikSignatureAdapter,
    MajikSignatureSignRequest, MajikSignatureVerifyRequest, ResolveSignatureAlgorithmsRequest,
};
use crate::core::cbor::{DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS};
use crate::core::errors::{
    MajikLicenseAuthorizationError, MajikLicenseInputError, MajikLicensePolicyError,
    MajikLicenseTrustError, MajikLicenseValidityError,
};
use crate::core::model::MajikLicense;
use crate::core::types::acceptance::RecipientAcceptancePolicy;
use crate::core::types::issuer::{IssuerTrustProvider, TrustedIssuerKey, TrustedIssuerKeyStatus};
use crate::core::types::key::{PublicKeyEncoding, SignerDescriptor, SubjectKeyBinding};
use crate::core::types::payload::LicensePayloadV1;
use crate::core::types::proofs::{
    LicenseDigest, MajikSignatureEnvelopeV2Data, RecipientAcceptanceStatementV1,
};
use crate::core::validation::guards::require_canonical_timestamp;
use crate::factory::MajikLicenseFactory;
use crate::issuer::{LifecycleResult, MajikLicenseLifecycleError};
use crate::protocol::v1::canonical::{
    DeterministicCborV1PayloadCanonicalizer, MJKLIC_V1_ACCEPTANCE_DOMAIN,
    MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jiff::Timestamp;
use majik_signature::core::hash::{HashAlgorithmId, MajikHash};
use majik_signature::protocol::v2::types::MultiSigEnvelopeV2JSON;
use majik_signature::{EnvelopeAlgorithmRuleV2, EnvelopeSignerRuleV2, MajikSignatureEnvelopeV2};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Recipient lifecycle dependencies. Issuer trust is always resolved outside
/// the untrusted license document.
pub struct MajikLicenseRecipientV1ServiceOptions {
    pub factory: MajikLicenseFactory,
    pub cbor: Arc<dyn DeterministicCborCodec>,
    pub signature_adapter: Arc<dyn MajikSignatureAdapter>,
    pub issuer_trust_provider: Arc<dyn IssuerTrustProvider>,
    pub allow_experimental: bool,
}

/// Recipient-side service that independently verifies issuer trust and all
/// prior acceptance signatures before appending one local acceptance.
pub struct MajikLicenseRecipientV1Service {
    factory: MajikLicenseFactory,
    cbor: Arc<dyn DeterministicCborCodec>,
    signature: Arc<dyn MajikSignatureAdapter>,
    issuer_trust: Arc<dyn IssuerTrustProvider>,
    canonicalizer: DeterministicCborV1PayloadCanonicalizer,
    allow_experimental: bool,
}

struct VerifiedPendingEnvelope {
    algorithm_ids: Vec<String>,
    signer_allowlist: Vec<SignerDescriptor>,
    signer_descriptors_by_subject: HashMap<String, SignerDescriptor>,
    accepted_subject_ids: HashSet<String>,
}

impl MajikLicenseRecipientV1Service {
    pub fn new(options: MajikLicenseRecipientV1ServiceOptions) -> LifecycleResult<Self> {
        Ok(Self {
            canonicalizer: DeterministicCborV1PayloadCanonicalizer::new(options.cbor.clone()),
            factory: options.factory,
            cbor: options.cbor,
            signature: options.signature_adapter,
            issuer_trust: options.issuer_trust_provider,
            allow_experimental: options.allow_experimental,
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
                                "CBOR integer exceeds the supported signed range",
                            )
                        },
                    )?))
                } else {
                    Err(MajikLicenseInputError::new(
                        "Recipient acceptance statements permit safe integers only",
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

    fn encode_statement(
        &self,
        statement: &RecipientAcceptanceStatementV1,
    ) -> LifecycleResult<Vec<u8>> {
        let value = serde_json::to_value(statement).map_err(|error| {
            MajikLicenseInputError::new(format!(
                "Unable to serialize recipient acceptance statement: {error}"
            ))
        })?;
        let external = Self::json_to_external(&value)?;
        let cbor = to_cbor_value(&external, self.factory.limits())?;
        self.cbor
            .encode(&cbor, MJKLIC_V1_CBOR_OPTIONS)
            .map_err(Into::into)
    }

    fn payload_bytes(&self, payload: &LicensePayloadV1) -> LifecycleResult<Vec<u8>> {
        let value = serde_json::to_value(payload).map_err(|error| {
            MajikLicenseInputError::new(format!(
                "Unable to serialize issuer-signed payload: {error}"
            ))
        })?;
        self.canonicalizer
            .encode(&value, self.factory.limits())
            .map_err(Into::into)
    }

    fn parse_envelope(
        data: &MajikSignatureEnvelopeV2Data,
    ) -> LifecycleResult<MajikSignatureEnvelopeV2> {
        let value = serde_json::to_value(data).map_err(|error| {
            MajikLicenseInputError::new(format!(
                "Unable to snapshot Majik Signature V2 envelope: {error}"
            ))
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
    ) -> LifecycleResult<MajikSignatureEnvelopeV2Data> {
        let value = serde_json::to_value(envelope.to_json()).map_err(|error| {
            MajikLicenseInputError::new(format!(
                "Majik Signature V2 returned an invalid envelope value: {error}"
            ))
        })?;
        to_majik_signature_envelope_v2_data(&value).map_err(Into::into)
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
                "Subject acceptance-key binding must contain exactly the issuer-selected algorithm set",
            )
            .into());
        }
        let mut keys = binding.keys.clone();
        let mut seen = HashSet::with_capacity(keys.len());
        for key in &keys {
            if key.key_id != key.algorithm_id
                || !algorithms
                    .iter()
                    .any(|algorithm| algorithm == &key.algorithm_id)
                || !seen.insert(key.algorithm_id.as_str())
                || key.encoding != PublicKeyEncoding::Base64Url
            {
                return Err(MajikLicensePolicyError::new(
                    "Subject acceptance-key binding contains a duplicate, unsupported, or non-canonical key descriptor",
                )
                .into());
            }
            let bytes = URL_SAFE_NO_PAD
                .decode(key.public_key.as_bytes())
                .map_err(|error| {
                    MajikLicenseInputError::new(format!(
                        "Subject public key for {} is invalid Base64url: {error}",
                        key.algorithm_id
                    ))
                })?;
            if URL_SAFE_NO_PAD.encode(&bytes) != key.public_key {
                return Err(MajikLicenseInputError::new(
                    "Subject public keys must use canonical unpadded Base64url",
                )
                .into());
            }
        }
        keys.sort_by(|left, right| left.algorithm_id.cmp(&right.algorithm_id));
        let mut expected = algorithms.to_vec();
        expected.sort();
        let actual = keys
            .iter()
            .map(|key| key.algorithm_id.clone())
            .collect::<Vec<_>>();
        if actual != expected {
            return Err(MajikLicensePolicyError::new(
                "Subject acceptance-key binding must contain the complete exact algorithm set",
            )
            .into());
        }
        Ok(SignerDescriptor {
            signer_id: binding.fingerprint.clone(),
            keys,
        })
    }

    fn signer_descriptor_from_trusted_key(
        trusted: &TrustedIssuerKey,
        algorithms: &[String],
    ) -> LifecycleResult<SignerDescriptor> {
        let mut selected = Vec::with_capacity(algorithms.len());
        for algorithm in algorithms {
            let matches = trusted
                .keys
                .iter()
                .filter(|key| key.algorithm_id == *algorithm)
                .collect::<Vec<_>>();
            if matches.len() != 1 {
                return Err(MajikLicenseTrustError::new(format!(
                    "Trusted issuer key must contain exactly one public key for {algorithm}"
                ))
                .into());
            }
            selected.push(matches[0].clone());
        }
        let binding = SubjectKeyBinding {
            fingerprint: trusted.signer_id.clone(),
            keys: selected,
            enrolled_at: None,
            enrollment_proof_id: None,
        };
        Self::signer_descriptor_from_binding(&binding, algorithms)
    }

    fn signer_allowlist(
        payload: &LicensePayloadV1,
        issuer: SignerDescriptor,
        algorithms: &[String],
    ) -> LifecycleResult<(Vec<SignerDescriptor>, HashMap<String, SignerDescriptor>)> {
        let mut descriptors = vec![issuer.clone()];
        let mut by_subject = HashMap::with_capacity(payload.subjects.len());
        let mut signer_ids = HashSet::with_capacity(payload.subjects.len() + 1);
        signer_ids.insert(issuer.signer_id.clone());
        if matches!(payload.acceptance_policy, RecipientAcceptancePolicy::None) {
            return Err(MajikLicenseAuthorizationError::new(
                "This license does not request recipient acceptance",
            )
            .into());
        }
        for subject in &payload.subjects {
            let fingerprint = subject.acceptance_key_binding_fingerprint.as_deref().ok_or_else(|| {
                MajikLicensePolicyError::new(
                    "Every subject under an acceptance-enabled license must have a designated acceptance key",
                )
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
                    "A designated subject acceptance-key binding is missing or ambiguous",
                )
                .into());
            }
            let descriptor = Self::signer_descriptor_from_binding(matches[0], algorithms)?;
            if !signer_ids.insert(descriptor.signer_id.clone()) {
                return Err(MajikLicensePolicyError::new(
                    "Issuer and recipient acceptance signer fingerprints must be unique",
                )
                .into());
            }
            by_subject.insert(subject.subject_id.clone(), descriptor.clone());
            descriptors.push(descriptor);
        }
        descriptors.sort_by(|left, right| left.signer_id.cmp(&right.signer_id));
        Ok((descriptors, by_subject))
    }

    fn assert_envelope_policy(
        envelope: &MajikSignatureEnvelopeV2,
        issuer_signer_id: &str,
        signer_allowlist: &[SignerDescriptor],
    ) -> LifecycleResult<()> {
        if envelope.is_sealed() || !envelope.verify_policy_integrity().valid {
            return Err(MajikLicenseAuthorizationError::new(
                "Recipient acceptance requires an unsealed V2 envelope with a valid policy commitment",
            )
            .into());
        }
        let policy = envelope.policy().ok_or_else(|| {
            MajikLicensePolicyError::new(
                "Pending V2 envelope is missing its issuer-authenticated policy",
            )
        })?;
        if policy.version != 1
            || policy.issuer_signer_id != issuer_signer_id
            || !matches!(policy.algorithms, EnvelopeAlgorithmRuleV2::Issuer)
        {
            return Err(MajikLicenseTrustError::new(
                "Pending V2 envelope policy does not identify the independently trusted issuer",
            )
            .into());
        }
        let EnvelopeSignerRuleV2::Allowlist { allowed_signers } = &policy.signers else {
            return Err(MajikLicensePolicyError::new(
                "MJKLIC V1 pending envelope must use an explicit signer allowlist",
            )
            .into());
        };
        let mut expected = signer_allowlist
            .iter()
            .map(|signer| signer.signer_id.clone())
            .collect::<Vec<_>>();
        expected.sort();
        let mut actual = allowed_signers
            .iter()
            .map(|signer| signer.signer_id.clone())
            .collect::<Vec<_>>();
        actual.sort();
        if actual != expected {
            return Err(MajikLicensePolicyError::new(
                "V2 signer allowlist must contain exactly the independently trusted issuer and issuer-designated recipient keys",
            )
            .into());
        }
        Ok(())
    }

    fn verify_pending_envelope(
        &self,
        payload: &LicensePayloadV1,
        envelope: &MajikSignatureEnvelopeV2,
        now: &str,
    ) -> LifecycleResult<VerifiedPendingEnvelope> {
        if envelope.is_sealed() {
            return Err(MajikLicenseAuthorizationError::new(
                "Recipient acceptance requires an unsealed pending envelope",
            )
            .into());
        }
        if !envelope.verify_policy_integrity().valid {
            return Err(MajikLicenseAuthorizationError::new(
                "V2 envelope policy integrity check failed",
            )
            .into());
        }

        let trusted = self
            .issuer_trust
            .resolve(&payload.issuer.issuer_id, &payload.issuer.key_id)
            .map_err(|_| {
                MajikLicenseTrustError::new(
                    "The configured issuer trust provider could not resolve the requested key",
                )
            })?
            .ok_or_else(|| {
                MajikLicenseTrustError::new(
                    "The license issuer key is not present in the configured trust store",
                )
            })?;
        if trusted.issuer_id != payload.issuer.issuer_id
            || trusted.key_id != payload.issuer.key_id
            || trusted.signer_id != payload.issuer.signer_id
        {
            return Err(MajikLicenseTrustError::new(
                "Issuer descriptor in the license does not match the independently trusted key",
            )
            .into());
        }
        if trusted.status != TrustedIssuerKeyStatus::Active {
            return Err(MajikLicenseTrustError::new(
                "Recipient acceptance requires an active issuer trust key; retired and revoked keys are not eligible",
            )
            .into());
        }
        let now_timestamp = Self::validate_timestamp(now, "recipient.now")?;
        if let Some(not_before) = trusted.not_before.as_deref() {
            let trust_start = Self::validate_timestamp(not_before, "trustedIssuer.notBefore")?;
            let issued_at =
                Self::validate_timestamp(&payload.validity.issued_at, "payload.validity.issuedAt")?;
            if now_timestamp < trust_start || issued_at < trust_start {
                return Err(MajikLicenseTrustError::new(
                    "Trusted issuer key is not valid for this license issuance time",
                )
                .into());
            }
        }
        if let Some(expires_at) = trusted.expires_at.as_deref() {
            let trust_end = Self::validate_timestamp(expires_at, "trustedIssuer.expiresAt")?;
            let issued_at =
                Self::validate_timestamp(&payload.validity.issued_at, "payload.validity.issuedAt")?;
            if now_timestamp >= trust_end || issued_at >= trust_end {
                return Err(MajikLicenseTrustError::new(
                    "Trusted issuer key has expired or was not valid at issuance time",
                )
                .into());
            }
        }

        let issuer_descriptor = Self::signer_descriptor_from_trusted_key(
            &trusted,
            &envelope
                .signatures()
                .iter()
                .find(|record| record.signer_id() == trusted.signer_id)
                .ok_or_else(|| {
                    MajikLicenseAuthorizationError::new(
                        "Pending envelope must contain exactly one issuer signature",
                    )
                })?
                .algorithms(),
        )?;
        let issuer_records = envelope
            .signatures()
            .iter()
            .filter(|record| record.signer_id() == trusted.signer_id)
            .count();
        if issuer_records != 1 {
            return Err(MajikLicenseAuthorizationError::new(
                "Pending envelope must contain exactly one mandatory issuer signature",
            )
            .into());
        }
        let issuer_record = envelope
            .signatures()
            .iter()
            .find(|record| record.signer_id() == trusted.signer_id)
            .expect("issuer record count was checked");
        let algorithms = issuer_record.algorithms();
        let resolved = self
            .signature
            .resolve_algorithms(ResolveSignatureAlgorithmsRequest {
                requested: Some(algorithms.clone()),
                allow_experimental: self.allow_experimental,
            })?;
        if algorithms.is_empty()
            || !Self::same_algorithm_set(&algorithms, &resolved.algorithm_ids)
            || issuer_record.valid_until() != payload.validity.expires_at.as_deref()
        {
            return Err(MajikLicensePolicyError::new(
                "Issuer algorithm set is empty, unsupported, non-canonical, or has a different expiry",
            )
            .into());
        }
        let algorithms = resolved.algorithm_ids;
        let (signer_allowlist, signer_descriptors_by_subject) =
            Self::signer_allowlist(payload, issuer_descriptor.clone(), &algorithms)?;
        Self::assert_envelope_policy(envelope, &trusted.signer_id, &signer_allowlist)?;

        let canonical_payload = self.payload_bytes(payload)?;
        if !self.signature.verify(&MajikSignatureVerifyRequest {
            envelope: Self::envelope_data(envelope)?,
            payload: canonical_payload.clone(),
            domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN.to_owned(),
            required_algorithms: algorithms.clone(),
            expected_signer: issuer_descriptor,
            allow_experimental: self.allow_experimental,
            expected_timestamp: Some(payload.validity.issued_at.clone()),
            now: Some(now.to_owned()),
        }) {
            return Err(MajikLicenseAuthorizationError::new(
                "Issuer license-payload signature verification failed",
            )
            .into());
        }

        let mut signer_subjects = HashMap::with_capacity(signer_descriptors_by_subject.len());
        for (subject_id, descriptor) in &signer_descriptors_by_subject {
            signer_subjects.insert(descriptor.signer_id.clone(), subject_id.clone());
        }
        let mut accepted_subject_ids = HashSet::new();
        for record in envelope.signatures() {
            if record.signer_id() == trusted.signer_id {
                continue;
            }
            let subject_id = signer_subjects.get(record.signer_id()).ok_or_else(|| {
                MajikLicensePolicyError::new(
                    "Envelope contains an unexpected recipient acceptance signer",
                )
            })?;
            if !accepted_subject_ids.insert(subject_id.clone()) {
                return Err(MajikLicensePolicyError::new(
                    "Envelope contains a duplicate recipient acceptance signer",
                )
                .into());
            }
            let descriptor = signer_descriptors_by_subject
                .get(subject_id)
                .ok_or_else(|| {
                    MajikLicensePolicyError::new(
                        "Recipient acceptance signer descriptor is missing",
                    )
                })?;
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
            if accepted_timestamp > Self::validate_timestamp(now, "recipient.now")?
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
                    "Existing recipient acceptance timestamp is outside the license acceptance window",
                )
                .into());
            }
            if record.valid_until() != payload.validity.expires_at.as_deref()
                || !Self::same_algorithm_set(&record.algorithms(), &algorithms)
            {
                return Err(MajikLicensePolicyError::new(
                    "Recipient acceptance record does not match issuer algorithm and expiry policy",
                )
                .into());
            }
            let subject = payload
                .subjects
                .iter()
                .find(|item| item.subject_id == *subject_id)
                .ok_or_else(|| {
                    MajikLicensePolicyError::new(
                        "Recipient acceptance record subject is not present in the payload",
                    )
                })?;
            let fingerprint = subject
                .acceptance_key_binding_fingerprint
                .as_deref()
                .ok_or_else(|| {
                    MajikLicensePolicyError::new(
                        "Recipient acceptance subject has no designated acceptance key",
                    )
                })?;
            let statement = RecipientAcceptanceStatementV1 {
                protocol_version: 1,
                payload_schema_version: 1,
                container_version: 1,
                purpose: "accept-license".to_owned(),
                license_id: payload.license_id.clone(),
                issuer_id: payload.issuer.issuer_id.clone(),
                issuer_key_id: payload.issuer.key_id.clone(),
                payload_digest: Self::digest(&canonical_payload),
                audience: payload.audience.clone(),
                subject_id: subject_id.clone(),
                subject_key_fingerprint: fingerprint.to_owned(),
                required_algorithms: algorithms.clone(),
                accepted_at: accepted_at.to_owned(),
            };
            let statement_bytes = self.encode_statement(&statement)?;
            if !self.signature.verify(&MajikSignatureVerifyRequest {
                envelope: Self::envelope_data(envelope)?,
                payload: statement_bytes,
                domain: MJKLIC_V1_ACCEPTANCE_DOMAIN.to_owned(),
                required_algorithms: algorithms.clone(),
                expected_signer: descriptor.clone(),
                allow_experimental: self.allow_experimental,
                expected_timestamp: Some(accepted_at.to_owned()),
                now: Some(now.to_owned()),
            }) {
                return Err(MajikLicenseAuthorizationError::new(format!(
                    "Recipient acceptance signature verification failed for subject {subject_id}"
                ))
                .into());
            }
        }
        if envelope.signatures().len() != accepted_subject_ids.len() + 1 {
            return Err(MajikLicensePolicyError::new(
                "Pending envelope contains an unexpected number of signer records",
            )
            .into());
        }
        Ok(VerifiedPendingEnvelope {
            algorithm_ids: algorithms,
            signer_allowlist,
            signer_descriptors_by_subject,
            accepted_subject_ids,
        })
    }

    fn same_algorithm_set(left: &[String], right: &[String]) -> bool {
        let mut left = left.to_vec();
        let mut right = right.to_vec();
        left.sort();
        right.sort();
        left == right
    }

    fn currently_acceptable(payload: &LicensePayloadV1, now: &str) -> LifecycleResult<()> {
        let now = Self::validate_timestamp(now, "recipient.now")?;
        let issued =
            Self::validate_timestamp(&payload.validity.issued_at, "payload.validity.issuedAt")?;
        let not_before = payload
            .validity
            .not_before
            .as_deref()
            .unwrap_or(&payload.validity.issued_at);
        let not_before = Self::validate_timestamp(not_before, "payload.validity.notBefore")?;
        if now < issued || now < not_before {
            return Err(MajikLicenseValidityError::new(
                "License is not yet within its acceptance validity window",
            )
            .into());
        }
        if let Some(expires_at) = payload.validity.expires_at.as_deref() {
            if now >= Self::validate_timestamp(expires_at, "payload.validity.expiresAt")? {
                return Err(MajikLicenseValidityError::new(
                    "An expired license cannot receive recipient acceptance",
                )
                .into());
            }
        }
        Ok(())
    }

    fn update_envelope(
        &self,
        pending: &MajikLicense,
        envelope: &MajikSignatureEnvelopeV2Data,
    ) -> LifecycleResult<MajikLicense> {
        let mut document = serde_json::to_value(pending.to_json()).map_err(|error| {
            MajikLicenseInputError::new(format!("Unable to snapshot pending license: {error}"))
        })?;
        document["proofs"]["signatureEnvelope"] =
            serde_json::to_value(envelope).map_err(|error| {
                MajikLicenseInputError::new(format!(
                    "Unable to serialize updated envelope: {error}"
                ))
            })?;
        self.factory.from_json(&document).map_err(Into::into)
    }
}

impl MajikLicenseRecipientPort for MajikLicenseRecipientV1Service {
    fn accept(
        &self,
        pending: &MajikLicense,
        options: &RecipientAcceptOptions,
        key_provider: &dyn MajikKeyProvider,
    ) -> LifecycleResult<MajikLicense> {
        if pending.is_finalized() {
            return Err(MajikLicenseAuthorizationError::new(
                "A finalized license cannot accept additional signatures",
            )
            .into());
        }
        if matches!(
            pending.payload().acceptance_policy,
            RecipientAcceptancePolicy::None
        ) {
            return Err(MajikLicenseAuthorizationError::new(
                "This license does not request recipient acceptance",
            )
            .into());
        }
        if options.subject_id.trim().is_empty()
            || options.subject_id.len() > 256
            || options.audience.trim().is_empty()
            || options.audience.len() > 128
        {
            return Err(MajikLicenseInputError::new(
                "Recipient acceptance requires bounded subjectId and audience values",
            )
            .into());
        }
        if !pending
            .payload()
            .audience
            .iter()
            .any(|audience| audience == &options.audience)
        {
            return Err(MajikLicenseAuthorizationError::new(
                "The license is not issued for the requested application audience",
            )
            .into());
        }
        let now = Self::now();
        Self::currently_acceptable(pending.payload(), &now)?;
        let envelope = Self::parse_envelope(&pending.document().proofs.signature_envelope)?;
        let verified = self.verify_pending_envelope(pending.payload(), &envelope, &now)?;

        let subject = pending
            .payload()
            .subjects
            .iter()
            .find(|subject| subject.subject_id == options.subject_id)
            .ok_or_else(|| {
                MajikLicenseAuthorizationError::new(
                    "Requested subject is not designated to accept this license",
                )
            })?;
        let fingerprint = subject
            .acceptance_key_binding_fingerprint
            .as_deref()
            .ok_or_else(|| {
                MajikLicenseAuthorizationError::new(
                    "Requested subject has no designated acceptance key",
                )
            })?;
        if verified.accepted_subject_ids.contains(&options.subject_id) {
            return Err(MajikLicenseAuthorizationError::new(
                "This subject has already accepted the pending license",
            )
            .into());
        }
        let issuer_bound_descriptor = verified
            .signer_descriptors_by_subject
            .get(&options.subject_id)
            .ok_or_else(|| {
                MajikLicensePolicyError::new(
                    "Issuer-signed payload does not contain a valid acceptance-key binding",
                )
            })?
            .clone();

        let local_bindings = key_provider
            .get_subject_key_bindings(&options.subject_id)
            .map_err(|_| {
                MajikLicenseAuthorizationError::new(
                    "The local key provider could not resolve the requested subject key binding",
                )
            })?;
        let matching = local_bindings
            .iter()
            .filter(|binding| binding.fingerprint == fingerprint)
            .collect::<Vec<_>>();
        if matching.len() != 1 {
            return Err(MajikLicenseAuthorizationError::new(
                "Local key provider must resolve exactly one key matching the issuer-designated acceptance fingerprint",
            )
            .into());
        }
        let local_descriptor =
            Self::signer_descriptor_from_binding(matching[0], &verified.algorithm_ids)?;
        if local_descriptor != issuer_bound_descriptor {
            return Err(MajikLicenseAuthorizationError::new(
                "Local public-key binding does not match the issuer-designated acceptance key",
            )
            .into());
        }

        let accepted_at = options.accepted_at.as_deref().unwrap_or(&now);
        let accepted = Self::validate_timestamp(accepted_at, "acceptedAt")?;
        let now_timestamp = Self::validate_timestamp(&now, "recipient.now")?;
        let issued = Self::validate_timestamp(
            &pending.payload().validity.issued_at,
            "payload.validity.issuedAt",
        )?;
        let not_before = pending
            .payload()
            .validity
            .not_before
            .as_deref()
            .unwrap_or(&pending.payload().validity.issued_at);
        let acceptance_start = Self::validate_timestamp(not_before, "payload.validity.notBefore")?;
        let acceptance_start = std::cmp::max(issued, acceptance_start);
        if accepted > now_timestamp {
            return Err(MajikLicenseValidityError::new(
                "Recipient acceptance timestamp must not be in the future",
            )
            .into());
        }
        if accepted < acceptance_start {
            return Err(MajikLicenseValidityError::new(
                "Recipient acceptance timestamp precedes license issuance or validity window",
            )
            .into());
        }
        if let Some(expires_at) = pending.payload().validity.expires_at.as_deref() {
            if accepted >= Self::validate_timestamp(expires_at, "payload.validity.expiresAt")? {
                return Err(MajikLicenseValidityError::new(
                    "Recipient acceptance timestamp is at or after license expiry",
                )
                .into());
            }
        }

        let canonical_payload = self.payload_bytes(pending.payload())?;
        let statement = RecipientAcceptanceStatementV1 {
            protocol_version: 1,
            payload_schema_version: 1,
            container_version: 1,
            purpose: "accept-license".to_owned(),
            license_id: pending.payload().license_id.clone(),
            issuer_id: pending.payload().issuer.issuer_id.clone(),
            issuer_key_id: pending.payload().issuer.key_id.clone(),
            payload_digest: Self::digest(&canonical_payload),
            audience: pending.payload().audience.clone(),
            subject_id: options.subject_id.clone(),
            subject_key_fingerprint: fingerprint.to_owned(),
            required_algorithms: verified.algorithm_ids.clone(),
            accepted_at: accepted_at.to_owned(),
        };
        let statement_bytes = self.encode_statement(&statement)?;
        let appended_data = self.signature.append_signature(
            &Self::envelope_data(&envelope)?,
            &MajikSignatureSignRequest {
                payload: statement_bytes.clone(),
                domain: MJKLIC_V1_ACCEPTANCE_DOMAIN.to_owned(),
                required_algorithms: verified.algorithm_ids.clone(),
                signer_allowlist: verified.signer_allowlist.clone(),
                timestamp: Some(accepted_at.to_owned()),
                valid_until: pending.payload().validity.expires_at.clone(),
                allow_experimental: self.allow_experimental,
            },
        )?;
        let appended = Self::parse_envelope(&appended_data)?;
        if appended.is_sealed() || !appended.verify_policy_integrity().valid {
            return Err(MajikLicenseAuthorizationError::new(
                "Local signing adapter returned an invalid or sealed acceptance envelope",
            )
            .into());
        }

        let existing = envelope
            .signatures()
            .iter()
            .map(|record| {
                (
                    record.signer_id().to_owned(),
                    serde_json::to_value(record.to_json()).unwrap_or(Value::Null),
                )
            })
            .collect::<HashMap<_, _>>();
        for (signer_id, previous) in &existing {
            let returned = appended
                .signatures()
                .iter()
                .find(|record| record.signer_id() == signer_id)
                .ok_or_else(|| {
                    MajikLicenseAuthorizationError::new(
                        "Local signing adapter removed an existing envelope signature",
                    )
                })?;
            let returned_value = serde_json::to_value(returned.to_json()).map_err(|error| {
                MajikLicenseInputError::new(format!(
                    "Unable to compare existing envelope signature: {error}"
                ))
            })?;
            if &returned_value != previous {
                return Err(MajikLicenseAuthorizationError::new(
                    "Local signing adapter changed an existing envelope signature",
                )
                .into());
            }
        }
        let added = appended
            .signatures()
            .iter()
            .filter(|record| !existing.contains_key(record.signer_id()))
            .collect::<Vec<_>>();
        if added.len() != 1 {
            return Err(MajikLicenseAuthorizationError::new(
                "Local signing adapter must append exactly one new acceptance record",
            )
            .into());
        }
        let new_record = added[0];
        if new_record.signer_id() != fingerprint
            || new_record.timestamp() != accepted_at
            || new_record.valid_until() != pending.payload().validity.expires_at.as_deref()
            || !Self::same_algorithm_set(&new_record.algorithms(), &verified.algorithm_ids)
        {
            return Err(MajikLicenseAuthorizationError::new(
                "Local signing adapter appended an acceptance record with incorrect identity, timestamp, expiry, or algorithms",
            )
            .into());
        }
        if !self.signature.verify(&MajikSignatureVerifyRequest {
            envelope: Self::envelope_data(&appended)?,
            payload: statement_bytes,
            domain: MJKLIC_V1_ACCEPTANCE_DOMAIN.to_owned(),
            required_algorithms: verified.algorithm_ids,
            expected_signer: local_descriptor,
            allow_experimental: self.allow_experimental,
            expected_timestamp: Some(accepted_at.to_owned()),
            now: Some(now),
        }) {
            return Err(MajikLicenseAuthorizationError::new(
                "Recipient acceptance signature returned by the adapter failed verification",
            )
            .into());
        }
        self.update_envelope(pending, &Self::envelope_data(&appended)?)
    }
}

/// User-facing recipient facade around a recipient lifecycle port.
#[derive(Clone)]
pub struct MajikLicenseRecipient {
    port: Arc<dyn MajikLicenseRecipientPort>,
}

impl MajikLicenseRecipient {
    pub fn new(port: Arc<dyn MajikLicenseRecipientPort>) -> Self {
        Self { port }
    }

    pub fn accept(
        &self,
        pending: &MajikLicense,
        options: &RecipientAcceptOptions,
        key_provider: &dyn MajikKeyProvider,
    ) -> LifecycleResult<MajikLicense> {
        self.port.accept(pending, options, key_provider)
    }
}
