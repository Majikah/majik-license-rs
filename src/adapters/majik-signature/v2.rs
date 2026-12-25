//! First-party Majik Signature V2 adapter.
//!
//! The adapter owns policy and purpose boundaries; all signature primitives,
//! record commitments, envelope-policy commitments, and seal hashes are delegated
//! to the installed Majik Signature crate.

use crate::adapters::algorithms::resolve_signature_algorithms;
use crate::adapters::majik_key::SharedMajikKey;
use crate::adapters::majik_signature::sdk_data::{
    to_majik_signature_envelope_v2_data, to_majik_signature_record_json_object,
};
use crate::adapters::majik_signature::types::*;
use crate::adapters::{crypto_cause, input_cause, MajikLicenseAdapterError};
use crate::core::cbor::{CborV1Codec, DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS};
use crate::core::errors::{
    MajikLicenseConfigurationError, MajikLicenseCryptoError, MajikLicenseInputError,
    MajikLicensePolicyError,
};
use crate::core::types::{
    common::JsonObject,
    proofs::{MajikLicenseFinalizationStatementV1, MajikSignatureEnvelopeV2Data},
};
use crate::protocol::v1::canonical::MJKLIC_V1_FINALIZATION_DOMAIN;
use crate::protocol::v1::wire::MajikLicenseV1WireMapper;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use jiff::Timestamp;
use majik_key::{KeyId, MajikKey};
use majik_signature::protocol::v2::types::MultiSigEnvelopeV2JSON;
use majik_signature::{
    EnvelopeAlgorithmRuleV2, EnvelopePolicyDataV2, EnvelopePolicyOptionsV2, EnvelopeSignerRuleV2,
    ExpectedSignerV2, MajikSignatureEnvelopeV2, MajikSignatureRecordV2, MajikSignatureV2JSON,
    SignOptionsV2, SignerKeyEntry,
};
use serde_json::Value;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Majik Signature V2 adapter. A missing key configures verification-only mode.
pub struct MajikSignatureV2Adapter {
    signing_key: Option<SharedMajikKey>,
    cbor: Arc<dyn DeterministicCborCodec>,
}

impl MajikSignatureV2Adapter {
    /// Construct the adapter with an injected deterministic-CBOR codec.
    pub fn new(cbor: Arc<dyn DeterministicCborCodec>) -> Self {
        Self {
            signing_key: None,
            cbor,
        }
    }

    /// Construct an adapter that can sign with the supplied local MajikKey handle.
    pub fn with_signing_key(
        signing_key: SharedMajikKey,
        cbor: Arc<dyn DeterministicCborCodec>,
    ) -> Self {
        Self {
            signing_key: Some(signing_key),
            cbor,
        }
    }

    /// Construct a verification-only adapter using the required V1 CBOR codec.
    pub fn verification_only() -> Self {
        Self::new(Arc::new(CborV1Codec::new()))
    }

    /// Construct a signing adapter using the required V1 CBOR codec.
    pub fn signing(signing_key: SharedMajikKey) -> Self {
        Self::with_signing_key(signing_key, Arc::new(CborV1Codec::new()))
    }

    fn require_signing_key(&self) -> Result<SharedMajikKey, MajikLicenseAdapterError> {
        self.signing_key.clone().ok_or_else(|| {
            MajikLicenseConfigurationError::new(
                "This MajikSignatureV2Adapter is configured for verification only",
            )
            .into()
        })
    }

    fn parse_envelope(
        envelope: &MajikSignatureEnvelopeV2Data,
    ) -> Result<MajikSignatureEnvelopeV2, MajikLicenseAdapterError> {
        let value = serde_json::to_value(envelope).map_err(|error| {
            input_cause(
                "Unable to snapshot the supplied Majik Signature V2 envelope",
                error,
            )
        })?;
        let normalized = to_majik_signature_envelope_v2_data(&value)?;
        let json: MultiSigEnvelopeV2JSON =
            serde_json::from_value(serde_json::to_value(normalized).map_err(|error| {
                input_cause("Unable to normalize the Majik Signature V2 envelope", error)
            })?)
            .map_err(|error| input_cause("Invalid Majik Signature V2 envelope", error))?;
        MajikSignatureEnvelopeV2::from_json(json)
            .map_err(|error| input_cause("Invalid Majik Signature V2 envelope", error))
    }

    fn envelope_data(
        envelope: &MajikSignatureEnvelopeV2,
    ) -> Result<MajikSignatureEnvelopeV2Data, MajikLicenseAdapterError> {
        let value = serde_json::to_value(envelope.to_json()).map_err(|error| {
            crypto_cause(
                "Majik Signature V2 returned an invalid envelope value",
                error,
            )
        })?;
        to_majik_signature_envelope_v2_data(&value)
    }

    fn record_from_json(
        input: &JsonObject,
    ) -> Result<MajikSignatureRecordV2, MajikLicenseAdapterError> {
        let value = Value::Object(input.clone());
        let normalized = to_majik_signature_record_json_object(&value)?;
        let json: MajikSignatureV2JSON = serde_json::from_value(Value::Object(normalized))
            .map_err(|error| input_cause("Invalid Majik Signature V2 record JSON", error))?;
        MajikSignatureRecordV2::from_json(json)
            .map_err(|error| input_cause("Invalid Majik Signature V2 record", error))
    }

    fn record_json(
        record: &MajikSignatureRecordV2,
    ) -> Result<JsonObject, MajikLicenseAdapterError> {
        let value = serde_json::to_value(record.to_json()).map_err(|error| {
            crypto_cause(
                "Majik Signature V2 returned an invalid signature record",
                error,
            )
        })?;
        to_majik_signature_record_json_object(&value)
    }

    fn expected_signers(
        descriptors: &[crate::core::types::key::SignerDescriptor],
        algorithms: &[String],
    ) -> Result<Vec<ExpectedSignerV2>, MajikLicenseAdapterError> {
        if descriptors.is_empty() || descriptors.len() > 256 {
            return Err(MajikLicenseInputError::new(
                "signerAllowlist must contain between 1 and 256 signers",
            )
            .into());
        }

        let mut signers = Vec::with_capacity(descriptors.len());
        let mut signer_ids = std::collections::HashSet::with_capacity(descriptors.len());
        for (index, descriptor) in descriptors.iter().enumerate() {
            if descriptor.signer_id.trim().is_empty() || descriptor.signer_id.chars().count() > 256
            {
                return Err(MajikLicenseInputError::new(format!(
                    "signerAllowlist[{index}].signerId must be a non-empty bounded string"
                ))
                .into());
            }
            if !signer_ids.insert(descriptor.signer_id.as_str()) {
                return Err(MajikLicenseInputError::new(
                    "Signer allowlist contains a duplicate signer ID",
                )
                .into());
            }
            if descriptor.keys.is_empty() || descriptor.keys.len() > 32 {
                return Err(MajikLicenseInputError::new(format!(
                    "signerAllowlist[{index}].keys must contain between 1 and 32 keys"
                ))
                .into());
            }

            let mut keys = Vec::with_capacity(descriptor.keys.len());
            let mut key_ids = std::collections::HashSet::with_capacity(descriptor.keys.len());
            for (key_index, key) in descriptor.keys.iter().enumerate() {
                if key.key_id.is_empty()
                    || key.algorithm_id.is_empty()
                    || key.key_id != key.algorithm_id
                {
                    return Err(MajikLicenseInputError::new(format!(
                        "signerAllowlist[{index}].keys[{key_index}] keyId and algorithmId must match"
                    ))
                    .into());
                }
                if !key_ids.insert(key.algorithm_id.as_str()) {
                    return Err(MajikLicenseInputError::new(format!(
                        "signerAllowlist[{index}].keys contains duplicate algorithms"
                    ))
                    .into());
                }
                if !algorithms
                    .iter()
                    .any(|algorithm| algorithm == &key.algorithm_id)
                {
                    return Err(MajikLicensePolicyError::new(format!(
                        "Signer descriptor algorithm {} is not part of the required set",
                        key.algorithm_id
                    ))
                    .into());
                }
                if key.encoding != crate::core::types::key::PublicKeyEncoding::Base64Url {
                    return Err(MajikLicenseInputError::new(
                        "Signer public-key descriptors must use Base64url encoding",
                    )
                    .into());
                }
                let bytes = URL_SAFE_NO_PAD
                    .decode(key.public_key.as_bytes())
                    .map_err(|error| {
                        input_cause(
                            format!(
                                "signerAllowlist[{index}].keys[{key_index}].publicKey is invalid Base64url"
                            ),
                            error,
                        )
                    })?;
                if URL_SAFE_NO_PAD.encode(&bytes) != key.public_key {
                    return Err(MajikLicenseInputError::new(
                        "Signer public-key descriptors must use canonical unpadded Base64url",
                    )
                    .into());
                }
                let info = majik_signature::SignatureHandlerRegistry::require(&key.algorithm_id)
                    .map_err(|error| {
                        crypto_cause("Requested signer algorithm is not registered", error)
                    })?;
                if bytes.len() != info.public_key_bytes {
                    return Err(MajikLicenseInputError::new(format!(
                        "Public key for {} has an invalid byte length",
                        key.algorithm_id
                    ))
                    .into());
                }
                keys.push(SignerKeyEntry {
                    id: key.algorithm_id.clone(),
                    public_key: STANDARD.encode(bytes),
                });
            }

            let mut actual: Vec<String> = key_ids.iter().map(|id| (*id).to_owned()).collect();
            actual.sort();
            if actual != algorithms {
                return Err(MajikLicensePolicyError::new(format!(
                    "Signer {} does not expose the complete exact issuer-required algorithm set",
                    descriptor.signer_id
                ))
                .into());
            }
            keys.sort_by(|left, right| left.id.cmp(&right.id));
            signers.push(ExpectedSignerV2 {
                signer_id: descriptor.signer_id.clone(),
                keys,
            });
        }
        signers.sort_by(|left, right| left.signer_id.cmp(&right.signer_id));
        Ok(signers)
    }

    fn expected_signer(
        descriptor: &crate::core::types::key::SignerDescriptor,
        algorithms: &[String],
    ) -> Result<ExpectedSignerV2, MajikLicenseAdapterError> {
        let mut signers = Self::expected_signers(std::slice::from_ref(descriptor), algorithms)?;
        signers.pop().ok_or_else(|| {
            MajikLicenseInputError::new("Expected signer descriptor is missing").into()
        })
    }

    fn expected_local_signer(
        key: &MajikKey,
        algorithms: &[String],
    ) -> Result<ExpectedSignerV2, MajikLicenseAdapterError> {
        ExpectedSignerV2::from_majik_key(key, algorithms).map_err(|error| {
            crypto_cause(
                "Unable to read the local issuer public-key descriptor",
                error,
            )
        })
    }

    fn join_domain_and_payload(
        domain: &str,
        payload: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, MajikLicenseAdapterError> {
        if domain.is_empty() || domain.len() > 256 || !domain.ends_with('\0') {
            return Err(MajikLicenseInputError::new(
                "MJKLIC signing domains must be non-empty bounded strings ending with a NUL separator",
            )
            .into());
        }
        if payload.len() > 16 * 1024 * 1024 {
            return Err(MajikLicenseInputError::new(
                "Signature payload exceeds the configured adapter limit",
            )
            .into());
        }
        let prefix = domain.as_bytes();
        let mut content = Zeroizing::new(Vec::with_capacity(prefix.len() + payload.len()));
        content.extend_from_slice(prefix);
        content.extend_from_slice(payload);
        Ok(content)
    }

    fn validate_timestamp(value: &str, field: &str) -> Result<Timestamp, MajikLicenseAdapterError> {
        if value.is_empty() || value.len() > 64 {
            return Err(MajikLicenseInputError::new(format!(
                "{field} must be a non-empty canonical timestamp"
            ))
            .into());
        }
        value.parse::<Timestamp>().map_err(|error| {
            input_cause(format!("{field} must be a valid RFC 3339 timestamp"), error)
        })
    }

    fn compare_algorithm_sets(actual: &[String], expected: &[String]) -> bool {
        let mut actual = actual.to_vec();
        let mut expected = expected.to_vec();
        actual.sort();
        expected.sort();
        actual == expected
    }

    fn policy_signers(envelope: &MajikSignatureEnvelopeV2) -> Option<&[ExpectedSignerV2]> {
        match &envelope.policy()?.signers {
            EnvelopeSignerRuleV2::Allowlist { allowed_signers } => Some(allowed_signers.as_slice()),
            EnvelopeSignerRuleV2::Open => None,
        }
    }

    fn verify_inner(
        &self,
        request: &MajikSignatureVerifyRequest,
    ) -> Result<bool, MajikLicenseAdapterError> {
        let algorithms = resolve_signature_algorithms(
            Some(&request.required_algorithms),
            request.allow_experimental,
        )?;
        let expected = Self::expected_signer(&request.expected_signer, &algorithms)?;
        let envelope = Self::parse_envelope(&request.envelope)?;
        if envelope.is_sealed() && !envelope.verify_seal().valid {
            return Ok(false);
        }
        let policy = match envelope.policy() {
            Some(policy)
                if policy.version == 1
                    && matches!(policy.algorithms, EnvelopeAlgorithmRuleV2::Issuer) =>
            {
                policy
            }
            _ => return Ok(false),
        };
        let allowed = match Self::policy_signers(&envelope) {
            Some(allowed) => allowed,
            None => return Ok(false),
        };
        if !allowed.iter().any(|candidate| candidate == &expected) {
            return Ok(false);
        }
        if !envelope.verify_policy_integrity().valid {
            return Ok(false);
        }

        let record = match envelope
            .signatures()
            .iter()
            .find(|record| record.signer_id() == expected.signer_id)
        {
            Some(record) => record,
            None => return Ok(false),
        };
        let issuer_record = match envelope
            .signatures()
            .iter()
            .find(|record| record.signer_id() == policy.issuer_signer_id)
        {
            Some(record) => record,
            None => return Ok(false),
        };
        if !Self::compare_algorithm_sets(&record.algorithms(), &algorithms)
            || !Self::compare_algorithm_sets(&issuer_record.algorithms(), &algorithms)
            || record.valid_until() != issuer_record.valid_until()
        {
            return Ok(false);
        }
        if request
            .expected_timestamp
            .as_deref()
            .is_some_and(|expected| expected != record.timestamp())
        {
            return Ok(false);
        }

        let content = Self::join_domain_and_payload(&request.domain, &request.payload)?;
        let now = request
            .now
            .as_deref()
            .map(|value| Self::validate_timestamp(value, "now"))
            .transpose()?;
        let verification = record.verify(&content, &expected, now).map_err(|error| {
            crypto_cause("Majik Signature V2 record verification failed", error)
        })?;
        Ok(verification.valid)
    }

    fn verify_detached_inner(
        &self,
        request: &MajikSignatureDetachedVerifyRequest,
    ) -> Result<bool, MajikLicenseAdapterError> {
        let algorithms = resolve_signature_algorithms(
            Some(&request.required_algorithms),
            request.allow_experimental,
        )?;
        let expected = Self::expected_signer(&request.expected_signer, &algorithms)?;
        let record = Self::record_from_json(&request.record)?;
        if record.signer_id() != expected.signer_id
            || !Self::compare_algorithm_sets(&record.algorithms(), &algorithms)
            || record.timestamp() != request.expected_timestamp
            || record.valid_until() != request.expected_valid_until.as_deref()
        {
            return Ok(false);
        }
        let content = Self::join_domain_and_payload(&request.domain, &request.payload)?;
        let now = request
            .now
            .as_deref()
            .map(|value| Self::validate_timestamp(value, "now"))
            .transpose()?;
        let verification = record.verify(&content, &expected, now).map_err(|error| {
            crypto_cause("Majik Signature V2 detached verification failed", error)
        })?;
        Ok(verification.valid)
    }

    /// Seal an envelope at an explicit timestamp. The ordinary seal method uses the current UTC time.
    pub fn seal_at(
        &self,
        envelope: &MajikSignatureEnvelopeV2Data,
        signer_id: &str,
        timestamp: &str,
    ) -> Result<MajikSignatureSealResult, MajikLicenseAdapterError> {
        Self::validate_timestamp(timestamp, "seal.timestamp")?;
        let signing_key = self.require_signing_key()?;
        let key = signing_key.lock().map_err(|_| {
            MajikLicenseConfigurationError::new("The local MajikKey handle is poisoned")
        })?;
        if key.fingerprint() != signer_id {
            return Err(MajikLicensePolicyError::new(
                "Only the bound issuer MajikKey may seal this envelope",
            )
            .into());
        }
        if key.is_locked() {
            return Err(MajikLicenseCryptoError::new("The issuer MajikKey is locked").into());
        }

        let current = Self::parse_envelope(envelope)?;
        if !current.verify_policy_integrity().valid {
            return Err(MajikLicensePolicyError::new(
                "The V2 envelope policy commitment is invalid",
            )
            .into());
        }
        let policy = current.policy().ok_or_else(|| {
            MajikLicensePolicyError::new("The envelope has no issuer-authenticated policy")
        })?;
        if policy.issuer_signer_id != signer_id {
            return Err(MajikLicensePolicyError::new(
                "Envelope policy issuer does not match the local sealing key",
            )
            .into());
        }
        if !current
            .signatures()
            .iter()
            .any(|signature| signature.signer_id() == signer_id)
        {
            return Err(MajikLicensePolicyError::new(
                "The issuer must sign the envelope before sealing it",
            )
            .into());
        }
        let sealed = current
            .with_seal(signer_id, timestamp, None)
            .map_err(|error| {
                crypto_cause("Unable to seal the MJKLIC V1 signature envelope", error)
            })?;
        let json = serde_json::to_value(sealed.to_json()).map_err(|error| {
            crypto_cause(
                "Majik Signature V2 returned an invalid sealed envelope",
                error,
            )
        })?;
        let seal = json.get("seal").and_then(Value::as_object).ok_or_else(|| {
            MajikLicenseCryptoError::new("Majik Signature V2 did not return an envelope seal")
        })?;
        let hash = seal
            .get("hash")
            .and_then(Value::as_object)
            .and_then(|hash| hash.get("hash"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                MajikLicenseCryptoError::new(
                    "Majik Signature V2 did not return a complete seal hash",
                )
            })?;
        let seal_timestamp = seal
            .get("timestamp")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                MajikLicenseCryptoError::new("Majik Signature V2 did not return a seal timestamp")
            })?;
        let sealed_by = seal
            .get("sealedBy")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                MajikLicenseCryptoError::new("Majik Signature V2 did not return a seal identity")
            })?;
        Ok(MajikSignatureSealResult {
            envelope: to_majik_signature_envelope_v2_data(&json)?,
            seal_hash: hash.to_owned(),
            seal_timestamp: seal_timestamp.to_owned(),
            sealed_by: sealed_by.to_owned(),
        })
    }

    fn sign_finalization_inner(
        &self,
        statement: &MajikLicenseFinalizationStatementV1,
        required_algorithms: &[String],
        valid_until: Option<&str>,
        allow_experimental: bool,
    ) -> Result<JsonObject, MajikLicenseAdapterError> {
        let algorithms =
            resolve_signature_algorithms(Some(required_algorithms), allow_experimental)?;
        if !Self::compare_algorithm_sets(&statement.required_algorithms, &algorithms) {
            return Err(MajikLicensePolicyError::new(
                "Finalization statement requiredAlgorithms must exactly match the signing algorithm set",
            )
            .into());
        }
        if statement.protocol_version != 1
            || statement.payload_schema_version != 1
            || statement.container_version != 1
        {
            return Err(MajikLicenseInputError::new(
                "Finalization statement must declare the MJKLIC V1 version tuple",
            )
            .into());
        }
        if statement.license_id.trim().is_empty() || statement.issuer_id.trim().is_empty() {
            return Err(MajikLicenseInputError::new(
                "Finalization statement licenseId and issuerId must be non-empty",
            )
            .into());
        }
        let seal_time = Self::validate_timestamp(&statement.seal_timestamp, "sealTimestamp")?;
        let finalized_time = Self::validate_timestamp(&statement.finalized_at, "finalizedAt")?;
        if finalized_time < seal_time {
            return Err(MajikLicenseInputError::new(
                "Finalization timestamp must not precede the envelope seal timestamp",
            )
            .into());
        }
        if let Some(valid_until) = valid_until {
            if Self::validate_timestamp(valid_until, "validUntil")? <= finalized_time {
                return Err(MajikLicenseInputError::new(
                    "Finalization signature validUntil must be later than finalizedAt",
                )
                .into());
            }
        }

        let signing_key = self.require_signing_key()?;
        let key = signing_key.lock().map_err(|_| {
            MajikLicenseConfigurationError::new("The issuer MajikKey handle is poisoned")
        })?;
        if statement.sealed_by != key.fingerprint() {
            return Err(MajikLicensePolicyError::new(
                "Finalization attestation must be signed by the envelope's issuer",
            )
            .into());
        }
        if key.is_locked() {
            return Err(MajikLicenseCryptoError::new("The issuer MajikKey is locked").into());
        }
        let wire = MajikLicenseV1WireMapper::new()
            .finalization_statement_to_wire(statement)
            .map_err(|error| crypto_cause("Invalid MJKLIC V1 finalization statement", error))?;
        let payload = self
            .cbor
            .encode(&wire, MJKLIC_V1_CBOR_OPTIONS)
            .map_err(|error| {
                crypto_cause("Unable to canonicalize the finalization statement", error)
            })?;
        if payload.is_empty() {
            return Err(MajikLicenseConfigurationError::new(
                "Deterministic-CBOR codec returned an empty finalization statement",
            )
            .into());
        }
        let content = Self::join_domain_and_payload(MJKLIC_V1_FINALIZATION_DOMAIN, &payload)?;
        let record = MajikSignatureRecordV2::sign(
            &content,
            &key,
            Some(&SignOptionsV2 {
                algorithms: Some(algorithms),
                timestamp: Some(statement.finalized_at.clone()),
                valid_until: valid_until.map(str::to_owned),
                ..SignOptionsV2::default()
            }),
        )
        .map_err(|error| {
            crypto_cause(
                "Unable to sign the MJKLIC V1 finalization attestation",
                error,
            )
        })?;
        Self::record_json(&record)
    }
}

impl MajikSignatureAdapter for MajikSignatureV2Adapter {
    fn resolve_algorithms(
        &self,
        request: ResolveSignatureAlgorithmsRequest,
    ) -> Result<ResolvedSignatureAlgorithms, MajikLicenseAdapterError> {
        let algorithm_ids =
            resolve_signature_algorithms(request.requested.as_deref(), request.allow_experimental)?;
        if let Some(signing_key) = &self.signing_key {
            let key = signing_key.lock().map_err(|_| {
                MajikLicenseConfigurationError::new("The local MajikKey handle is poisoned")
            })?;
            let ids = algorithm_ids
                .iter()
                .map(|id| {
                    KeyId::parse(id).ok_or_else(|| {
                        MajikLicensePolicyError::new(format!(
                            "No Majik Key identifier is registered for {id}"
                        ))
                        .into()
                    })
                })
                .collect::<Result<Vec<_>, MajikLicenseAdapterError>>()?;
            if !key.has_keys(&ids) {
                return Err(MajikLicensePolicyError::new(
                    "The signing MajikKey does not contain the complete requested algorithm set",
                )
                .into());
            }
        }
        let defaults = majik_signature::DEFAULT_SIGNATURE_ALGORITHMS
            .iter()
            .map(|id| (*id).to_owned())
            .collect::<Vec<_>>();
        let profile_name = (algorithm_ids == defaults).then(|| "Hybrid Standard".to_owned());
        Ok(ResolvedSignatureAlgorithms {
            algorithm_ids,
            profile_name,
        })
    }

    fn sign(
        &self,
        request: &MajikSignatureSignRequest,
    ) -> Result<MajikSignatureEnvelopeV2Data, MajikLicenseAdapterError> {
        let algorithms = resolve_signature_algorithms(
            Some(&request.required_algorithms),
            request.allow_experimental,
        )?;
        let signers = Self::expected_signers(&request.signer_allowlist, &algorithms)?;
        let signing_key = self.require_signing_key()?;
        let key = signing_key.lock().map_err(|_| {
            MajikLicenseConfigurationError::new("The issuer MajikKey handle is poisoned")
        })?;
        if key.is_locked() {
            return Err(MajikLicenseCryptoError::new("The issuer MajikKey is locked").into());
        }
        let own_signer = Self::expected_local_signer(&key, &algorithms)?;
        if !signers.iter().any(|signer| signer == &own_signer) {
            return Err(MajikLicensePolicyError::new(
                "The issuer's exact public-key descriptor must appear in the signer allowlist",
            )
            .into());
        }
        if let Some(timestamp) = request.timestamp.as_deref() {
            Self::validate_timestamp(timestamp, "timestamp")?;
        }
        if let Some(valid_until) = request.valid_until.as_deref() {
            Self::validate_timestamp(valid_until, "validUntil")?;
            if let Some(timestamp) = request.timestamp.as_deref() {
                if Self::validate_timestamp(valid_until, "validUntil")?
                    <= Self::validate_timestamp(timestamp, "timestamp")?
                {
                    return Err(MajikLicenseInputError::new(
                        "Signature validUntil must be later than timestamp",
                    )
                    .into());
                }
            }
        }

        let policy = EnvelopePolicyDataV2 {
            version: 1,
            issuer_signer_id: key.fingerprint().to_owned(),
            signers: EnvelopeSignerRuleV2::Allowlist {
                allowed_signers: signers.clone(),
            },
            algorithms: EnvelopeAlgorithmRuleV2::Issuer,
        };
        let policy_hash = MajikSignatureEnvelopeV2::hash_policy(&policy, &algorithms, None)
            .map_err(|error| crypto_cause("Unable to commit the MJKLIC V1 signer policy", error))?;
        let unsigned = MajikSignatureEnvelopeV2::empty()
            .with_policy(
                EnvelopePolicyOptionsV2 {
                    signers: policy.signers.clone(),
                    algorithms: policy.algorithms.clone(),
                },
                key.fingerprint(),
            )
            .map_err(|error| crypto_cause("Unable to create the MJKLIC V1 signer policy", error))?;
        let content = Self::join_domain_and_payload(&request.domain, &request.payload)?;
        let signature = MajikSignatureRecordV2::sign(
            &content,
            &key,
            Some(&SignOptionsV2 {
                algorithms: Some(algorithms),
                timestamp: request.timestamp.clone(),
                valid_until: request.valid_until.clone(),
                policy_hash: Some(policy_hash),
                ..SignOptionsV2::default()
            }),
        )
        .map_err(|error| {
            crypto_cause("Unable to create the issuer's MJKLIC V1 signature", error)
        })?;
        let signed = unsigned.with_signature(&signature).map_err(|error| {
            crypto_cause(
                "Unable to add the issuer signature to the V2 envelope",
                error,
            )
        })?;
        Self::envelope_data(&signed)
    }

    fn append_signature(
        &self,
        envelope: &MajikSignatureEnvelopeV2Data,
        request: &MajikSignatureSignRequest,
    ) -> Result<MajikSignatureEnvelopeV2Data, MajikLicenseAdapterError> {
        let algorithms = resolve_signature_algorithms(
            Some(&request.required_algorithms),
            request.allow_experimental,
        )?;
        let supplied_signers = Self::expected_signers(&request.signer_allowlist, &algorithms)?;
        let signing_key = self.require_signing_key()?;
        let key = signing_key.lock().map_err(|_| {
            MajikLicenseConfigurationError::new("The local MajikKey handle is poisoned")
        })?;
        if key.is_locked() {
            return Err(MajikLicenseCryptoError::new("The signing MajikKey is locked").into());
        }
        let current = Self::parse_envelope(envelope)?;
        if current.is_sealed() {
            return Err(MajikLicensePolicyError::new(
                "Cannot append a signature to a sealed MJKLIC envelope",
            )
            .into());
        }
        if !current.verify_policy_integrity().valid {
            return Err(MajikLicensePolicyError::new(
                "The V2 envelope policy commitment is invalid",
            )
            .into());
        }
        let policy = current.policy().ok_or_else(|| {
            MajikLicensePolicyError::new("The envelope has no issuer-authenticated V2 policy")
        })?;
        if policy.version != 1
            || !matches!(policy.signers, EnvelopeSignerRuleV2::Allowlist { .. })
            || !matches!(policy.algorithms, EnvelopeAlgorithmRuleV2::Issuer)
        {
            return Err(MajikLicensePolicyError::new(
                "MJKLIC V1 requires an issuer-authenticated V2 allowlist/issuer-algorithm policy",
            )
            .into());
        }
        let allowed_signers = Self::policy_signers(&current).ok_or_else(|| {
            MajikLicensePolicyError::new(
                "The V2 envelope policy must contain an explicit signer allowlist",
            )
        })?;
        if allowed_signers != supplied_signers.as_slice() {
            return Err(MajikLicensePolicyError::new(
                "The supplied signer allowlist does not match the issuer-authenticated envelope policy",
            )
            .into());
        }
        if policy.issuer_signer_id == key.fingerprint() {
            return Err(MajikLicensePolicyError::new(
                "The issuer record cannot be appended or replaced as a recipient signature",
            )
            .into());
        }
        let own_signer = Self::expected_local_signer(&key, &algorithms)?;
        current.assert_can_sign(&own_signer).map_err(|error| {
            crypto_cause(
                "The local signer is not authorized by the V2 envelope policy",
                error,
            )
        })?;
        let issuer_record = current
            .signatures()
            .iter()
            .find(|record| record.signer_id() == policy.issuer_signer_id)
            .ok_or_else(|| {
                MajikLicensePolicyError::new("The issuer signature is missing from the V2 envelope")
            })?;
        if issuer_record.valid_until() != request.valid_until.as_deref() {
            return Err(MajikLicensePolicyError::new(
                "Recipient signature validUntil must exactly match the issuer signature",
            )
            .into());
        }
        if let Some(timestamp) = request.timestamp.as_deref() {
            Self::validate_timestamp(timestamp, "timestamp")?;
        }
        let content = Self::join_domain_and_payload(&request.domain, &request.payload)?;
        let signature = MajikSignatureRecordV2::sign(
            &content,
            &key,
            Some(&SignOptionsV2 {
                algorithms: Some(algorithms),
                timestamp: request.timestamp.clone(),
                valid_until: request.valid_until.clone(),
                ..SignOptionsV2::default()
            }),
        )
        .map_err(|error| crypto_cause("Unable to create the local signer V2 record", error))?;
        let updated = current.with_signature(&signature).map_err(|error| {
            crypto_cause(
                "Unable to append the local signer to the V2 envelope",
                error,
            )
        })?;
        Self::envelope_data(&updated)
    }

    fn verify(&self, request: &MajikSignatureVerifyRequest) -> bool {
        self.verify_inner(request).unwrap_or(false)
    }

    fn sign_detached(
        &self,
        request: &MajikSignatureDetachedSignRequest,
    ) -> Result<JsonObject, MajikLicenseAdapterError> {
        let algorithms = resolve_signature_algorithms(
            Some(&request.required_algorithms),
            request.allow_experimental,
        )?;
        if request.payload.is_empty() {
            return Err(MajikLicenseInputError::new(
                "Detached signature payload must be non-empty",
            )
            .into());
        }
        let timestamp =
            Self::validate_timestamp(&request.timestamp, "detachedSignature.timestamp")?;
        if let Some(valid_until) = request.valid_until.as_deref() {
            if Self::validate_timestamp(valid_until, "detachedSignature.validUntil")? <= timestamp {
                return Err(MajikLicenseInputError::new(
                    "Detached signature validUntil must be later than its timestamp",
                )
                .into());
            }
        }
        let signing_key = self.require_signing_key()?;
        let key = signing_key.lock().map_err(|_| {
            MajikLicenseConfigurationError::new("The local MajikKey handle is poisoned")
        })?;
        if key.is_locked() {
            return Err(MajikLicenseCryptoError::new("The local MajikKey is locked").into());
        }
        let key_ids = algorithms
            .iter()
            .map(|id| {
                KeyId::parse(id).ok_or_else(|| {
                    MajikLicensePolicyError::new(format!(
                        "No Majik Key identifier is registered for {id}"
                    ))
                    .into()
                })
            })
            .collect::<Result<Vec<_>, MajikLicenseAdapterError>>()?;
        if !key.has_keys(&key_ids) {
            return Err(MajikLicensePolicyError::new(
                "The local MajikKey is missing one or more required detached-signature algorithms",
            )
            .into());
        }
        let content = Self::join_domain_and_payload(&request.domain, &request.payload)?;
        let signature = MajikSignatureRecordV2::sign(
            &content,
            &key,
            Some(&SignOptionsV2 {
                algorithms: Some(algorithms),
                timestamp: Some(request.timestamp.clone()),
                valid_until: request.valid_until.clone(),
                ..SignOptionsV2::default()
            }),
        )
        .map_err(|error| {
            crypto_cause(
                "Unable to create the detached MJKLIC V2 signature record",
                error,
            )
        })?;
        Self::record_json(&signature)
    }

    fn verify_detached(&self, request: &MajikSignatureDetachedVerifyRequest) -> bool {
        self.verify_detached_inner(request).unwrap_or(false)
    }

    fn seal(
        &self,
        envelope: &MajikSignatureEnvelopeV2Data,
        signer_id: &str,
    ) -> Result<MajikSignatureSealResult, MajikLicenseAdapterError> {
        let timestamp = format!("{:.3}", Timestamp::now());
        self.seal_at(envelope, signer_id, &timestamp)
    }

    fn verify_seal(&self, envelope: &MajikSignatureEnvelopeV2Data) -> bool {
        Self::parse_envelope(envelope)
            .map(|parsed| parsed.is_sealed() && parsed.verify_seal().valid)
            .unwrap_or(false)
    }

    fn sign_finalization(
        &self,
        statement: &MajikLicenseFinalizationStatementV1,
        required_algorithms: &[String],
        valid_until: Option<&str>,
        allow_experimental: bool,
    ) -> Result<JsonObject, MajikLicenseAdapterError> {
        self.sign_finalization_inner(
            statement,
            required_algorithms,
            valid_until,
            allow_experimental,
        )
    }
}
