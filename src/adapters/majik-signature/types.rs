//! Version-2 Majik Signature adapter contracts.

use crate::core::types::{
    common::JsonObject,
    key::SignerDescriptor,
    proofs::{MajikLicenseFinalizationStatementV1, MajikSignatureEnvelopeV2Data},
};

#[derive(Debug, Clone, Default)]
/// Data or configuration for resolve signature algorithms request.
pub struct ResolveSignatureAlgorithmsRequest {
    /// Value for `requested` in this public SDK contract.
    pub requested: Option<Vec<String>>,
    /// Whether experimental signature algorithms may be selected.
    pub allow_experimental: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Data or configuration for resolved signature algorithms.
pub struct ResolvedSignatureAlgorithms {
    /// Value for `algorithm_ids` in this public SDK contract.
    pub algorithm_ids: Vec<String>,
    /// Value for `profile_name` in this public SDK contract.
    pub profile_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Data or configuration for majik signature sign request.
pub struct MajikSignatureSignRequest {
    /// Exact protocol statement bytes to sign or verify.
    pub payload: Vec<u8>,
    /// Protocol-purpose domain including its terminal NUL byte.
    pub domain: String,
    /// Exact signature algorithm set required by the protocol policy.
    pub required_algorithms: Vec<String>,
    /// Value for `signer_allowlist` in this public SDK contract.
    pub signer_allowlist: Vec<SignerDescriptor>,
    /// Value for `timestamp` in this public SDK contract.
    pub timestamp: Option<String>,
    /// Value for `valid_until` in this public SDK contract.
    pub valid_until: Option<String>,
    /// Whether experimental signature algorithms may be selected.
    pub allow_experimental: bool,
}

#[derive(Debug, Clone, PartialEq)]
/// Data or configuration for majik signature verify request.
pub struct MajikSignatureVerifyRequest {
    /// Value for `envelope` in this public SDK contract.
    pub envelope: MajikSignatureEnvelopeV2Data,
    /// Exact protocol statement bytes to sign or verify.
    pub payload: Vec<u8>,
    /// Purpose-separation domain preventing signature reuse for another operation.
    pub domain: String,
    /// Exact signature algorithm set required by the protocol policy.
    pub required_algorithms: Vec<String>,
    /// Independently trusted signer descriptor. Embedded keys are never trusted by themselves.
    pub expected_signer: SignerDescriptor,
    /// Whether experimental signature algorithms may be selected.
    pub allow_experimental: bool,
    /// Value for `expected_timestamp` in this public SDK contract.
    pub expected_timestamp: Option<String>,
    /// Value for `now` in this public SDK contract.
    pub now: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Data or configuration for majik signature detached sign request.
pub struct MajikSignatureDetachedSignRequest {
    /// Exact protocol statement bytes to sign or verify.
    pub payload: Vec<u8>,
    /// Purpose-separation domain preventing signature reuse for another operation.
    pub domain: String,
    /// Exact signature algorithm set required by the protocol policy.
    pub required_algorithms: Vec<String>,
    /// Value for `timestamp` in this public SDK contract.
    pub timestamp: String,
    /// Value for `valid_until` in this public SDK contract.
    pub valid_until: Option<String>,
    /// Whether experimental signature algorithms may be selected.
    pub allow_experimental: bool,
}

#[derive(Debug, Clone, PartialEq)]
/// Data or configuration for majik signature seal result.
pub struct MajikSignatureSealResult {
    /// Value for `envelope` in this public SDK contract.
    pub envelope: MajikSignatureEnvelopeV2Data,
    /// Value for `seal_hash` in this public SDK contract.
    pub seal_hash: String,
    /// Value for `seal_timestamp` in this public SDK contract.
    pub seal_timestamp: String,
    /// Value for `sealed_by` in this public SDK contract.
    pub sealed_by: String,
}

#[derive(Debug, Clone, PartialEq)]
/// Data or configuration for majik signature detached verify request.
pub struct MajikSignatureDetachedVerifyRequest {
    /// Value for `record` in this public SDK contract.
    pub record: JsonObject,
    /// Exact protocol statement bytes to sign or verify.
    pub payload: Vec<u8>,
    /// Purpose-separation domain preventing signature reuse for another operation.
    pub domain: String,
    /// Exact signature algorithm set required by the protocol policy.
    pub required_algorithms: Vec<String>,
    /// Value for `expected_signer` in this public SDK contract.
    pub expected_signer: SignerDescriptor,
    /// Whether experimental signature algorithms may be selected.
    pub allow_experimental: bool,
    /// Value for `expected_timestamp` in this public SDK contract.
    pub expected_timestamp: String,
    /// Compared exactly, including None, with the record's validUntil value.
    pub expected_valid_until: Option<String>,
    /// Value for `now` in this public SDK contract.
    pub now: Option<String>,
}

/// Version-neutral Rust-facing contract for the first-party V2 adapter.
pub trait MajikSignatureAdapter: Send + Sync {
    /// Implement this operation using authenticated host identity and local key custody.
    fn resolve_algorithms(
        &self,
        request: ResolveSignatureAlgorithmsRequest,
    ) -> Result<ResolvedSignatureAlgorithms, crate::adapters::MajikLicenseAdapterError>;

    /// Implement this operation using authenticated host identity and local key custody.
    fn sign(
        &self,
        request: &MajikSignatureSignRequest,
    ) -> Result<MajikSignatureEnvelopeV2Data, crate::adapters::MajikLicenseAdapterError>;

    /// Implement this operation using authenticated host identity and local key custody.
    fn append_signature(
        &self,
        envelope: &MajikSignatureEnvelopeV2Data,
        request: &MajikSignatureSignRequest,
    ) -> Result<MajikSignatureEnvelopeV2Data, crate::adapters::MajikLicenseAdapterError>;

    /// Implement this operation using authenticated host identity and local key custody.
    fn verify(&self, request: &MajikSignatureVerifyRequest) -> bool;

    /// Implement this operation using authenticated host identity and local key custody.
    fn sign_detached(
        &self,
        request: &MajikSignatureDetachedSignRequest,
    ) -> Result<JsonObject, crate::adapters::MajikLicenseAdapterError>;

    /// Implement this operation using authenticated host identity and local key custody.
    fn verify_detached(&self, request: &MajikSignatureDetachedVerifyRequest) -> bool;

    /// Implement this operation using authenticated host identity and local key custody.
    fn seal(
        &self,
        envelope: &MajikSignatureEnvelopeV2Data,
        signer_id: &str,
    ) -> Result<MajikSignatureSealResult, crate::adapters::MajikLicenseAdapterError>;

    /// Implement this operation using authenticated host identity and local key custody.
    fn verify_seal(&self, envelope: &MajikSignatureEnvelopeV2Data) -> bool;

    /// Implement this operation using authenticated host identity and local key custody.
    fn sign_finalization(
        &self,
        statement: &MajikLicenseFinalizationStatementV1,
        required_algorithms: &[String],
        valid_until: Option<&str>,
        allow_experimental: bool,
    ) -> Result<JsonObject, crate::adapters::MajikLicenseAdapterError>;
}
