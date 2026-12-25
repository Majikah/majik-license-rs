//! Version-2 Majik Signature adapter contracts.

use crate::core::types::{
    common::JsonObject,
    key::SignerDescriptor,
    proofs::{MajikLicenseFinalizationStatementV1, MajikSignatureEnvelopeV2Data},
};

#[derive(Debug, Clone, Default)]
pub struct ResolveSignatureAlgorithmsRequest {
    pub requested: Option<Vec<String>>,
    pub allow_experimental: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSignatureAlgorithms {
    pub algorithm_ids: Vec<String>,
    pub profile_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikSignatureSignRequest {
    pub payload: Vec<u8>,
    /// Protocol-purpose domain including its terminal NUL byte.
    pub domain: String,
    pub required_algorithms: Vec<String>,
    pub signer_allowlist: Vec<SignerDescriptor>,
    pub timestamp: Option<String>,
    pub valid_until: Option<String>,
    pub allow_experimental: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MajikSignatureVerifyRequest {
    pub envelope: MajikSignatureEnvelopeV2Data,
    pub payload: Vec<u8>,
    pub domain: String,
    pub required_algorithms: Vec<String>,
    /// Independently trusted signer descriptor. Embedded keys are never trusted by themselves.
    pub expected_signer: SignerDescriptor,
    pub allow_experimental: bool,
    pub expected_timestamp: Option<String>,
    pub now: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikSignatureDetachedSignRequest {
    pub payload: Vec<u8>,
    pub domain: String,
    pub required_algorithms: Vec<String>,
    pub timestamp: String,
    pub valid_until: Option<String>,
    pub allow_experimental: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MajikSignatureSealResult {
    pub envelope: MajikSignatureEnvelopeV2Data,
    pub seal_hash: String,
    pub seal_timestamp: String,
    pub sealed_by: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MajikSignatureDetachedVerifyRequest {
    pub record: JsonObject,
    pub payload: Vec<u8>,
    pub domain: String,
    pub required_algorithms: Vec<String>,
    pub expected_signer: SignerDescriptor,
    pub allow_experimental: bool,
    pub expected_timestamp: String,
    /// Compared exactly, including None, with the record's validUntil value.
    pub expected_valid_until: Option<String>,
    pub now: Option<String>,
}

/// Version-neutral Rust-facing contract for the first-party V2 adapter.
pub trait MajikSignatureAdapter: Send + Sync {
    fn resolve_algorithms(
        &self,
        request: ResolveSignatureAlgorithmsRequest,
    ) -> Result<ResolvedSignatureAlgorithms, crate::adapters::MajikLicenseAdapterError>;

    fn sign(
        &self,
        request: &MajikSignatureSignRequest,
    ) -> Result<MajikSignatureEnvelopeV2Data, crate::adapters::MajikLicenseAdapterError>;

    fn append_signature(
        &self,
        envelope: &MajikSignatureEnvelopeV2Data,
        request: &MajikSignatureSignRequest,
    ) -> Result<MajikSignatureEnvelopeV2Data, crate::adapters::MajikLicenseAdapterError>;

    fn verify(&self, request: &MajikSignatureVerifyRequest) -> bool;

    fn sign_detached(
        &self,
        request: &MajikSignatureDetachedSignRequest,
    ) -> Result<JsonObject, crate::adapters::MajikLicenseAdapterError>;

    fn verify_detached(&self, request: &MajikSignatureDetachedVerifyRequest) -> bool;

    fn seal(
        &self,
        envelope: &MajikSignatureEnvelopeV2Data,
        signer_id: &str,
    ) -> Result<MajikSignatureSealResult, crate::adapters::MajikLicenseAdapterError>;

    fn verify_seal(&self, envelope: &MajikSignatureEnvelopeV2Data) -> bool;

    fn sign_finalization(
        &self,
        statement: &MajikLicenseFinalizationStatementV1,
        required_algorithms: &[String],
        valid_until: Option<&str>,
        allow_experimental: bool,
    ) -> Result<JsonObject, crate::adapters::MajikLicenseAdapterError>;
}
