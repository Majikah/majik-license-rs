//! Host boundary and request/result contracts for locally managed Majik Key accounts.

use crate::core::types::key::SubjectKeyBinding;

/// Purpose label supplied by the protocol caller for an exact local signature request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalSignaturePurpose {
    RecipientAcceptance,
    SubjectProof,
}

/// Exact message and authenticated identity context to sign through a local key handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSignatureRequest {
    pub subject_id: String,
    pub key_fingerprint: String,
    pub message: Vec<u8>,
    pub required_algorithms: Vec<String>,
    pub purpose: LocalSignaturePurpose,
}

/// One detached signature primitive result, encoded as canonical unpadded Base64url.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSignatureComponent {
    pub key_id: String,
    pub algorithm_id: String,
    pub signature: String,
}

/// Key-management port used by issuer and recipient workflows.
///
/// Implementations expose public descriptors and local signing operations only.
/// Private key bytes and recovery material are never part of this interface.
pub trait MajikKeyProvider {
    fn get_subject_key_bindings(
        &self,
        subject_id: &str,
    ) -> Result<Vec<SubjectKeyBinding>, crate::adapters::MajikLicenseAdapterError>;

    fn sign(
        &self,
        request: &LocalSignatureRequest,
    ) -> Result<Vec<LocalSignatureComponent>, crate::adapters::MajikLicenseAdapterError>;
}

/// Algorithms advertised by the adapter and permission to use experimental keys.
#[derive(Debug, Clone, Default)]
pub struct MajikKeyProviderAdapterOptions {
    pub algorithms: Option<Vec<String>>,
    pub allow_experimental: bool,
}
