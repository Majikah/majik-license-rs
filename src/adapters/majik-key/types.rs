//! Host boundary and request/result contracts for locally managed Majik Key accounts.

use crate::core::types::key::SubjectKeyBinding;

/// Purpose label supplied by the protocol caller for an exact local signature request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalSignaturePurpose {
    /// Signing a recipient's acceptance of a pending license.
    RecipientAcceptance,
    /// Signing an ongoing subject-session proof.
    SubjectProof,
}

/// Exact message and authenticated identity context to sign through a local key handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSignatureRequest {
    /// Authenticated recipient subject ID; host provider must verify the binding.
    pub subject_id: String,
    /// Fingerprint of the public key associated with the local key handle.
    pub key_fingerprint: String,
    /// Sanitized human-readable result message.
    pub message: Vec<u8>,
    /// Exact signature algorithm set required by the protocol policy.
    pub required_algorithms: Vec<String>,
    /// Value for `purpose` in this public SDK contract.
    pub purpose: LocalSignaturePurpose,
}

/// One detached signature primitive result, encoded as canonical unpadded Base64url.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSignatureComponent {
    /// Key identifier resolved by the host cryptographic provider.
    pub key_id: String,
    /// Stable cryptographic algorithm identifier.
    pub algorithm_id: String,
    /// Signature bytes encoded in canonical protocol representation.
    pub signature: String,
}

/// Key-management port used by issuer and recipient workflows.
///
/// Implementations expose public descriptors and local signing operations only.
/// Private key bytes and recovery material are never part of this interface.
pub trait MajikKeyProvider {
    /// Implement this operation using authenticated host identity and local key custody.
    fn get_subject_key_bindings(
        &self,
        subject_id: &str,
    ) -> Result<Vec<SubjectKeyBinding>, crate::adapters::MajikLicenseAdapterError>;

    /// Implement this operation using authenticated host identity and local key custody.
    fn sign(
        &self,
        request: &LocalSignatureRequest,
    ) -> Result<Vec<LocalSignatureComponent>, crate::adapters::MajikLicenseAdapterError>;
}

/// Algorithms advertised by the adapter and permission to use experimental keys.
#[derive(Debug, Clone, Default)]
pub struct MajikKeyProviderAdapterOptions {
    /// Value for `algorithms` in this public SDK contract.
    pub algorithms: Option<Vec<String>>,
    /// Whether experimental signature algorithms may be selected.
    pub allow_experimental: bool,
}
