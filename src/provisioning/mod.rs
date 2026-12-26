//! Explicit issuer-side recipient-key provisioning and sensitive result ownership.

use crate::core::secret::SecretString;
use crate::core::types::algorithm::AlgorithmId;
use crate::core::types::common::{LicenseId, SubjectId};
use crate::core::types::key::SubjectKeyBinding;
use crate::subject_enrollment::SubjectEnrollmentSigningProvider;
use std::fmt;

/// Request for a generated recipient key containing only the public issuance context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientKeyProvisioningRequest {
    /// Unique license identifier.
    pub license_id: LicenseId,
    /// Authenticated recipient subject ID; host provider must verify the binding.
    pub subject_id: SubjectId,
    /// Exact signature algorithm set required by the protocol policy.
    pub required_algorithms: Vec<AlgorithmId>,
}

/// Provider-owned, one-time recovery source. Implementations must keep recovery
/// bytes out of Debug, serialization, logs, and license documents.
pub trait RecipientRecoveryMaterial: Send {
    /// Implement this operation using authenticated host identity and local key custody.
    fn key_fingerprint(&self) -> &str;
    /// Implement this operation using authenticated host identity and local key custody.
    fn take_recovery_material(&mut self) -> Result<SecretString, String>;
    /// Implement this operation using authenticated host identity and local key custody.
    fn dispose(&mut self);
}

/// Result of host-side key creation. Secret material remains behind a dedicated
/// recovery handle and is never returned by the ordinary MajikKey provider.
pub struct RecipientKeyProvisioningOutput {
    /// Public key binding returned by the key provider; it contains no private key material.
    pub public_key_binding: SubjectKeyBinding,
    /// Host provider that can sign using the local key without exporting it.
    pub signing_provider: Box<dyn SubjectEnrollmentSigningProvider>,
    /// Guarded one-time recovery material, never embedded in a license document.
    pub recovery_material: Box<dyn RecipientRecoveryMaterial>,
}

/// Host provider contract implemented by the integrating application.
pub trait RecipientKeyProvisioningProvider: Send + Sync {
    /// Implement this operation using authenticated host identity and local key custody.
    fn generate_recipient_key(
        &self,
        request: &RecipientKeyProvisioningRequest,
    ) -> Result<RecipientKeyProvisioningOutput, String>;
}

/// Guarded one-time recovery handle owned by the issuance result.
pub struct OneTimeRecipientProvisioningMaterial {
    fingerprint: String,
    inner: Option<Box<dyn RecipientRecoveryMaterial>>,
    consumed: bool,
    disposed: bool,
}

impl OneTimeRecipientProvisioningMaterial {
    pub(crate) fn new(mut inner: Box<dyn RecipientRecoveryMaterial>) -> Result<Self, String> {
        let fingerprint = inner.key_fingerprint().to_owned();
        if fingerprint.trim().is_empty() || fingerprint.len() > 256 {
            inner.dispose();
            return Err("Recovery material handle has an invalid key fingerprint".to_owned());
        }
        Ok(Self {
            fingerprint,
            inner: Some(inner),
            consumed: false,
            disposed: false,
        })
    }

    /// Perform this operation using validated input and the host's established trust boundary.
    pub fn key_fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Perform this operation using validated input and the host's established trust boundary.
    pub fn take_recovery_material(&mut self) -> Result<SecretString, String> {
        if self.disposed {
            return Err("Recipient recovery material has already been disposed".to_owned());
        }
        if self.consumed {
            return Err("Recipient recovery material can be revealed only once".to_owned());
        }
        self.consumed = true;
        let result = self
            .inner
            .as_mut()
            .ok_or_else(|| "Recipient recovery material is unavailable".to_owned())?
            .take_recovery_material();
        match result {
            Ok(material) if !material.is_empty() => Ok(material),
            Ok(mut material) => {
                material.clear();
                self.dispose();
                Err("Provisioning provider returned empty recovery material".to_owned())
            }
            Err(_) => {
                self.dispose();
                Err("Recipient recovery material could not be retrieved".to_owned())
            }
        }
    }

    /// Perform this operation using validated input and the host's established trust boundary.
    pub fn dispose(&mut self) {
        if self.disposed {
            return;
        }
        self.disposed = true;
        if let Some(mut inner) = self.inner.take() {
            inner.dispose();
        }
    }
}

impl Drop for OneTimeRecipientProvisioningMaterial {
    fn drop(&mut self) {
        self.dispose();
    }
}

impl fmt::Debug for OneTimeRecipientProvisioningMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OneTimeRecipientProvisioningMaterial")
            .field("key_fingerprint", &self.fingerprint)
            .field("consumed", &self.consumed)
            .field("disposed", &self.disposed)
            .field("recovery_material", &"[REDACTED]")
            .finish()
    }
}

/// Dedicated response keeps recovery material separate from the finalized license.
pub struct GeneratedRecipientKeyIssueResult {
    /// Value for `license` in this public SDK contract.
    pub license: crate::core::model::MajikLicense,
    /// Public key binding returned by the key provider; it contains no private key material.
    pub public_key_binding: SubjectKeyBinding,
    /// Value for `recipient_provisioning` in this public SDK contract.
    pub recipient_provisioning: OneTimeRecipientProvisioningMaterial,
}
