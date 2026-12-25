//! Concrete Majik Key adapter backed by caller-owned local account handles.

use super::types::{
    LocalSignatureComponent, LocalSignaturePurpose, LocalSignatureRequest, MajikKeyProvider,
    MajikKeyProviderAdapterOptions,
};
use crate::adapters::algorithms::resolve_signature_algorithms;
use crate::adapters::{crypto_cause, MajikLicenseAdapterError};
use crate::core::errors::{
    MajikLicenseAuthorizationError, MajikLicenseConfigurationError, MajikLicenseCryptoError,
    MajikLicenseInputError, MajikLicensePolicyError,
};
use crate::core::types::key::{PublicKeyDescriptor, PublicKeyEncoding, SubjectKeyBinding};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use majik_key::{KeyId, KeyPurpose, MajikKey};
use majik_signature::MajikSignatureHandler;
use std::sync::{Arc, Mutex};

/// Shared account handle returned by a host's authenticated subject resolver.
pub type SharedMajikKey = Arc<Mutex<MajikKey>>;

/// Concrete synchronous adapter that never exports private or recovery material.
pub struct MajikKeyProviderAdapter<R>
where
    R: Fn(&str) -> Option<SharedMajikKey>,
{
    resolve_key: R,
    algorithm_ids: Vec<String>,
    key_ids: Vec<KeyId>,
    allow_experimental: bool,
}

impl<R> MajikKeyProviderAdapter<R>
where
    R: Fn(&str) -> Option<SharedMajikKey>,
{
    /// Bind an authenticated-subject resolver and a complete advertised signing-key set.
    pub fn new(
        resolve_key: R,
        options: MajikKeyProviderAdapterOptions,
    ) -> Result<Self, MajikLicenseAdapterError> {
        let algorithm_ids = resolve_signature_algorithms(
            options.algorithms.as_deref(),
            options.allow_experimental,
        )?;
        let key_ids = algorithm_ids
            .iter()
            .map(|algorithm| {
                KeyId::parse(algorithm).ok_or_else(|| {
                    MajikLicensePolicyError::new(format!(
                        "No Majik Key identifier is registered for {algorithm}"
                    ))
                    .into()
                })
            })
            .collect::<Result<Vec<_>, MajikLicenseAdapterError>>()?;

        Ok(Self {
            resolve_key,
            algorithm_ids,
            key_ids,
            allow_experimental: options.allow_experimental,
        })
    }

    /// Return the normalized algorithm set advertised by this provider.
    pub fn algorithm_ids(&self) -> &[String] {
        &self.algorithm_ids
    }

    fn resolve_account(
        &self,
        subject_id: &str,
    ) -> Result<SharedMajikKey, MajikLicenseAdapterError> {
        let account = (self.resolve_key)(subject_id).ok_or_else(|| {
            MajikLicenseAuthorizationError::new(
                "No local MajikKey is configured for the requested subject",
            )
        })?;
        Ok(account)
    }
}

impl<R> MajikKeyProvider for MajikKeyProviderAdapter<R>
where
    R: Fn(&str) -> Option<SharedMajikKey>,
{
    fn get_subject_key_bindings(
        &self,
        subject_id: &str,
    ) -> Result<Vec<SubjectKeyBinding>, MajikLicenseAdapterError> {
        if subject_id.trim().is_empty() || subject_id.chars().count() > 256 {
            return Err(MajikLicenseInputError::new(
                "subjectId must be a non-empty string of at most 256 characters",
            )
            .into());
        }

        let account = self.resolve_account(subject_id)?;
        let key = account.lock().map_err(|_| {
            MajikLicenseConfigurationError::new("The resolved MajikKey handle is poisoned")
        })?;
        if !key.has_keys(&self.key_ids) {
            return Err(MajikLicensePolicyError::new(
                "The resolved MajikKey does not contain the complete configured signing-key set",
            )
            .into());
        }

        let mut keys = Vec::with_capacity(self.key_ids.len());
        for (key_id, algorithm_id) in self.key_ids.iter().zip(&self.algorithm_ids) {
            let public_key = key.get_public_key(*key_id).map_err(|error| {
                crypto_cause(
                    format!("Unable to read public key for {algorithm_id}"),
                    error,
                )
            })?;
            keys.push(PublicKeyDescriptor {
                key_id: algorithm_id.clone(),
                algorithm_id: algorithm_id.clone(),
                encoding: PublicKeyEncoding::Base64Url,
                public_key: URL_SAFE_NO_PAD.encode(public_key),
            });
        }

        // A local key lookup is not proof of enrollment. Do not fabricate provenance.
        Ok(vec![SubjectKeyBinding {
            fingerprint: key.fingerprint().to_owned(),
            keys,
            enrolled_at: None,
            enrollment_proof_id: None,
        }])
    }

    fn sign(
        &self,
        request: &LocalSignatureRequest,
    ) -> Result<Vec<LocalSignatureComponent>, MajikLicenseAdapterError> {
        if request.subject_id.trim().is_empty()
            || request.subject_id.chars().count() > 256
            || request.key_fingerprint.trim().is_empty()
            || request.key_fingerprint.chars().count() > 256
        {
            return Err(MajikLicenseInputError::new(
                "Local signature identity fields must be non-empty bounded strings",
            )
            .into());
        }
        if request.message.len() > 16 * 1024 * 1024 {
            return Err(MajikLicenseInputError::new(
                "Local signature message exceeds the configured adapter limit",
            )
            .into());
        }
        let requested = resolve_signature_algorithms(
            Some(&request.required_algorithms),
            self.allow_experimental,
        )?;
        if requested
            .iter()
            .any(|algorithm| !self.algorithm_ids.contains(algorithm))
        {
            return Err(MajikLicensePolicyError::new(
                "The requested signing algorithms are not part of this provider's advertised key binding",
            )
            .into());
        }

        let key_ids = requested
            .iter()
            .map(|algorithm| {
                KeyId::parse(algorithm).ok_or_else(|| {
                    MajikLicensePolicyError::new(format!(
                        "No Majik Key identifier is registered for {algorithm}"
                    ))
                    .into()
                })
            })
            .collect::<Result<Vec<_>, MajikLicenseAdapterError>>()?;

        let account = self.resolve_account(&request.subject_id)?;
        let key = account.lock().map_err(|_| {
            MajikLicenseConfigurationError::new("The resolved MajikKey handle is poisoned")
        })?;
        if key.fingerprint() != request.key_fingerprint {
            return Err(MajikLicenseAuthorizationError::new(
                "The resolved MajikKey fingerprint does not match the requested subject key binding",
            )
            .into());
        }
        if key.is_locked() {
            return Err(MajikLicenseCryptoError::new(
                "The resolved MajikKey is locked; unlock it before signing",
            )
            .into());
        }
        if !key.has_keys(&key_ids) {
            return Err(MajikLicensePolicyError::new(
                "The resolved MajikKey is missing one or more required signing algorithms",
            )
            .into());
        }

        let mut components = Vec::with_capacity(requested.len());
        for (algorithm_id, key_id) in requested.iter().zip(key_ids) {
            let pair = key.get_keypair(key_id).map_err(|error| {
                crypto_cause(
                    format!("Unable to obtain the local signing handle for {algorithm_id}"),
                    error,
                )
            })?;
            if pair.purpose() != KeyPurpose::Signature || pair.algorithm() != key_id {
                return Err(MajikLicenseCryptoError::new(format!(
                    "MajikKeypair purpose or algorithm does not match {algorithm_id}"
                ))
                .into());
            }

            // MajikKeypair::private returns a zeroizing copy. It is never returned
            // from the adapter and is dropped immediately after the primitive call.
            let private_key = pair.private().map_err(|error| {
                crypto_cause(
                    format!("Unable to access the local signing key for {algorithm_id}"),
                    error,
                )
            })?;
            let signature =
                MajikSignatureHandler::sign(algorithm_id, &request.message, private_key.as_slice())
                    .map_err(|error| {
                        crypto_cause(
                            format!("Unable to create the local {algorithm_id} signature"),
                            error,
                        )
                    })?;
            components.push(LocalSignatureComponent {
                key_id: algorithm_id.clone(),
                algorithm_id: algorithm_id.clone(),
                signature: URL_SAFE_NO_PAD.encode(signature),
            });
        }

        Ok(components)
    }
}
