//! Shared algorithm normalization for the first-party signing adapters.

use crate::adapters::MajikLicenseAdapterError;
use crate::core::errors::MajikLicensePolicyError;
use majik_key::{algorithm, KeyId, KeyPurpose, KeyStatus};
use majik_signature::{SignatureHandlerRegistry, DEFAULT_SIGNATURE_ALGORITHMS};

/// Resolve and canonicalize an issuer-selected signature algorithm set.
///
/// The Majik Signature registry is authoritative for primitive availability;
/// the Majik Key registry supplies key-purpose and maturity metadata.
pub(crate) fn resolve_signature_algorithms(
    requested: Option<&[String]>,
    allow_experimental: bool,
) -> Result<Vec<String>, MajikLicenseAdapterError> {
    let requested = requested
        .map(<[String]>::to_vec)
        .unwrap_or_else(|| {
            DEFAULT_SIGNATURE_ALGORITHMS
                .iter()
                .map(|algorithm| (*algorithm).to_owned())
                .collect()
        });

    let resolved = SignatureHandlerRegistry::resolve(&requested).map_err(|error| {
        crate::adapters::crypto_cause(
            "The requested signature algorithm set is not supported by the installed Majik Signature registry",
            error,
        )
    })?;

    for algorithm_id in &resolved {
        let key_id = KeyId::parse(algorithm_id).ok_or_else(|| {
            MajikLicensePolicyError::new(format!(
                "No Majik Key identifier is registered for {algorithm_id}"
            ))
        })?;
        let definition = algorithm(key_id);
        if definition.purpose != KeyPurpose::Signature {
            return Err(MajikLicensePolicyError::new(format!(
                "{algorithm_id} is not registered as a signing key"
            ))
            .into());
        }
        match definition.status {
            KeyStatus::Stable => {}
            KeyStatus::Experimental if allow_experimental => {}
            KeyStatus::Experimental => {
                return Err(MajikLicensePolicyError::new(
                    "Experimental signature algorithms require explicit adapter opt-in",
                )
                .into());
            }
            KeyStatus::Reserved | KeyStatus::Unsupported => {
                return Err(MajikLicensePolicyError::new(format!(
                    "{algorithm_id} is not enabled for signing"
                ))
                .into());
            }
        }
    }

    Ok(resolved)
}
