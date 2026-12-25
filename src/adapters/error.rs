//! Common typed error boundary for first-party cryptographic adapters.

use crate::core::errors::{
    MajikLicenseAuthorizationError, MajikLicenseConfigurationError, MajikLicenseCryptoError,
    MajikLicenseInputError, MajikLicenseLimitError, MajikLicensePolicyError,
    MajikLicenseSignatureError,
};
use std::{error::Error as StdError, fmt};

/// Errors returned by the Majik Key and Majik Signature integration boundaries.
#[derive(Debug)]
pub enum MajikLicenseAdapterError {
    Input(MajikLicenseInputError),
    Limit(MajikLicenseLimitError),
    Configuration(MajikLicenseConfigurationError),
    Authorization(MajikLicenseAuthorizationError),
    Policy(MajikLicensePolicyError),
    Crypto(MajikLicenseCryptoError),
    Signature(MajikLicenseSignatureError),
}

impl fmt::Display for MajikLicenseAdapterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(error) => fmt::Display::fmt(error, formatter),
            Self::Limit(error) => fmt::Display::fmt(error, formatter),
            Self::Configuration(error) => fmt::Display::fmt(error, formatter),
            Self::Authorization(error) => fmt::Display::fmt(error, formatter),
            Self::Policy(error) => fmt::Display::fmt(error, formatter),
            Self::Crypto(error) => fmt::Display::fmt(error, formatter),
            Self::Signature(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl StdError for MajikLicenseAdapterError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Input(error) => Some(error),
            Self::Limit(error) => Some(error),
            Self::Configuration(error) => Some(error),
            Self::Authorization(error) => Some(error),
            Self::Policy(error) => Some(error),
            Self::Crypto(error) => Some(error),
            Self::Signature(error) => Some(error),
        }
    }
}

impl From<MajikLicenseInputError> for MajikLicenseAdapterError {
    fn from(error: MajikLicenseInputError) -> Self {
        Self::Input(error)
    }
}
impl From<MajikLicenseLimitError> for MajikLicenseAdapterError {
    fn from(error: MajikLicenseLimitError) -> Self {
        Self::Limit(error)
    }
}
impl From<MajikLicenseConfigurationError> for MajikLicenseAdapterError {
    fn from(error: MajikLicenseConfigurationError) -> Self {
        Self::Configuration(error)
    }
}
impl From<MajikLicenseAuthorizationError> for MajikLicenseAdapterError {
    fn from(error: MajikLicenseAuthorizationError) -> Self {
        Self::Authorization(error)
    }
}
impl From<MajikLicensePolicyError> for MajikLicenseAdapterError {
    fn from(error: MajikLicensePolicyError) -> Self {
        Self::Policy(error)
    }
}
impl From<MajikLicenseCryptoError> for MajikLicenseAdapterError {
    fn from(error: MajikLicenseCryptoError) -> Self {
        Self::Crypto(error)
    }
}
impl From<MajikLicenseSignatureError> for MajikLicenseAdapterError {
    fn from(error: MajikLicenseSignatureError) -> Self {
        Self::Signature(error)
    }
}

/// Preserve a dependency error as a source without exposing its data by default.
pub(crate) fn crypto_cause<E>(message: impl Into<String>, error: E) -> MajikLicenseAdapterError
where
    E: StdError + Send + Sync + 'static,
{
    crate::core::errors::MajikLicenseCryptoError::with_options(
        message,
        crate::core::errors::MajikLicenseErrorOptions {
            cause: Some(Box::new(error)),
            context: None,
        },
    )
    .into()
}

/// Preserve a dependency validation error as a safe input error.
pub(crate) fn input_cause<E>(message: impl Into<String>, error: E) -> MajikLicenseAdapterError
where
    E: StdError + Send + Sync + 'static,
{
    crate::core::errors::MajikLicenseInputError::with_options(
        message,
        crate::core::errors::MajikLicenseErrorOptions {
            cause: Some(Box::new(error)),
            context: None,
        },
    )
    .into()
}
