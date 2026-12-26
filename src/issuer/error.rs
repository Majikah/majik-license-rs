//! Typed error boundary shared by issuer and recipient lifecycle operations.

use crate::adapters::MajikLicenseAdapterError;
use crate::core::errors::{
    MajikLicenseAuthorizationError, MajikLicenseCodecError, MajikLicenseConfigurationError,
    MajikLicenseCryptoError, MajikLicenseInputError, MajikLicenseLimitError,
    MajikLicensePolicyError, MajikLicenseTrustError, MajikLicenseValidityError,
};
use crate::core::validation::error::CoreValidationError;
use crate::protocol::error::ProtocolError;
use std::{error::Error as StdError, fmt};

/// Stable lifecycle error boundary. Provider errors are wrapped without exposing
/// their underlying sensitive context in the rendered message.
#[derive(Debug)]
pub enum MajikLicenseLifecycleError {
    Input(MajikLicenseInputError),
    Limit(MajikLicenseLimitError),
    Configuration(MajikLicenseConfigurationError),
    Authorization(MajikLicenseAuthorizationError),
    Policy(MajikLicensePolicyError),
    Trust(MajikLicenseTrustError),
    Validity(MajikLicenseValidityError),
    Crypto(MajikLicenseCryptoError),
    Validation(CoreValidationError),
    Protocol(ProtocolError),
    Adapter(MajikLicenseAdapterError),
    Codec(MajikLicenseCodecError),
}

impl fmt::Display for MajikLicenseLifecycleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(error) => fmt::Display::fmt(error, formatter),
            Self::Limit(error) => fmt::Display::fmt(error, formatter),
            Self::Configuration(error) => fmt::Display::fmt(error, formatter),
            Self::Authorization(error) => fmt::Display::fmt(error, formatter),
            Self::Policy(error) => fmt::Display::fmt(error, formatter),
            Self::Trust(error) => fmt::Display::fmt(error, formatter),
            Self::Validity(error) => fmt::Display::fmt(error, formatter),
            Self::Crypto(error) => fmt::Display::fmt(error, formatter),
            Self::Validation(error) => fmt::Display::fmt(error, formatter),
            Self::Protocol(error) => fmt::Display::fmt(error, formatter),
            Self::Adapter(error) => fmt::Display::fmt(error, formatter),
            Self::Codec(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl StdError for MajikLicenseLifecycleError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Input(error) => Some(error),
            Self::Limit(error) => Some(error),
            Self::Configuration(error) => Some(error),
            Self::Authorization(error) => Some(error),
            Self::Policy(error) => Some(error),
            Self::Trust(error) => Some(error),
            Self::Validity(error) => Some(error),
            Self::Crypto(error) => Some(error),
            Self::Validation(error) => Some(error),
            Self::Protocol(error) => Some(error),
            Self::Adapter(error) => Some(error),
            Self::Codec(error) => Some(error),
        }
    }
}

macro_rules! from_error {
    ($type:ty, $variant:ident) => {
        impl From<$type> for MajikLicenseLifecycleError {
            fn from(error: $type) -> Self {
                Self::$variant(error)
            }
        }
    };
}

from_error!(MajikLicenseInputError, Input);
from_error!(MajikLicenseLimitError, Limit);
from_error!(MajikLicenseConfigurationError, Configuration);
from_error!(MajikLicenseAuthorizationError, Authorization);
from_error!(MajikLicensePolicyError, Policy);
from_error!(MajikLicenseTrustError, Trust);
from_error!(MajikLicenseValidityError, Validity);
from_error!(MajikLicenseCryptoError, Crypto);
from_error!(CoreValidationError, Validation);
from_error!(ProtocolError, Protocol);
impl From<crate::adapters::majik_signature::JsonCborValueError> for MajikLicenseLifecycleError {
    fn from(error: crate::adapters::majik_signature::JsonCborValueError) -> Self {
        match error {
            crate::adapters::majik_signature::JsonCborValueError::Input(error) => {
                Self::Input(error)
            }
            crate::adapters::majik_signature::JsonCborValueError::Limit(error) => {
                Self::Limit(error)
            }
        }
    }
}

from_error!(MajikLicenseAdapterError, Adapter);
from_error!(MajikLicenseCodecError, Codec);

/// Result type used by issuer and recipient lifecycle APIs.
pub type LifecycleResult<T> = Result<T, MajikLicenseLifecycleError>;
