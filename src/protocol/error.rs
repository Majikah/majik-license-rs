//! Typed errors for protocol dispatch, handler execution, and model construction.
use crate::core::errors::{
    MajikLicenseCodecError, MajikLicenseConfigurationError, MajikLicenseInputError,
    MajikLicenseLimitError, MajikLicenseParseError, MajikLicenseSchemaError,
    MajikLicenseUnsupportedVersionError,
};
use crate::core::limits::LicenseLimitsError;
use crate::core::validation::error::CoreValidationError;
use std::{error::Error as StdError, fmt};

/// Stable error boundary shared by version-neutral protocol and factory APIs.
#[derive(Debug)]
pub enum ProtocolError {
    Input(MajikLicenseInputError),
    Parse(MajikLicenseParseError),
    Limit(MajikLicenseLimitError),
    Schema(MajikLicenseSchemaError),
    Configuration(MajikLicenseConfigurationError),
    UnsupportedVersion(MajikLicenseUnsupportedVersionError),
    Validation(CoreValidationError),
    Codec(MajikLicenseCodecError),
}
impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(e) => fmt::Display::fmt(e, f),
            Self::Parse(e) => fmt::Display::fmt(e, f),
            Self::Limit(e) => fmt::Display::fmt(e, f),
            Self::Schema(e) => fmt::Display::fmt(e, f),
            Self::Configuration(e) => fmt::Display::fmt(e, f),
            Self::UnsupportedVersion(e) => fmt::Display::fmt(e, f),
            Self::Validation(e) => fmt::Display::fmt(e, f),
            Self::Codec(e) => fmt::Display::fmt(e, f),
        }
    }
}
impl StdError for ProtocolError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Input(e) => Some(e),
            Self::Parse(e) => Some(e),
            Self::Limit(e) => Some(e),
            Self::Schema(e) => Some(e),
            Self::Configuration(e) => Some(e),
            Self::UnsupportedVersion(e) => Some(e),
            Self::Validation(e) => Some(e),
            Self::Codec(e) => Some(e),
        }
    }
}
impl From<MajikLicenseInputError> for ProtocolError {
    fn from(e: MajikLicenseInputError) -> Self {
        Self::Input(e)
    }
}
impl From<MajikLicenseParseError> for ProtocolError {
    fn from(e: MajikLicenseParseError) -> Self {
        Self::Parse(e)
    }
}
impl From<MajikLicenseLimitError> for ProtocolError {
    fn from(e: MajikLicenseLimitError) -> Self {
        Self::Limit(e)
    }
}
impl From<MajikLicenseSchemaError> for ProtocolError {
    fn from(e: MajikLicenseSchemaError) -> Self {
        Self::Schema(e)
    }
}
impl From<MajikLicenseConfigurationError> for ProtocolError {
    fn from(e: MajikLicenseConfigurationError) -> Self {
        Self::Configuration(e)
    }
}
impl From<MajikLicenseUnsupportedVersionError> for ProtocolError {
    fn from(e: MajikLicenseUnsupportedVersionError) -> Self {
        Self::UnsupportedVersion(e)
    }
}
impl From<CoreValidationError> for ProtocolError {
    fn from(e: CoreValidationError) -> Self {
        Self::Validation(e)
    }
}
impl From<MajikLicenseCodecError> for ProtocolError {
    fn from(e: MajikLicenseCodecError) -> Self {
        Self::Codec(e)
    }
}
impl From<LicenseLimitsError> for ProtocolError {
    fn from(e: LicenseLimitsError) -> Self {
        match e {
            LicenseLimitsError::Input(e) => Self::Input(e),
            LicenseLimitsError::Limit(e) => Self::Limit(e),
        }
    }
}
