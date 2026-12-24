//! Codec failures with stable SDK error categories.

use super::{
    MajikLicenseConfigurationError, MajikLicenseInputError, MajikLicenseLimitError,
    MajikLicenseParseError,
};
use std::error::Error as StdError;
use std::fmt;

/// Typed error returned by strict JSON, deterministic CBOR, and container codecs.
#[derive(Debug)]
pub enum MajikLicenseCodecError {
    Input(MajikLicenseInputError),
    Parse(MajikLicenseParseError),
    Limit(MajikLicenseLimitError),
    Configuration(MajikLicenseConfigurationError),
}

impl fmt::Display for MajikLicenseCodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(error) => fmt::Display::fmt(error, formatter),
            Self::Parse(error) => fmt::Display::fmt(error, formatter),
            Self::Limit(error) => fmt::Display::fmt(error, formatter),
            Self::Configuration(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl StdError for MajikLicenseCodecError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Input(error) => Some(error),
            Self::Parse(error) => Some(error),
            Self::Limit(error) => Some(error),
            Self::Configuration(error) => Some(error),
        }
    }
}

impl From<MajikLicenseInputError> for MajikLicenseCodecError {
    fn from(error: MajikLicenseInputError) -> Self {
        Self::Input(error)
    }
}

impl From<MajikLicenseParseError> for MajikLicenseCodecError {
    fn from(error: MajikLicenseParseError) -> Self {
        Self::Parse(error)
    }
}

impl From<MajikLicenseLimitError> for MajikLicenseCodecError {
    fn from(error: MajikLicenseLimitError) -> Self {
        Self::Limit(error)
    }
}

impl From<MajikLicenseConfigurationError> for MajikLicenseCodecError {
    fn from(error: MajikLicenseConfigurationError) -> Self {
        Self::Configuration(error)
    }
}
