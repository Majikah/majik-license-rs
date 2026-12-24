//! Typed errors shared by the core validation boundary.

use crate::core::errors::{
    MajikLicenseInputError, MajikLicenseLimitError, MajikLicensePolicyError,
    MajikLicenseSchemaError, MajikLicenseUnsupportedVersionError, MajikLicenseValidityError,
};
use crate::core::limits::LicenseLimitsError;
use crate::core::validation::guards::ValidationGuardError;
use std::error::Error as StdError;
use std::fmt;

/// Stable typed errors produced while validating core MJKLIC domain values.
#[derive(Debug)]
pub enum CoreValidationError {
    Input(MajikLicenseInputError),
    Limit(MajikLicenseLimitError),
    Schema(MajikLicenseSchemaError),
    UnsupportedVersion(MajikLicenseUnsupportedVersionError),
    Policy(MajikLicensePolicyError),
    Validity(MajikLicenseValidityError),
}

impl fmt::Display for CoreValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(error) => fmt::Display::fmt(error, formatter),
            Self::Limit(error) => fmt::Display::fmt(error, formatter),
            Self::Schema(error) => fmt::Display::fmt(error, formatter),
            Self::UnsupportedVersion(error) => fmt::Display::fmt(error, formatter),
            Self::Policy(error) => fmt::Display::fmt(error, formatter),
            Self::Validity(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl StdError for CoreValidationError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Input(error) => Some(error),
            Self::Limit(error) => Some(error),
            Self::Schema(error) => Some(error),
            Self::UnsupportedVersion(error) => Some(error),
            Self::Policy(error) => Some(error),
            Self::Validity(error) => Some(error),
        }
    }
}

impl From<MajikLicenseInputError> for CoreValidationError {
    fn from(error: MajikLicenseInputError) -> Self {
        Self::Input(error)
    }
}
impl From<MajikLicenseLimitError> for CoreValidationError {
    fn from(error: MajikLicenseLimitError) -> Self {
        Self::Limit(error)
    }
}
impl From<MajikLicenseSchemaError> for CoreValidationError {
    fn from(error: MajikLicenseSchemaError) -> Self {
        Self::Schema(error)
    }
}
impl From<MajikLicenseUnsupportedVersionError> for CoreValidationError {
    fn from(error: MajikLicenseUnsupportedVersionError) -> Self {
        Self::UnsupportedVersion(error)
    }
}
impl From<MajikLicensePolicyError> for CoreValidationError {
    fn from(error: MajikLicensePolicyError) -> Self {
        Self::Policy(error)
    }
}
impl From<MajikLicenseValidityError> for CoreValidationError {
    fn from(error: MajikLicenseValidityError) -> Self {
        Self::Validity(error)
    }
}

impl From<ValidationGuardError> for CoreValidationError {
    fn from(error: ValidationGuardError) -> Self {
        match error {
            ValidationGuardError::Input(error) => Self::Input(error),
            ValidationGuardError::Limit(error) => Self::Limit(error),
        }
    }
}

impl From<LicenseLimitsError> for CoreValidationError {
    fn from(error: LicenseLimitsError) -> Self {
        match error {
            LicenseLimitsError::Input(error) => Self::Input(error),
            LicenseLimitsError::Limit(error) => Self::Limit(error),
        }
    }
}

/// Construct an input error without exposing the input value.
pub(crate) fn invalid_input(message: impl Into<String>) -> CoreValidationError {
    MajikLicenseInputError::new(message).into()
}

/// Construct a schema error for a malformed protocol/schema identifier.
pub(crate) fn invalid_schema(message: impl Into<String>) -> CoreValidationError {
    MajikLicenseSchemaError::new(message).into()
}

/// Construct a policy error for a structurally valid but conflicting policy.
pub(crate) fn policy_error(message: impl Into<String>) -> CoreValidationError {
    MajikLicensePolicyError::new(message).into()
}

/// Construct an input-limit error.
pub(crate) fn limit_error(message: impl Into<String>) -> CoreValidationError {
    MajikLicenseLimitError::new(message).into()
}
