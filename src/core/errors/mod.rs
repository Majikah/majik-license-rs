//! Stable error codes, categories, safe context, and typed SDK errors.

mod base;
mod codec;

pub use base::{
    MajikLicenseError, MajikLicenseErrorCategory, MajikLicenseErrorOptions, SafeErrorContext,
    SafeErrorValue,
};
pub use codec::MajikLicenseCodecError;

use crate::core::types::result::VerificationResult;
use std::error::Error as StdError;
use std::fmt;
use std::ops::Deref;

macro_rules! define_error {
    ($name:ident, $code:literal, $category:ident) => {
        /// Public API item.
        pub struct $name(MajikLicenseError);

        impl $name {
            /// Create or configure this codec, error, or provider value.
            pub fn new(message: impl Into<String>) -> Self {
                Self::with_options(message, MajikLicenseErrorOptions::default())
            }

            /// Create or configure this codec, error, or provider value.
            pub fn with_options(
                message: impl Into<String>,
                options: MajikLicenseErrorOptions,
            ) -> Self {
                Self(MajikLicenseError::new(
                    message,
                    $code,
                    MajikLicenseErrorCategory::$category,
                    options,
                ))
            }
        }

        impl Deref for $name {
            type Target = MajikLicenseError;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, formatter)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .debug_tuple(stringify!($name))
                    .field(&self.0)
                    .finish()
            }
        }

        impl StdError for $name {
            fn source(&self) -> Option<&(dyn StdError + 'static)> {
                StdError::source(&self.0)
            }
        }
    };
}

define_error!(MajikLicenseInputError, "INVALID_INPUT", Input);
define_error!(MajikLicenseParseError, "PARSE_FAILED", Parse);
define_error!(MajikLicenseLimitError, "INPUT_LIMIT_EXCEEDED", Limit);
define_error!(MajikLicenseSchemaError, "INVALID_SCHEMA", Schema);
define_error!(
    MajikLicenseConfigurationError,
    "INVALID_CONFIGURATION",
    Configuration
);
define_error!(MajikLicenseCryptoError, "CRYPTO_OPERATION_FAILED", Crypto);
define_error!(MajikLicenseTrustError, "ISSUER_NOT_TRUSTED", Trust);
define_error!(MajikLicenseSignatureError, "SIGNATURE_INVALID", Signature);
define_error!(MajikLicensePolicyError, "POLICY_REJECTED", Policy);
define_error!(
    MajikLicenseValidityError,
    "LICENSE_NOT_CURRENTLY_VALID",
    Validity
);
define_error!(MajikLicenseDeviceError, "DEVICE_PROOF_FAILED", Device);
define_error!(
    MajikLicenseRevocationError,
    "REVOCATION_CHECK_FAILED",
    Revocation
);
define_error!(
    MajikLicenseAuthorizationError,
    "AUTHORIZATION_DENIED",
    Authorization
);
define_error!(
    MajikLicenseUnsupportedVersionError,
    "UNSUPPORTED_VERSION",
    UnsupportedVersion
);
define_error!(
    MajikLicenseNotImplementedError,
    "NOT_IMPLEMENTED",
    NotImplemented
);

/// Verification failure that retains the complete structured verification result.
pub struct MajikLicenseVerificationError {
    inner: MajikLicenseError,
    result: Box<VerificationResult>,
}

impl MajikLicenseVerificationError {
    /// Create or configure this codec, error, or provider value.
    pub fn new(result: VerificationResult) -> Self {
        Self::with_options(result, MajikLicenseErrorOptions::default())
    }

    /// Create or configure this codec, error, or provider value.
    pub fn with_options(result: VerificationResult, options: MajikLicenseErrorOptions) -> Self {
        Self {
            inner: MajikLicenseError::new(
                "MajikLicense verification failed",
                "VERIFICATION_FAILED",
                MajikLicenseErrorCategory::Verification,
                options,
            ),
            result: Box::new(result),
        }
    }

    /// Perform this operation and return a typed result or error.
    pub fn result(&self) -> &VerificationResult {
        self.result.as_ref()
    }
}

impl Deref for MajikLicenseVerificationError {
    type Target = MajikLicenseError;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl fmt::Display for MajikLicenseVerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.inner, formatter)
    }
}

impl fmt::Debug for MajikLicenseVerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MajikLicenseVerificationError")
            .field("error", &self.inner)
            .field("result", &self.result)
            .finish()
    }
}

impl StdError for MajikLicenseVerificationError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        StdError::source(&self.inner)
    }
}
