//! Structured SDK errors with stable machine-readable identity.
//!
//! Error messages and caller-provided safe context must never contain secrets.
//! Causes are retained for diagnostics but are intentionally omitted from Debug output.

use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// Available cases in this MJKLIC SDK type.
pub enum MajikLicenseErrorCategory {
    /// The `Input` case of this protocol type.
    Input,
    /// The `Parse` case of this protocol type.
    Parse,
    /// The `Limit` case of this protocol type.
    Limit,
    /// The `Schema` case of this protocol type.
    Schema,
    /// The `Configuration` case of this protocol type.
    Configuration,
    /// The `Crypto` case of this protocol type.
    Crypto,
    /// The `Trust` case of this protocol type.
    Trust,
    /// The `Signature` case of this protocol type.
    Signature,
    /// The `Policy` case of this protocol type.
    Policy,
    /// The `Validity` case of this protocol type.
    Validity,
    /// The `Device` case of this protocol type.
    Device,
    /// The `Revocation` case of this protocol type.
    Revocation,
    /// The `Authorization` case of this protocol type.
    Authorization,
    /// The `Verification` case of this protocol type.
    Verification,
    /// The `UnsupportedVersion` case of this protocol type.
    UnsupportedVersion,
    /// The `NotImplemented` case of this protocol type.
    NotImplemented,
}

impl MajikLicenseErrorCategory {
    /// Perform this operation and return a typed result or error.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Input => "INPUT",
            Self::Parse => "PARSE",
            Self::Limit => "LIMIT",
            Self::Schema => "SCHEMA",
            Self::Configuration => "CONFIGURATION",
            Self::Crypto => "CRYPTO",
            Self::Trust => "TRUST",
            Self::Signature => "SIGNATURE",
            Self::Policy => "POLICY",
            Self::Validity => "VALIDITY",
            Self::Device => "DEVICE",
            Self::Revocation => "REVOCATION",
            Self::Authorization => "AUTHORIZATION",
            Self::Verification => "VERIFICATION",
            Self::UnsupportedVersion => "UNSUPPORTED_VERSION",
            Self::NotImplemented => "NOT_IMPLEMENTED",
        }
    }
}

/// Primitive value permitted in safe, non-secret error context.
#[derive(Debug, Clone, PartialEq)]
pub enum SafeErrorValue {
    String(String),
    Number(serde_json::Number),
    Bool(bool),
}

impl From<String> for SafeErrorValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}
impl From<&str> for SafeErrorValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}
impl From<bool> for SafeErrorValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}
impl From<usize> for SafeErrorValue {
    fn from(value: usize) -> Self {
        Self::Number(serde_json::Number::from(value as u64))
    }
}
impl From<u64> for SafeErrorValue {
    fn from(value: u64) -> Self {
        Self::Number(serde_json::Number::from(value))
    }
}
impl From<i64> for SafeErrorValue {
    fn from(value: i64) -> Self {
        Self::Number(serde_json::Number::from(value))
    }
}

impl TryFrom<f64> for SafeErrorValue {
    type Error = &'static str;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        serde_json::Number::from_f64(value)
            .map(Self::Number)
            .ok_or("error context numbers must be finite")
    }
}

/// Data and configuration for safe error context.
pub type SafeErrorContext = BTreeMap<String, SafeErrorValue>;

/// Optional cause and safe context supplied when constructing an SDK error.
#[derive(Default)]
pub struct MajikLicenseErrorOptions {
    /// Value for `cause` in this MJKLIC SDK type.
    pub cause: Option<Box<dyn StdError + Send + Sync + 'static>>,
    /// Value for `context` in this MJKLIC SDK type.
    pub context: Option<SafeErrorContext>,
}

/// Base error carrying stable code/category metadata and an optional source cause.
pub struct MajikLicenseError {
    message: String,
    code: String,
    category: MajikLicenseErrorCategory,
    context: Option<SafeErrorContext>,
    cause: Option<Box<dyn StdError + Send + Sync + 'static>>,
}

impl MajikLicenseError {
    /// Create or configure this codec, error, or provider value.
    pub fn new(
        message: impl Into<String>,
        code: impl Into<String>,
        category: MajikLicenseErrorCategory,
        options: MajikLicenseErrorOptions,
    ) -> Self {
        Self {
            message: message.into(),
            code: code.into(),
            category,
            context: options.context,
            cause: options.cause,
        }
    }

    /// Perform this operation and return a typed result or error.
    pub fn message(&self) -> &str {
        &self.message
    }
    /// Perform this operation and return a typed result or error.
    pub fn code(&self) -> &str {
        &self.code
    }
    /// Perform this operation and return a typed result or error.
    pub const fn category(&self) -> MajikLicenseErrorCategory {
        self.category
    }
    /// Perform this operation and return a typed result or error.
    pub fn context(&self) -> Option<&SafeErrorContext> {
        self.context.as_ref()
    }
}

impl fmt::Display for MajikLicenseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

// Do not print causes or context automatically: either may contain values that
// the caller should not expose in logs. Context remains available explicitly.
impl fmt::Debug for MajikLicenseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MajikLicenseError")
            .field("message", &self.message)
            .field("code", &self.code)
            .field("category", &self.category.as_str())
            .finish()
    }
}

impl StdError for MajikLicenseError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.cause
            .as_deref()
            .map(|cause| cause as &(dyn StdError + 'static))
    }
}
