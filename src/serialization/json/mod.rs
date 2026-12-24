//! Duplicate-aware strict JSON parsing and normalized serialization.
mod strict_json;

use crate::core::errors::MajikLicenseCodecError;
use crate::core::limits::LicenseLimits;
use serde_json::Value;

pub use strict_json::{StrictJsonCodecV1, StrictJsonDecodeOptions};

/// Injectable strict JSON codec used for secondary interchange and parsing.
pub trait StrictJsonCodec: Send + Sync {
    fn decode(
        &self,
        text: &str,
        options: StrictJsonDecodeOptions,
    ) -> Result<Value, MajikLicenseCodecError>;
    fn encode(&self, value: &Value) -> Result<String, MajikLicenseCodecError>;
}

impl StrictJsonCodec for StrictJsonCodecV1 {
    fn decode(
        &self,
        text: &str,
        options: StrictJsonDecodeOptions,
    ) -> Result<Value, MajikLicenseCodecError> {
        StrictJsonCodecV1::decode(self, text, options)
    }

    fn encode(&self, value: &Value) -> Result<String, MajikLicenseCodecError> {
        StrictJsonCodecV1::encode(self, value)
    }
}

impl StrictJsonDecodeOptions {
    pub const fn with_limits(limits: LicenseLimits) -> Self {
        Self::required(limits)
    }
}
