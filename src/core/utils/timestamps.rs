//! Canonical MJKLIC V1 timestamp parsing and generation.

use crate::core::errors::MajikLicenseInputError;
use crate::core::validation::guards::{require_canonical_timestamp, ValidationGuardError};
use jiff::Timestamp;
use serde_json::Value;

/// Parse the exact canonical UTC timestamp form before returning a native timestamp.
pub(crate) fn parse_canonical_timestamp(
    value: &str,
    field: &str,
) -> Result<Timestamp, ValidationGuardError> {
    let json = Value::String(value.to_owned());
    let canonical = require_canonical_timestamp(&json, field)?;
    canonical.parse::<Timestamp>().map_err(|error| {
        ValidationGuardError::Input(MajikLicenseInputError::new(format!(
            "{field} is invalid: {error}"
        )))
    })
}

/// Generate the millisecond-precision UTC timestamp used by lifecycle services.
pub(crate) fn current_timestamp() -> String {
    format!("{:.3}", Timestamp::now())
}
