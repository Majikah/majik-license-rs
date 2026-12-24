//! Immutable validated unsigned MJKLIC drafts.

use crate::core::limits::{resolve_license_limits, LicenseLimits, LicenseLimitsOverrides};
use crate::core::types::license_metadata::LicenseMetadata;
use crate::core::types::payload::LicensePayloadV1;
use crate::core::validation::error::CoreValidationError;
use crate::core::validation::metadata::validate_license_metadata_with_limits;
use crate::core::validation::payload::validate_license_payload_v1_with_limits;
use serde_json::Value;

/// Validated unsigned issuer input. A draft is not a license and grants no rights.
///
/// Fields are private and getters return shared references, so callers cannot
/// mutate the model after validation. Replacement methods return a new draft.
#[derive(Debug, Clone, PartialEq)]
pub struct MajikLicenseDraft {
    payload: LicensePayloadV1,
    metadata: Option<LicenseMetadata>,
    limits: LicenseLimits,
}

impl MajikLicenseDraft {
    /// Validate and create an unsigned draft.
    pub fn create(
        input: &Value,
        overrides: Option<&LicenseLimitsOverrides>,
    ) -> Result<Self, CoreValidationError> {
        let limits = resolve_license_limits(overrides)?;
        Self::create_with_resolved_limits(input, limits)
    }

    pub(crate) fn create_with_resolved_limits(
        input: &Value,
        limits: LicenseLimits,
    ) -> Result<Self, CoreValidationError> {
        let payload = validate_license_payload_v1_with_limits(input, &limits)?;
        Ok(Self {
            payload,
            metadata: None,
            limits,
        })
    }

    /// Return the normalized, validated payload.
    pub fn payload(&self) -> &LicensePayloadV1 {
        &self.payload
    }

    /// Return optional unsigned display metadata.
    pub fn metadata(&self) -> Option<&LicenseMetadata> {
        self.metadata.as_ref()
    }

    /// Return a new draft with replacement validated claims, retaining metadata and limits.
    pub fn with_payload(&self, input: &Value) -> Result<Self, CoreValidationError> {
        let payload = validate_license_payload_v1_with_limits(input, &self.limits)?;
        Ok(Self {
            payload,
            metadata: self.metadata.clone(),
            limits: self.limits,
        })
    }

    /// Return a new draft with replacement metadata. None removes metadata.
    pub fn with_metadata(&self, input: Option<&Value>) -> Result<Self, CoreValidationError> {
        let metadata = input
            .map(|value| validate_license_metadata_with_limits(value, &self.limits))
            .transpose()?;
        Ok(Self {
            payload: self.payload.clone(),
            metadata,
            limits: self.limits,
        })
    }

    /// Return an owned normalized payload value for JSON-facing callers.
    pub fn to_json(&self) -> LicensePayloadV1 {
        self.payload.clone()
    }
}
