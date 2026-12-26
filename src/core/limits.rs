//! Protocol hard ceilings and application-configurable stricter input limits.

use crate::core::errors::{
    MajikLicenseErrorOptions, MajikLicenseInputError, MajikLicenseLimitError, SafeErrorContext,
    SafeErrorValue,
};
use serde_json::Value;
use std::error::Error as StdError;
use std::fmt;

pub(crate) const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LicenseLimits {
    max_document_bytes: usize,
    max_payload_bytes: usize,
    max_subjects: usize,
    max_signature_proofs: usize,
    max_entitlements_per_collection: usize,
    max_metadata_string_bytes: usize,
    max_nesting_depth: usize,
    max_extensions: usize,
    max_nodes: usize,
}

impl LicenseLimits {
    pub const fn max_document_bytes(&self) -> usize {
        self.max_document_bytes
    }
    pub const fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }
    pub const fn max_subjects(&self) -> usize {
        self.max_subjects
    }
    pub const fn max_signature_proofs(&self) -> usize {
        self.max_signature_proofs
    }
    pub const fn max_entitlements_per_collection(&self) -> usize {
        self.max_entitlements_per_collection
    }
    pub const fn max_metadata_string_bytes(&self) -> usize {
        self.max_metadata_string_bytes
    }
    pub const fn max_nesting_depth(&self) -> usize {
        self.max_nesting_depth
    }
    pub const fn max_extensions(&self) -> usize {
        self.max_extensions
    }
    pub const fn max_nodes(&self) -> usize {
        self.max_nodes
    }

    /// Intersect two already-validated limit sets without re-entering dynamic configuration.
    pub(crate) fn stricter_than(self, requested: Self) -> Self {
        Self {
            max_document_bytes: self.max_document_bytes.min(requested.max_document_bytes),
            max_payload_bytes: self.max_payload_bytes.min(requested.max_payload_bytes),
            max_subjects: self.max_subjects.min(requested.max_subjects),
            max_signature_proofs: self
                .max_signature_proofs
                .min(requested.max_signature_proofs),
            max_entitlements_per_collection: self
                .max_entitlements_per_collection
                .min(requested.max_entitlements_per_collection),
            max_metadata_string_bytes: self
                .max_metadata_string_bytes
                .min(requested.max_metadata_string_bytes),
            max_nesting_depth: self.max_nesting_depth.min(requested.max_nesting_depth),
            max_extensions: self.max_extensions.min(requested.max_extensions),
            max_nodes: self.max_nodes.min(requested.max_nodes),
        }
    }
}

/// Protocol hard ceilings that configured limits can never exceed.
pub const HARD_LICENSE_LIMITS: LicenseLimits = LicenseLimits {
    max_document_bytes: 16 * 1024 * 1024,
    max_payload_bytes: 8 * 1024 * 1024,
    max_subjects: 1_024,
    max_signature_proofs: 1_024,
    max_entitlements_per_collection: 4_096,
    max_metadata_string_bytes: 16 * 1024,
    max_nesting_depth: 16,
    max_extensions: 64,
    max_nodes: 100_000,
};

/// Default bounds applied when no per-SDK or per-factory overrides are supplied.
pub const DEFAULT_LICENSE_LIMITS: LicenseLimits = HARD_LICENSE_LIMITS;

/// Maximum signed subject-session proof age permitted by MJKLIC V1.
pub const MAX_SUBJECT_SESSION_PROOF_AGE_SECONDS: u64 = 24 * 60 * 60;

/// Typed representation of optional application-specific limit overrides.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LicenseLimitsOverrides {
    pub max_document_bytes: Option<u64>,
    pub max_payload_bytes: Option<u64>,
    pub max_subjects: Option<u64>,
    pub max_signature_proofs: Option<u64>,
    pub max_entitlements_per_collection: Option<u64>,
    pub max_metadata_string_bytes: Option<u64>,
    pub max_nesting_depth: Option<u64>,
    pub max_extensions: Option<u64>,
    pub max_nodes: Option<u64>,
}

/// Dynamic configuration ingress for JSON-based hosts. Unknown names and non-safe
/// integers fail as input errors instead of being silently ignored.
pub fn parse_license_limits_overrides(
    value: &Value,
) -> Result<LicenseLimitsOverrides, MajikLicenseInputError> {
    let object = value
        .as_object()
        .ok_or_else(|| MajikLicenseInputError::new("limits must be a plain object"))?;

    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "maxDocumentBytes"
                | "maxPayloadBytes"
                | "maxSubjects"
                | "maxSignatureProofs"
                | "maxEntitlementsPerCollection"
                | "maxMetadataStringBytes"
                | "maxNestingDepth"
                | "maxExtensions"
                | "maxNodes"
        ) {
            return Err(MajikLicenseInputError::new(format!(
                "Unknown license limit: {key}"
            )));
        }
    }

    fn read(
        object: &serde_json::Map<String, Value>,
        key: &str,
    ) -> Result<Option<u64>, MajikLicenseInputError> {
        let Some(value) = object.get(key) else {
            return Ok(None);
        };
        let Some(number) = value.as_u64().filter(|number| *number <= MAX_SAFE_INTEGER) else {
            return Err(MajikLicenseInputError::new(format!(
                "{key} must be a positive safe integer"
            )));
        };
        Ok(Some(number))
    }

    Ok(LicenseLimitsOverrides {
        max_document_bytes: read(object, "maxDocumentBytes")?,
        max_payload_bytes: read(object, "maxPayloadBytes")?,
        max_subjects: read(object, "maxSubjects")?,
        max_signature_proofs: read(object, "maxSignatureProofs")?,
        max_entitlements_per_collection: read(object, "maxEntitlementsPerCollection")?,
        max_metadata_string_bytes: read(object, "maxMetadataStringBytes")?,
        max_nesting_depth: read(object, "maxNestingDepth")?,
        max_extensions: read(object, "maxExtensions")?,
        max_nodes: read(object, "maxNodes")?,
    })
}

#[derive(Debug)]
pub enum LicenseLimitsError {
    Input(MajikLicenseInputError),
    Limit(MajikLicenseLimitError),
}

impl fmt::Display for LicenseLimitsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(error) => fmt::Display::fmt(error, formatter),
            Self::Limit(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl StdError for LicenseLimitsError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Input(error) => Some(error),
            Self::Limit(error) => Some(error),
        }
    }
}

impl From<MajikLicenseInputError> for LicenseLimitsError {
    fn from(error: MajikLicenseInputError) -> Self {
        Self::Input(error)
    }
}

fn resolve_value(
    name: &'static str,
    requested: Option<u64>,
    default: usize,
    maximum: usize,
) -> Result<usize, LicenseLimitsError> {
    let Some(requested) = requested else {
        return Ok(default);
    };

    if requested == 0 || requested > MAX_SAFE_INTEGER {
        return Err(
            MajikLicenseInputError::new(format!("{name} must be a positive safe integer")).into(),
        );
    }

    if requested > maximum as u64 {
        let mut context = SafeErrorContext::new();
        context.insert("limit".to_owned(), SafeErrorValue::from(name));
        context.insert("requested".to_owned(), SafeErrorValue::from(requested));
        context.insert("maximum".to_owned(), SafeErrorValue::from(maximum));
        return Err(LicenseLimitsError::Limit(
            MajikLicenseLimitError::with_options(
                format!("{name} cannot exceed the protocol hard ceiling"),
                MajikLicenseErrorOptions {
                    cause: None,
                    context: Some(context),
                },
            ),
        ));
    }

    usize::try_from(requested).map_err(|_| {
        MajikLicenseInputError::new(format!("{name} is not supported on this platform")).into()
    })
}

/// Validate overrides and return immutable bounds no greater than the MJKLIC V1 ceilings.
pub fn resolve_license_limits(
    overrides: Option<&LicenseLimitsOverrides>,
) -> Result<LicenseLimits, LicenseLimitsError> {
    let overrides = overrides.copied().unwrap_or_default();

    Ok(LicenseLimits {
        max_document_bytes: resolve_value(
            "maxDocumentBytes",
            overrides.max_document_bytes,
            DEFAULT_LICENSE_LIMITS.max_document_bytes,
            HARD_LICENSE_LIMITS.max_document_bytes,
        )?,
        max_payload_bytes: resolve_value(
            "maxPayloadBytes",
            overrides.max_payload_bytes,
            DEFAULT_LICENSE_LIMITS.max_payload_bytes,
            HARD_LICENSE_LIMITS.max_payload_bytes,
        )?,
        max_subjects: resolve_value(
            "maxSubjects",
            overrides.max_subjects,
            DEFAULT_LICENSE_LIMITS.max_subjects,
            HARD_LICENSE_LIMITS.max_subjects,
        )?,
        max_signature_proofs: resolve_value(
            "maxSignatureProofs",
            overrides.max_signature_proofs,
            DEFAULT_LICENSE_LIMITS.max_signature_proofs,
            HARD_LICENSE_LIMITS.max_signature_proofs,
        )?,
        max_entitlements_per_collection: resolve_value(
            "maxEntitlementsPerCollection",
            overrides.max_entitlements_per_collection,
            DEFAULT_LICENSE_LIMITS.max_entitlements_per_collection,
            HARD_LICENSE_LIMITS.max_entitlements_per_collection,
        )?,
        max_metadata_string_bytes: resolve_value(
            "maxMetadataStringBytes",
            overrides.max_metadata_string_bytes,
            DEFAULT_LICENSE_LIMITS.max_metadata_string_bytes,
            HARD_LICENSE_LIMITS.max_metadata_string_bytes,
        )?,
        max_nesting_depth: resolve_value(
            "maxNestingDepth",
            overrides.max_nesting_depth,
            DEFAULT_LICENSE_LIMITS.max_nesting_depth,
            HARD_LICENSE_LIMITS.max_nesting_depth,
        )?,
        max_extensions: resolve_value(
            "maxExtensions",
            overrides.max_extensions,
            DEFAULT_LICENSE_LIMITS.max_extensions,
            HARD_LICENSE_LIMITS.max_extensions,
        )?,
        max_nodes: resolve_value(
            "maxNodes",
            overrides.max_nodes,
            DEFAULT_LICENSE_LIMITS.max_nodes,
            HARD_LICENSE_LIMITS.max_nodes,
        )?,
    })
}
