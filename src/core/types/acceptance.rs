//! Recipient acceptance and subject proof policy discriminated unions.

use serde::{Deserialize, Serialize};

/// Controls how many license subjects must sign acceptance before issuer finalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum RecipientAcceptancePolicy {
    None,
    All,
    Threshold { threshold: u64 },
}

/// Controls whether a subject key is enrolled at issuance or proves current control later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum SubjectProofPolicy {
    None,
    Enrollment,
    Session { max_age_seconds: u64 },
}
