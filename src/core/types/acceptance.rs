//! Recipient acceptance and subject proof policy discriminated unions.

use serde::{Deserialize, Serialize};

/// Controls how many license subjects must sign acceptance before issuer finalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
/// Available cases in this MJKLIC SDK type.
pub enum RecipientAcceptancePolicy {
    /// No separate recipient proof is required.
    None,
    /// Every designated recipient must accept before finalization.
    All,
    /// At least the configured number of recipients must accept.
    Threshold { threshold: u64 },
}

/// Controls whether a subject key is enrolled at issuance or proves current control later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
/// Available cases in this MJKLIC SDK type.
pub enum SubjectProofPolicy {
    /// No separate recipient proof is required.
    None,
    /// The subject proves possession of its key during issuance.
    Enrollment,
    /// A fresh subject-session proof is required during use.
    Session { max_age_seconds: u64 },
}
