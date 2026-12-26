//! Structured verification outcomes and their individual checks.

use crate::core::errors::SafeErrorContext;
use crate::core::types::activation::ActivationStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// Available cases in this MJKLIC protocol type.
pub enum VerificationCheck {
    /// The `Structure` case of this policy or result type.
    Structure,
    /// The `Version` case of this policy or result type.
    Version,
    /// The `IssuerTrust` case of this policy or result type.
    IssuerTrust,
    /// The `IssuerSignature` case of this policy or result type.
    IssuerSignature,
    /// The `AlgorithmPolicy` case of this policy or result type.
    AlgorithmPolicy,
    /// The `RecipientAcceptance` case of this policy or result type.
    RecipientAcceptance,
    /// The `Validity` case of this policy or result type.
    Validity,
    /// The `Audience` case of this policy or result type.
    Audience,
    /// The `Subject` case of this policy or result type.
    Subject,
    /// The `Constraints` case of this policy or result type.
    Constraints,
    /// The `Seal` case of this policy or result type.
    Seal,
    /// The `FinalizationAttestation` case of this policy or result type.
    FinalizationAttestation,
    /// The `Activation` case of this policy or result type.
    Activation,
    /// The `Revocation` case of this policy or result type.
    Revocation,
    /// The `Device` case of this policy or result type.
    Device,
    /// The `Extensions` case of this policy or result type.
    Extensions,
}

impl VerificationCheck {
    /// Perform this operation and return a typed result or error.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Structure => "structure",
            Self::Version => "version",
            Self::IssuerTrust => "issuer-trust",
            Self::IssuerSignature => "issuer-signature",
            Self::AlgorithmPolicy => "algorithm-policy",
            Self::RecipientAcceptance => "recipient-acceptance",
            Self::Validity => "validity",
            Self::Audience => "audience",
            Self::Subject => "subject",
            Self::Constraints => "constraints",
            Self::Seal => "seal",
            Self::FinalizationAttestation => "finalization-attestation",
            Self::Activation => "activation",
            Self::Revocation => "revocation",
            Self::Device => "device",
            Self::Extensions => "extensions",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Available cases in this MJKLIC protocol type.
pub enum VerificationCheckStatus {
    /// The `Passed` case of this policy or result type.
    Passed,
    /// The `Failed` case of this policy or result type.
    Failed,
    /// The `NotApplicable` case of this policy or result type.
    NotApplicable,
}

/// All verifier checks are represented, matching the fixed TypeScript checks record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationChecks {
    /// Value for `structure` as defined by this MJKLIC V1 type.
    pub structure: VerificationCheckStatus,
    /// Value for `version` as defined by this MJKLIC V1 type.
    pub version: VerificationCheckStatus,
    /// Mandatory independent lookup of trusted issuer public keys.
    pub issuer_trust: VerificationCheckStatus,
    /// Value for `issuer_signature` as defined by this MJKLIC V1 type.
    pub issuer_signature: VerificationCheckStatus,
    /// Value for `algorithm_policy` as defined by this MJKLIC V1 type.
    pub algorithm_policy: VerificationCheckStatus,
    /// Value for `recipient_acceptance` as defined by this MJKLIC V1 type.
    pub recipient_acceptance: VerificationCheckStatus,
    /// Signed issuance, not-before, and optional expiry window.
    pub validity: VerificationCheckStatus,
    /// Exact application audience selected by trusted host configuration.
    pub audience: VerificationCheckStatus,
    /// Value for `subject` as defined by this MJKLIC V1 type.
    pub subject: VerificationCheckStatus,
    /// Value for `constraints` as defined by this MJKLIC V1 type.
    pub constraints: VerificationCheckStatus,
    /// Value for `seal` as defined by this MJKLIC V1 type.
    pub seal: VerificationCheckStatus,
    /// Value for `finalization_attestation` as defined by this MJKLIC V1 type.
    pub finalization_attestation: VerificationCheckStatus,
    /// Value for `activation` as defined by this MJKLIC V1 type.
    pub activation: VerificationCheckStatus,
    /// Value for `revocation` as defined by this MJKLIC V1 type.
    pub revocation: VerificationCheckStatus,
    /// Value for `device` as defined by this MJKLIC V1 type.
    pub device: VerificationCheckStatus,
    /// Value for `extensions` as defined by this MJKLIC V1 type.
    pub extensions: VerificationCheckStatus,
}

#[derive(Debug, Clone, PartialEq)]
/// Data and configuration for verification issue.
pub struct VerificationIssue {
    /// Value for `code` as defined by this MJKLIC V1 type.
    pub code: String,
    /// Value for `message` as defined by this MJKLIC V1 type.
    pub message: String,
    /// Value for `check` as defined by this MJKLIC V1 type.
    pub check: VerificationCheck,
    /// Value for `context` as defined by this MJKLIC V1 type.
    pub context: Option<SafeErrorContext>,
}

/// Detailed outcome separates authenticity, finalization, activation, and current usability.
#[derive(Debug, Clone, PartialEq)]
pub struct VerificationResult {
    /// Whether the configured validation and verification checks passed.
    pub valid: bool,
    /// Whether issuer finalization is present and valid.
    pub finalized: bool,
    /// Value for `activation_status` as defined by this MJKLIC V1 type.
    pub activation_status: ActivationStatus,
    /// Whether all current authorization gates pass.
    pub usable: bool,
    /// Individual outcomes for verification stages.
    pub checks: VerificationChecks,
    /// Structured explanations of failed or unavailable checks.
    pub issues: Vec<VerificationIssue>,
}
