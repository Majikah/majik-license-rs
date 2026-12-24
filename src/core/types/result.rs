//! Structured verification outcomes and their individual checks.

use crate::core::errors::SafeErrorContext;
use crate::core::types::activation::ActivationStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerificationCheck {
    Structure,
    Version,
    IssuerTrust,
    IssuerSignature,
    AlgorithmPolicy,
    RecipientAcceptance,
    Validity,
    Audience,
    Subject,
    Constraints,
    Seal,
    FinalizationAttestation,
    Activation,
    Revocation,
    Device,
    Extensions,
}

impl VerificationCheck {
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
pub enum VerificationCheckStatus {
    Passed,
    Failed,
    NotApplicable,
}

/// All verifier checks are represented, matching the fixed TypeScript checks record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationChecks {
    pub structure: VerificationCheckStatus,
    pub version: VerificationCheckStatus,
    pub issuer_trust: VerificationCheckStatus,
    pub issuer_signature: VerificationCheckStatus,
    pub algorithm_policy: VerificationCheckStatus,
    pub recipient_acceptance: VerificationCheckStatus,
    pub validity: VerificationCheckStatus,
    pub audience: VerificationCheckStatus,
    pub subject: VerificationCheckStatus,
    pub constraints: VerificationCheckStatus,
    pub seal: VerificationCheckStatus,
    pub finalization_attestation: VerificationCheckStatus,
    pub activation: VerificationCheckStatus,
    pub revocation: VerificationCheckStatus,
    pub device: VerificationCheckStatus,
    pub extensions: VerificationCheckStatus,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VerificationIssue {
    pub code: String,
    pub message: String,
    pub check: VerificationCheck,
    pub context: Option<SafeErrorContext>,
}

/// Detailed outcome separates authenticity, finalization, activation, and current usability.
#[derive(Debug, Clone, PartialEq)]
pub struct VerificationResult {
    pub valid: bool,
    pub finalized: bool,
    pub activation_status: ActivationStatus,
    pub usable: bool,
    pub checks: VerificationChecks,
    pub issues: Vec<VerificationIssue>,
}
