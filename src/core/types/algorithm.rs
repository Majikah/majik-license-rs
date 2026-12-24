//! Signature algorithm policy contracts shared by issuer and verifier flows.

use serde::{Deserialize, Serialize};

/// Identifier of a signature algorithm registered by Majik Signature.
pub type AlgorithmId = String;

/// Issuer-selected signature algorithms and explicit opt-in for experimental algorithms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SignatureAlgorithmPolicy {
    /// Majik Signature's Hybrid Standard is used when algorithms are omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithms: Option<Vec<AlgorithmId>>,
    /// Experimental algorithms are rejected unless the issuer explicitly opts in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_experimental: Option<bool>,
}

/// Provenance of a resolved signature policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignaturePolicyMode {
    #[serde(rename = "issuer")]
    Issuer,
}

/// Required semantics for the resolved algorithm set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignaturePolicySemantics {
    #[serde(rename = "all-required")]
    AllRequired,
}

/// Normalized all-required algorithm policy fixed by the issuer for one license envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedSignatureAlgorithmPolicy {
    pub algorithms: Vec<AlgorithmId>,
    pub mode: SignaturePolicyMode,
    pub semantics: SignaturePolicySemantics,
}
