//! Activation state reported independently from document validity and finalization.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationStatus {
    NotRequired,
    Required,
    Activated,
    Invalid,
}

impl ActivationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRequired => "not-required",
            Self::Required => "required",
            Self::Activated => "activated",
            Self::Invalid => "invalid",
        }
    }
}
