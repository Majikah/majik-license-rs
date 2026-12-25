//! Local Majik Key handle and public-key provider adapter.

mod provider;
mod types;

pub use provider::{MajikKeyProviderAdapter, SharedMajikKey};
pub use types::{
    LocalSignatureComponent, LocalSignaturePurpose, LocalSignatureRequest, MajikKeyProvider,
    MajikKeyProviderAdapterOptions,
};
