//! Version-neutral protocol contracts, strict version dispatch, and V1 implementation.
pub mod descriptor;
pub mod dispatch;
pub mod error;
pub mod handler;
pub mod v1;
pub use descriptor::ProtocolVersionDescriptor;
pub use dispatch::{MajikLicenseProtocolDispatcher, RegisteredProtocolHandler};
pub use error::ProtocolError;
pub use handler::{ProtocolHandler, ProtocolModelContext, V1PayloadCanonicalizer};
