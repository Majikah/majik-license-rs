//! Optional, provider-neutral command-line API. This module stays empty unless the
//! cli feature is enabled, so default library users do not compile CLI dependencies.

#[cfg(feature = "cli")]
pub mod io;
#[cfg(feature = "cli")]
pub mod lifecycle;
#[cfg(feature = "cli")]
pub mod operations;
#[cfg(feature = "cli")]
pub mod program;
#[cfg(feature = "cli")]
pub mod provider;
#[cfg(feature = "cli")]
pub mod types;

#[cfg(feature = "cli")]
pub use lifecycle::{
    create_lifecycle_cli_handlers, CliIssuerResolverRequest, CliRecipientContext,
    CliRecipientResolverRequest, CliVerifier, CliVerifierResolverRequest, LifecycleCliDependencies,
    LifecycleCliHandlers,
};
#[cfg(feature = "cli")]
pub use operations::DefaultCliHandlers;
#[cfg(feature = "cli")]
pub use program::{command, main, run_program};
#[cfg(feature = "cli")]
pub use provider::{
    dispatch_provider_request, load_cli_handlers, serve_cli_provider_stdio,
    validate_provider_handshake, ProcessCliHandlers, ProviderHandshake, PROVIDER_ARGUMENT,
    PROVIDER_PROTOCOL, PROVIDER_PROTOCOL_VERSION, PROVIDER_EXECUTION_TIMEOUT, PROVIDER_EXECUTION_TIMEOUT,
};
#[cfg(feature = "cli")]
pub use types::*;
