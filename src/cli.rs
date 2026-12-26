//! Optional executable CLI entry point and embedding API.
//!
//! Enable with Cargo's cli feature. Provider operations are delegated to a
//! trusted host executable or an in-process handler implementation.

pub use crate::cli_core::{
    command, create_lifecycle_cli_handlers, dispatch_provider_request, load_cli_handlers,
    main, run_program, serve_cli_provider_stdio, validate_provider_handshake, AcceptCliOptions,
    CliError, CliIssuerResolverRequest, CliRecipientContext, CliRecipientResolverRequest,
    CliResult, CliVerifier, CliVerifierResolverRequest, CollectCliOptions,
    DefaultCliHandlers, DraftValidateCliOptions, EntitlementsCliOptions, FinalizeCliOptions,
    InspectCliOptions, IssueCliOptions, LifecycleCliDependencies, LifecycleCliHandlers,
    MajikLicenseCliHandlers, ProcessCliHandlers, ProviderHandshake, VerifyCliOptions,
    PROVIDER_ARGUMENT, PROVIDER_PROTOCOL, PROVIDER_PROTOCOL_VERSION,
};
