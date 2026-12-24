//! Optional executable CLI entry-point surface.
//!
//! This module is enabled only by the Cargo feature named `cli`. Provider
//! operations and license lifecycle subcommands are added in the CLI phase.

/// Build the optional command-line application's root command.
///
/// Returning a builder keeps argument parsing under the embedding binary's
/// control while ensuring the optional CLI dependency is exercised only when
/// the `cli` feature is enabled.
pub fn command() -> clap::Command {
    clap::Command::new("majik-license")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Manage cryptographically authenticated Majik software licenses")
}
