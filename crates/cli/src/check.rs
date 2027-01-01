use crate::{MAX_CONFIG, Result, output, read};
use clap::{Parser, Subcommand};
use evidence::ldap;
use linux::files;
use policy::{Group, schema::MAX_DOCUMENT};
use reconcile::{config::Config, preview::Preview};
use serde_json::json;
use std::path::PathBuf;

/// Validate a local file or compare explicitly supplied migration cases offline.
#[derive(Parser)]
pub struct Options {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Validate exactly one complete schema 3 group and summarize risks.
    Policy { file: PathBuf },
    /// Validate the versioned installation configuration.
    Config { file: PathBuf },
    /// Validate a provider mapping and calculate its authority fingerprint.
    Provider { file: PathBuf },
    /// Compare the legacy inventory to a shadow configuration and evidence.
    Preview { file: PathBuf },
}

pub async fn start(options: Options) -> Result<()> {
    match options.command {
        Command::Policy { file } => {
            let group = Group::parse(&files::read(&file, MAX_DOCUMENT, None, false)?)?;
            let warnings: Vec<_> = group.rules().iter().flat_map(|r| r.warnings()).collect();
            output(
                &json!({"valid":true,"schema_version":3,"rules":group.rules().len(),"warnings":warnings}),
            )
        }
        Command::Provider { file } => {
            let config: ldap::Config = read(&file, MAX_CONFIG, None, false)?;
            config.validate()?;
            output(
                &json!({"valid":true,"provider":config.provider,"authority":config.authority()?}),
            )
        }
        Command::Config { file } => {
            let config: Config = read(&file, MAX_CONFIG, None, false)?;
            config.validate()?;
            output(&json!({"valid":true,"schema":1,"mode":config.mode}))
        }
        Command::Preview { file } => {
            let preview: Preview = read(&file, crate::MAX_BATCH, None, false)?;
            output(&preview.run()?)
        }
    }
}
