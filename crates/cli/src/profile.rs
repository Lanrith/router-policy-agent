//! Compile and verify the owner contract offline. Reference observations
//! come from a clean lab installation of the signed owner ruleset.
use crate::{Failure, MAX_CONFIG, Result, identity, output, read};
use clap::{Args, Parser, Subcommand};
use evidence::digest;
use linux::{
    files,
    nft::seal::{Seal, fingerprint},
};
use reconcile::config::Config;
use serde_json::json;
use std::{collections::BTreeSet, path::PathBuf};

#[derive(Parser)]
pub struct Options {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Inputs {
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    ruleset: PathBuf,
    #[arg(long)]
    extension: PathBuf,
}
#[derive(Subcommand)]
enum Command {
    /// Create a contract from an independently pinned lab observation.
    Compile {
        #[command(flatten)]
        input: Inputs,
        #[arg(long)]
        kernel_sha256: String,
        #[arg(long, required = true)]
        interface: Vec<String>,
    },
    /// Verify the selected files and topology without kernel access.
    Verify {
        #[command(flatten)]
        input: Inputs,
        #[arg(long)]
        profile: PathBuf,
    },
    /// Inspect the local reference installation without saving or trusting it.
    Inspect,
}

pub async fn start(options: Options) -> Result<()> {
    let (input, existing, reference) = match options.command {
        Command::Inspect => {
            identity("root")?;
            let (generation, kernel) = fingerprint()?;
            return output(&json!({"schema":1,"generation":generation,"kernel_sha256":kernel}));
        }
        Command::Compile {
            input,
            kernel_sha256,
            interface,
        } => {
            let unique: BTreeSet<_> = interface.iter().cloned().collect();
            if unique.len() != interface.len() {
                return Err(Failure::Request);
            }
            (input, None, Some((kernel_sha256, unique)))
        }
        Command::Verify { input, profile } => (input, Some(profile), None),
    };
    let config: Config = read(&input.config, MAX_CONFIG, None, false)?;
    config.validate()?.ok_or(Failure::Mode)?;
    let site = config.installation.ok_or(Failure::Mode)?;
    let rules = files::read(&input.ruleset, 16 * MAX_CONFIG, None, false)?;
    let extension = files::read(&input.extension, 4 * MAX_CONFIG, None, false)?;
    let seal = if let Some(path) = existing {
        read(&path, MAX_CONFIG, None, false)?
    } else {
        let (kernel_sha256, interfaces) = reference.ok_or(Failure::Request)?;
        Seal {
            schema: 1,
            owner_revision: site.owner_revision.clone(),
            topology_generation: site.topology.generation,
            kernel_sha256,
            ruleset_sha256: digest(&rules),
            extension_sha256: digest(&extension),
            interfaces,
        }
    };
    seal.validate(&site, &rules, &extension)?;
    output(&seal)
}
