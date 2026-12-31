use crate::{Failure, Result, config, helper::contract, identity, output};
use clap::{Parser, Subcommand};
use linux::{control, nft::install};
use reconcile::config::Mode;
use serde_json::json;

#[derive(Parser)]
pub struct Options {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Persistently prevent renewals, even without a running helper.
    Disable,
    /// Require independent confirmation that both generation guards are empty.
    Verify,
    /// Explicitly permit a future fresh start for this reviewed owner revision.
    Arm {
        #[arg(long)]
        owner_revision: String,
    },
}

pub async fn start(options: Options) -> Result<()> {
    identity("root")?;
    // Persist disablement before reading potentially broken configuration.
    // Attempt a verified withdrawal even when the state volume failed.
    // Return failure unless BOTH the durable and kernel operations succeeded.
    let disarmed = matches!(options.command, Command::Disable).then(control::disabled);
    let config = config()?;
    let site = config.installation.as_ref().ok_or(Failure::Mode)?;
    let seal = contract(site)?;
    let readback = match options.command {
        Command::Disable => install::withdraw(&seal)?,
        Command::Verify => install::empty(&seal)?,
        Command::Arm { owner_revision } => {
            if config.mode != Mode::Enforce || owner_revision != site.owner_revision {
                return Err(Failure::Mismatch);
            }
            let proof = install::empty(&seal)?;
            control::arm(&owner_revision)?;
            proof
        }
    };
    if let Some(lock) = disarmed {
        lock?.confirm(&site.owner_revision, &readback)?;
    }
    output(
        &json!({"schema":1,"armed":control::require_arm(&site.owner_revision).is_ok(),
        "installation":readback,"independent_forwarding":"requires_packet_control"}),
    )
}
