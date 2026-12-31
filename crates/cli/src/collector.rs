use crate::{COLLECTOR, Failure, HISTORY, MAX_BATCH, RECONCILER, Result, event, identity, service};
use clap::{Parser, Subcommand};
use evidence::{
    binding::{
        self, Facts,
        sample::{Episodes, Sample},
    },
    radius::{Checkpoint, Journal, JournalError},
};
use linux::{clock, files, ipc};
use policy::timing::Profile;
use reconcile::{config::Installation, engine::Collection, state::Store};
use serde::{Deserialize, Serialize};
use std::{path::Path, time::Duration};
use tokio::time::{Instant, sleep_until};

const JOURNAL: &str = "/run/lanrith-radius";
const FACTS: &str = "/run/lanrith-policy/facts.json";

#[derive(Parser)]
pub struct Options {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Follow the authenticated accounting and owner evidence feeds.
    Serve,
    /// Run the single reconciliation owner under its dedicated identity.
    Reconcile,
    /// Initialize an empty durable history. Refuses existing state.
    Initialize {
        #[arg(long)]
        epoch: u64,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Update {
    Resume {},
    Evidence(Box<Collection>),
    Unavailable {},
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ack {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<Checkpoint>,
}

async fn notify(server: u32, message: Update, budget: Duration) -> Result<Ack> {
    let ack: Ack = ipc::request(
        ipc::COLLECTION,
        server,
        &message,
        MAX_BATCH,
        MAX_BATCH,
        budget,
    )
    .await?;
    if !ack.accepted {
        return Err(Failure::Refused);
    }
    Ok(ack)
}

fn evidence(
    site: &Installation,
    profile: Profile,
    journal: &mut Journal,
    episodes: &mut Episodes,
) -> Result<Collection> {
    // A pending Stop or loss of ownership immediately after this anchor
    // cannot be masked by a late reply or a delayed publication.
    let mut anchor = clock::trusted(profile)?;
    let raw = files::read(Path::new(FACTS), MAX_BATCH, Some(0), true)?;
    let value = policy::strict::object(&raw, MAX_BATCH)?;
    let replay = journal.poll(Path::new(JOURNAL), clock::trusted(profile)?)?;
    let now = clock::trusted(profile)?;
    let topology = site.topology.index()?;
    let facts: Facts = if value["schema"] == 2 {
        let sample: Sample = serde_json::from_value(value).map_err(|_| Failure::Mismatch)?;
        if sample.before.sampled.boot_ms < anchor.boot_ms {
            anchor = sample.before.sampled;
        }
        episodes.correlate(&topology, sample, replay, now, profile)?
    } else {
        serde_json::from_value(value).map_err(|_| Failure::Mismatch)?
    };
    let verified = binding::verify(&topology, &facts, replay, now, profile)?;
    let mut issues = verified
        .issues
        .into_iter()
        .map(|(issue, count)| (issue.to_string(), count))
        .collect::<std::collections::BTreeMap<_, _>>();
    for (name, count) in [
        ("skew", replay.skew_count),
        ("uncorrelated", replay.uncorrelated_count),
    ] {
        if count > 0 {
            issues.insert(name.into(), count as usize);
        }
    }
    Ok(Collection {
        schema: 1,
        topology_generation: facts.topology_generation,
        facts_sequence: facts.sequence,
        anchor,
        checkpoint: journal.checkpoint()?.clone(),
        bindings: verified.bindings,
        issues,
    })
}

async fn follow(
    site: &Installation,
    profile: Profile,
    server: u32,
    interval: Duration,
) -> Result<()> {
    let restart = clock::trusted(profile)?;
    let ack = notify(server, Update::Resume {}, interval * 2).await?;
    let mut journal = Journal::open(Path::new(JOURNAL), restart.utc_ms, ack.checkpoint)?;
    let mut episodes = Episodes::default();
    let mut sent = None;
    loop {
        let start = Instant::now();
        match evidence(site, profile, &mut journal, &mut episodes) {
            Ok(batch) => {
                let stamp = (batch.anchor.boot_ms, batch.checkpoint.cursor);
                if sent != Some(stamp) {
                    notify(server, Update::Evidence(Box::new(batch)), interval * 2).await?;
                    sent = Some(stamp);
                }
            }
            Err(Failure::Journal(JournalError::Busy)) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
            Err(error) => {
                let _ = notify(server, Update::Unavailable {}, interval).await;
                return Err(error);
            }
        }
        sleep_until(start + interval).await;
    }
}

async fn serve() -> Result<()> {
    let Some(config) = service(COLLECTOR)? else {
        return Ok(());
    };
    let profile = config.validate()?.ok_or(Failure::Mode)?;
    let site = config.installation.ok_or(Failure::Mode)?;
    let server = files::account(RECONCILER)?;
    let interval = Duration::from_millis((site.timing.withdrawal_ms / 6).clamp(20, 250));
    let mut faults = 0_u64;
    loop {
        if let Err(error) = follow(&site, profile, server, interval).await {
            faults = faults.saturating_add(1);
            if faults.is_power_of_two() {
                event(&error.to_string(), faults)
            }
        }
        tokio::time::sleep(interval + Duration::from_millis(clock::boot_ms() % 51)).await;
    }
}

pub async fn start(options: Options) -> Result<()> {
    match options.command {
        Command::Serve => serve().await,
        Command::Reconcile => crate::owner::serve().await,
        Command::Initialize { epoch } => {
            identity(RECONCILER)?;
            Store::initialize(Path::new(HISTORY), epoch)?;
            Ok(())
        }
    }
}
