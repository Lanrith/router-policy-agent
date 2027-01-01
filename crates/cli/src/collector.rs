use crate::{
    COLLECTOR, Failure, HELPER, HISTORY, MAX_BATCH, RECONCILER, Result, event, identity, service,
};
use clap::{Parser, Subcommand};
use evidence::{
    binding::{
        self, Facts,
        sample::{Episodes, Sample},
    },
    radius::{Checkpoint, Journal, JournalError, Position, Recent},
};
use linux::{clock, files, ipc};
use policy::timing::Profile;
use reconcile::{
    config::{Installation, Mode},
    engine::Collection,
    state::Store,
};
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
    Evidence {
        batch: Box<Collection>,
        recent: Recent,
    },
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
) -> Result<(Collection, Recent)> {
    // A pending Stop or loss of ownership immediately after this anchor
    // cannot be masked by a late reply or a delayed publication.
    let mut anchor = clock::trusted(profile)?;
    let raw = files::read(Path::new(FACTS), MAX_BATCH, Some(0), true)?;
    let value = policy::strict::object(&raw, MAX_BATCH)?;
    let replay = journal.poll(Path::new(JOURNAL), clock::trusted(profile)?)?;
    let now = clock::trusted(profile)?;
    let resolved;
    let topology;
    let facts: Facts = if value["schema"] == 2 {
        let sample: Sample = serde_json::from_value(value).map_err(|_| Failure::Mismatch)?;
        resolved = site.topology.resolve(&sample.delegations)?;
        topology = resolved.index()?;
        if sample.before.sampled.boot_ms < anchor.boot_ms {
            anchor = sample.before.sampled;
        }
        episodes.correlate(&topology, sample, replay, now, profile)?
    } else {
        topology = site.topology.index()?;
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
        ("excess_sessions", replay.excess_sessions() as u64),
        ("nas_resync_required", replay.resync_required() as u64),
        ("uncorrelated", replay.uncorrelated_count),
    ] {
        if count > 0 {
            issues.insert(name.into(), count as usize);
        }
    }
    Ok((
        Collection {
            schema: 1,
            topology_generation: facts.topology_generation,
            facts_sequence: facts.sequence,
            anchor,
            checkpoint: journal.checkpoint()?.clone(),
            bindings: verified.bindings,
            issues,
        },
        verified.recent,
    ))
}

// A negative response must still be a strict object. JSON null is not
// a frame and would turn a routine supersession into a transport failure.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Fence {
    Unchanged(Position),
    Busy {},
    Superseded {},
}

/// Only the helper may ask for a receipt fence. The reply contains
/// neither accounting records nor grant data. Run this small listener
/// while awaiting reconciliation, so an in-flight update can be checked
/// against the latest authenticated journal without an ACK cycle.
struct Continuity {
    socket: tokio::net::UnixListener,
    helper: u32,
}

impl Continuity {
    async fn during<T>(
        listener: Option<&Self>,
        journal: &mut Journal,
        profile: Profile,
        operation: impl Future<Output = T>,
    ) -> Result<T> {
        let Some(listener) = listener else {
            return Ok(operation.await);
        };
        let budget = Duration::from_millis(50);
        tokio::pin!(operation);
        loop {
            let mut client = tokio::select! {
                biased;
                complete = &mut operation => return Ok(complete),
                client = listener.socket.accept() => client.map_err(|_|Failure::Request)?.0,
            };
            if ipc::authenticate(&client, listener.helper).is_err() {
                continue;
            }
            let Ok(position) = ipc::receive::<Position>(&mut client, 512, budget).await else {
                continue;
            };
            let current = match journal.poll(Path::new(JOURNAL), clock::trusted(profile)?) {
                Ok(replay) if replay.unchanged_since(&position) => {
                    Fence::Unchanged(Position::from(journal.checkpoint()?))
                }
                Ok(_) => Fence::Superseded {},
                Err(JournalError::Busy) => Fence::Busy {},
                Err(error) => return Err(error.into()),
            };
            let _ = ipc::send(&mut client, &current, 512, budget).await;
        }
    }
}

async fn follow(
    site: &Installation,
    profile: Profile,
    server: u32,
    interval: Duration,
    listener: Option<&Continuity>,
) -> Result<()> {
    let restart = clock::trusted(profile)?;
    let budget = Duration::from_millis(site.timing.withdrawal_ms.min(5_000));
    let ack = notify(server, Update::Resume {}, budget).await?;
    let mut journal = Journal::open(Path::new(JOURNAL), restart.utc_ms, ack.checkpoint, profile)?;
    let mut episodes = Episodes::default();
    let mut sent = None;
    loop {
        let start = Instant::now();
        match evidence(site, profile, &mut journal, &mut episodes) {
            Ok((batch, recent)) => {
                let stamp = (batch.anchor.boot_ms, batch.checkpoint.cursor);
                if sent != Some(stamp) {
                    let send = notify(
                        server,
                        Update::Evidence {
                            batch: Box::new(batch),
                            recent,
                        },
                        budget,
                    );
                    Continuity::during(listener, &mut journal, profile, send).await??;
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
        Continuity::during(
            listener,
            &mut journal,
            profile,
            sleep_until(start + interval),
        )
        .await?;
    }
}

async fn serve() -> Result<()> {
    let Some(config) = service(COLLECTOR)? else {
        return Ok(());
    };
    let profile = config.validate()?.ok_or(Failure::Mode)?;
    let listener = if config.mode == Mode::Enforce {
        Some(Continuity {
            socket: ipc::bind(ipc::CONTINUITY)?,
            helper: files::account(HELPER)?,
        })
    } else {
        None
    };
    let site = config.installation.ok_or(Failure::Mode)?;
    let server = files::account(RECONCILER)?;
    let interval = Duration::from_millis((site.timing.withdrawal_ms / 6).clamp(20, 250));
    let mut faults = 0_u64;
    loop {
        if let Err(error) = follow(&site, profile, server, interval, listener.as_ref()).await {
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

#[test]
fn receipt_fence_is_a_strict_object_in_both_directions() {
    use policy::strict::decode;
    for reply in [
        Fence::Busy {},
        Fence::Superseded {},
        Fence::Unchanged(Position {
            epoch: "test".into(),
            cursor: 2,
        }),
    ] {
        let bytes = serde_json::to_vec(&reply).unwrap();
        assert_eq!(decode::<Fence>(&bytes, 512).unwrap(), reply);
    }
    for bytes in [
        "null",
        "{}",
        r#"{"unchanged":null}"#,
        r#"{"busy":null}"#,
        r#"{"busy":{"cursor":1}}"#,
        r#"{"superseded":{"extra":3}}"#,
    ] {
        assert!(decode::<Fence>(bytes.as_bytes(), 512).is_err());
    }
}
