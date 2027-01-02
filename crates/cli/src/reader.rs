use crate::{Failure, MAX_CONFIG, READER, RECONCILER, Result, event, output, read, service};
use clap::{Parser, Subcommand};
use evidence::{
    directory::{Document, Error, MAX_SNAPSHOT, Snapshot},
    ldap,
};
use linux::{clock, files, ipc};
use policy::timing::{Clock, Profile};
use reconcile::config::{Installation, Mode};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::time::{Instant, sleep_until};
use zeroize::Zeroizing;

pub(crate) mod receipt;

// Account for the bounded transport envelope separately. The snapshot
// itself is still checked against MAX_SNAPSHOT before and after transfer.
pub(crate) const MAX_READ: usize = MAX_SNAPSHOT + 256;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifiedRead {
    schema: u8,
    pub(crate) started: Clock,
    pub(crate) completed: Clock,
    pub(crate) snapshot: Snapshot,
}

impl VerifiedRead {
    pub(crate) fn validate(&self, now: Clock, profile: Profile) -> Result<()> {
        if self.schema != 1
            || self
                .started
                .utc_ms
                .checked_sub(self.snapshot.started_ms())
                .is_none_or(|lag| lag > profile.timing().source_lag_ms)
            || self.completed.check(self.started, profile).is_err()
            || now.check(self.completed, profile).is_err()
            || self.completed.boot_ms - self.started.boot_ms > profile.timing().read_ms
        {
            return Err(Error::Revision.into());
        }
        Ok(())
    }
}

const MAPPING: &str = "/etc/router-policy-agent/reader-v1.json";
const CA: &str = "/run/credentials/router-policy-reader.service/ca.pem";
const PASSWORD: &str = "/run/credentials/router-policy-reader.service/bind-password";

/// Fetch complete read-only snapshots from a pinned LDAP provider.
#[derive(Parser)]
pub struct Options {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Run as the configured unprivileged reader.
    Serve,
    /// Test a provider without publishing its data.
    Check {
        file: PathBuf,
        #[arg(long)]
        ca: PathBuf,
        #[arg(long)]
        password_file: PathBuf,
    },
}

enum Credentials<'a> {
    Service,
    Check { ca: &'a Path, secret: &'a Path },
}

async fn fetch(config: &ldap::Config, source: Credentials<'_>, utc_ms: u64) -> Result<Snapshot> {
    let (anchors, password) = match source {
        Credentials::Service => (
            files::credential(Path::new(CA), MAX_CONFIG)?,
            files::credential(Path::new(PASSWORD), 4097)?,
        ),
        Credentials::Check { ca, secret } => (
            files::read(ca, MAX_CONFIG, None, false)?,
            files::read(secret, 4097, None, true)?,
        ),
    };
    let mut data = Zeroizing::new(password);
    if data.last() == Some(&b'\n') {
        data.pop();
    }
    let credential = std::str::from_utf8(&data).map_err(|_| Error::Credentials)?;
    let password = Zeroizing::new(credential.to_owned());
    Ok(config.read(utc_ms, &anchors, password).await?)
}

async fn refresh(
    site: &Installation,
    profile: Profile,
    server: u32,
    progress: Option<&mut receipt::Publisher>,
) -> Result<()> {
    let anchor = clock::trusted(profile)?;
    // Reload all three files on each attempt. Do not fall back to a previous
    // trust anchor or password if a rotation is incomplete.
    let config: ldap::Config = read(Path::new(MAPPING), MAX_CONFIG, Some(0), true)?;
    if config.issuer != site.issuer
        || config.authority()? != site.directory_authority
        || config.replica_lag_ms > site.timing.source_lag_ms
        || config.timeout_ms > site.timing.read_ms
    {
        return Err(Failure::Mismatch);
    }
    let snapshot = fetch(&config, Credentials::Service, anchor.utc_ms).await?;
    // Capture completion before disk or IPC queuing. The original
    // collection time, less the qualified replica lag, still bounds L.
    let completed = clock::sample();
    if let Some(file) = progress {
        let until = receipt::cutoff(
            completed.boot_ms,
            anchor.boot_ms.saturating_add(site.timing.read_ms),
            profile.timing().withdrawal_ms,
        );
        file.advance(&snapshot, until)?;
    }
    let now = clock::trusted(profile)?;
    if now.check(anchor, profile).is_err() || now.boot_ms - anchor.boot_ms > site.timing.read_ms {
        return Err(Error::Timeout.into());
    }
    let read = VerifiedRead {
        schema: 1,
        started: anchor,
        completed,
        snapshot,
    };
    read.validate(now, profile)?;
    let receipt: ipc::Receipt = ipc::request(
        ipc::DIRECTORY,
        server,
        &read,
        MAX_READ,
        1024,
        Duration::from_millis(site.timing.installation_ms),
    )
    .await?;
    if !receipt.accepted {
        return Err(Failure::Refused);
    }
    Ok(())
}

// This channel reports only bounded reason codes and retry timing.
// No status message can advance a directory watermark or refresh a lease.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Reason {
    Directory(Error),
    Clock,
    Files,
    Configuration,
    Delivery,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Progress {
    pub reason: Reason,
    pub attempt_ms: u64,
    pub retry_boot_ms: u64,
    pub consecutive: u64,
}

impl Progress {
    async fn send(self, server: u32) {
        let _: std::result::Result<ipc::Receipt, _> = ipc::request(
            ipc::READER_PROGRESS,
            server,
            &self,
            1024,
            1024,
            Duration::from_millis(100),
        )
        .await;
    }
}

async fn serve() -> Result<()> {
    let Some(config) = service(READER)? else {
        return Ok(());
    };
    let profile = config.validate()?.ok_or(Failure::Mode)?;
    let site = config.installation.ok_or(Failure::Mode)?;
    let server = files::account(RECONCILER)?;
    let mut progress = (config.mode == Mode::Enforce)
        .then(|| receipt::Publisher::open(Path::new(receipt::VERIFIED)))
        .transpose()?;
    let mut faults = 0_u64;
    loop {
        let start = Instant::now();
        let attempt = clock::sample();
        let delay = match refresh(&site, profile, server, progress.as_mut()).await {
            Ok(()) => {
                faults = 0;
                site.timing.directory_ms
            }
            Err(e) => {
                faults = faults.saturating_add(1);
                if faults.is_power_of_two() {
                    event(&e.to_string(), faults)
                }
                let delay = (500 * (1 << faults.min(6)) + clock::boot_ms() % 251)
                    .min(site.timing.directory_ms);
                let reason = match e {
                    Failure::Directory(error) => Reason::Directory(error),
                    Failure::Clock(_) => Reason::Clock,
                    Failure::File(_) => Reason::Files,
                    Failure::Mismatch | Failure::Json(_) => Reason::Configuration,
                    _ => Reason::Delivery,
                };
                Progress {
                    reason,
                    attempt_ms: attempt.utc_ms,
                    consecutive: faults,
                    retry_boot_ms: attempt.boot_ms.saturating_add(delay).max(clock::boot_ms()),
                }
                .send(server)
                .await;
                delay
            }
        };
        sleep_until(
            (start + Duration::from_millis(delay)).max(Instant::now() + Duration::from_millis(10)),
        )
        .await
    }
}

pub async fn start(options: Options) -> Result<()> {
    match options.command {
        Command::Serve => serve().await,
        Command::Check {
            file,
            ca,
            password_file,
        } => {
            let config: ldap::Config = read(&file, MAX_CONFIG, None, false)?;
            config.validate()?;
            let snapshot = fetch(
                &config,
                Credentials::Check {
                    ca: &ca,
                    secret: &password_file,
                },
                clock::sample().utc_ms,
            )
            .await?;
            let records = snapshot.records();
            let mut policies = 0;
            let mut invalid = 0;
            let mut direct_memberships = 0;
            for group in &records.groups {
                if matches!(group.document, Document::Absent) {
                    continue;
                }
                if group.document.parse().is_ok() {
                    policies += 1;
                    direct_memberships += group.members.len();
                } else {
                    invalid += 1;
                }
            }
            output(&json!({
                "complete":true, "authority":snapshot.watermark().authority,
                "started_ms":snapshot.started_ms(),
                "content_sha256":snapshot.watermark().content,
                "revision":snapshot.watermark().revision,
                "devices":records.devices.len(),
                "active_devices":records.devices.iter().filter(|d| d.active).count(),
                "groups":records.groups.len(),
                "invalid_groups":invalid,
                "policy_groups":policies,
                "direct_policy_memberships":direct_memberships,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use evidence::directory::Records;
    use policy::timing::Timing;

    #[test]
    fn completion_is_distinct_from_observation_and_transport_delay() {
        let profile = Timing::default().validate(60_000).unwrap();
        let clock = |t| Clock {
            utc_ms: 200_000 + t,
            boot_ms: t,
        };
        let mut read = VerifiedRead {
            schema: 1,
            started: clock(5_000),
            completed: clock(15_000),
            snapshot: Snapshot::complete(
                "issuer".to_owned(),
                clock(3_000).utc_ms,
                "authority".to_owned(),
                None,
                Records {
                    devices: vec![],
                    groups: vec![],
                },
            )
            .unwrap(),
        };
        let now = clock(17_000);
        read.validate(now, profile).unwrap();
        assert!(read.validate(clock(14_999), profile).is_err());
        read.completed = clock(15_001);
        assert!(read.validate(now, profile).is_err());
        read.completed = clock(4_999);
        assert!(read.validate(now, profile).is_err());
        read.completed = clock(15_000);
        read.started = clock(5_001);
        assert!(read.validate(now, profile).is_err());
        read.started = clock(5_000);
        read.completed.boot_ms -= 101;
        assert!(read.validate(now, profile).is_err());
    }
}
