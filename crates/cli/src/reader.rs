use crate::{Failure, MAX_CONFIG, READER, RECONCILER, Result, event, output, read, service};
use clap::{Parser, Subcommand};
use evidence::{
    directory::{Error, MAX_SNAPSHOT, Snapshot},
    ldap,
};
use linux::{clock, files, ipc};
use policy::timing::Profile;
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

async fn fetch(
    config: &ldap::Config,
    ca: &Path,
    secret: &Path,
    owner: Option<u32>,
    utc_ms: u64,
) -> Result<Snapshot> {
    let anchors = files::read(ca, MAX_CONFIG, owner, false)?;
    let mut data = Zeroizing::new(files::read(secret, 4097, owner, true)?);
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
    let snapshot = fetch(
        &config,
        Path::new(CA),
        Path::new(PASSWORD),
        Some(rustix::process::geteuid().as_raw()),
        anchor.utc_ms,
    )
    .await?;
    if let Some(file) = progress {
        file.advance(&snapshot)?;
    }
    let now = clock::trusted(profile)?;
    if now.check(anchor, profile).is_err() || now.boot_ms - anchor.boot_ms > site.timing.read_ms {
        return Err(Error::Timeout.into());
    }
    let receipt: ipc::Receipt = ipc::request(
        ipc::DIRECTORY,
        server,
        &snapshot,
        MAX_SNAPSHOT,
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
            let snapshot =
                fetch(&config, &ca, &password_file, None, clock::sample().utc_ms).await?;
            let records = snapshot.records();
            output(
                &json!({"complete":true,"authority":snapshot.watermark().authority,
                "started_ms":snapshot.started_ms(),"devices":records.devices.len(),"groups":records.groups.len(),
                "invalid_groups":records.groups.iter().filter(|group|group.document.parse().is_err()).count()}),
            )
        }
    }
}
