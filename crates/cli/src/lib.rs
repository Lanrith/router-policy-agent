//! Fixed service roles. Offline commands cannot acquire a writer capability.
#![recursion_limit = "256"]
use clap::Parser;
use linux::files;
use policy::strict;
use reconcile::config::{Config, Mode};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;
use std::{io::Write, path::Path, process::ExitCode};

pub mod check;
pub mod reader;

pub const CONFIG: &str = "/etc/router-policy-agent/agent-v1.json";
pub const READER: &str = "router-policy-reader";
pub const COLLECTOR: &str = "router-policy-collector";
pub const RECONCILER: &str = "router-policy-reconcile";
pub const HELPER: &str = "router-policy-helper";
pub use linux::control::HISTORY;
pub const MAX_CONFIG: usize = 1024 * 1024;
pub const MAX_BATCH: usize = 32 * 1024 * 1024;
pub type Result<T> = std::result::Result<T, Failure>;

#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error(transparent)]
    Writer(#[from] linux::writer::Error),
    #[error(transparent)]
    File(#[from] files::Error),
    #[error(transparent)]
    Json(#[from] strict::Error),
    #[error(transparent)]
    Policy(#[from] policy::schema::Invalid),
    #[error(transparent)]
    Config(#[from] reconcile::config::Invalid),
    #[error(transparent)]
    Preview(#[from] reconcile::preview::Incomplete),
    #[error(transparent)]
    Directory(#[from] evidence::directory::Error),
    #[error(transparent)]
    Journal(#[from] evidence::radius::JournalError),
    #[error(transparent)]
    Evidence(#[from] evidence::binding::Issue),
    #[error(transparent)]
    State(#[from] reconcile::state::Error),
    #[error(transparent)]
    Engine(#[from] reconcile::engine::Error),
    #[error(transparent)]
    Clock(#[from] linux::clock::Untrusted),
    #[error(transparent)]
    Transport(#[from] linux::ipc::Error),
    #[error("service_identity")]
    Identity,
    #[error("mode_unavailable")]
    Mode,
    #[error("output_failed")]
    Output,
    #[error("peer_refused")]
    Refused,
    #[error("configuration_mismatch")]
    Mismatch,
    #[error("writer_pending")]
    Pending,
    #[error("stale_revision")]
    Stale,
    #[error("invalid_request")]
    Request,
}

pub fn read<T: DeserializeOwned>(
    path: &Path,
    limit: usize,
    owner: Option<u32>,
    private: bool,
) -> Result<T> {
    Ok(strict::decode(
        &files::read(path, limit, owner, private)?,
        limit,
    )?)
}

pub fn config() -> Result<Config> {
    if matches!(std::fs::symlink_metadata(CONFIG), Err(e) if e.kind()==std::io::ErrorKind::NotFound)
    {
        return Ok(Config::default());
    }
    let config: Config = read(Path::new(CONFIG), MAX_CONFIG, Some(0), false)?;
    config.validate()?;
    Ok(config)
}

pub fn identity(name: &str) -> Result<()> {
    if files::account(name)? != rustix::process::geteuid().as_raw() {
        return Err(Failure::Identity);
    }
    Ok(())
}

pub fn service(name: &str) -> Result<Option<Config>> {
    let config = config()?;
    if config.mode == Mode::Disabled {
        return Ok(None);
    }
    identity(name)?;
    Ok(Some(config))
}

pub fn output<T: Serialize>(item: &T) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer(&mut stdout, item).map_err(|_| Failure::Output)?;
    writeln!(stdout).map_err(|_| Failure::Output)
}

/// Do not log command lines, directory details, I/O paths or raw errors.
pub fn event(code: &str, count: u64) {
    let _ = writeln!(
        std::io::stderr(),
        "{}",
        json!({"schema":1,"reason":code,"count":count})
    );
}

pub fn run<T: Parser, F: Future<Output = Result<()>>>(start: impl FnOnce(T) -> F) -> ExitCode {
    let mut args = std::env::args_os();
    if args.len() == 2
        && args
            .nth(1)
            .is_some_and(|arg| arg == "-version" || arg == "--version")
    {
        println!(
            "{}",
            option_env!("LANRITH_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
        );
        return ExitCode::SUCCESS;
    }
    let options = match T::try_parse() {
        Ok(result) => result,
        Err(e) if e.kind() == clap::error::ErrorKind::DisplayHelp => {
            let _ = e.print();
            return ExitCode::SUCCESS;
        }
        Err(_) => {
            event("invalid_arguments", 1);
            return ExitCode::from(2);
        }
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(2)
        .enable_all()
        .build();
    match runtime
        .map_err(|_| Failure::Request)
        .and_then(|rt| rt.block_on(start(options)))
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            event(&error.to_string(), 1);
            ExitCode::FAILURE
        }
    }
}
pub mod collector;
pub mod helper;
mod owner;
pub mod profile;
pub mod recover;
pub mod status;
