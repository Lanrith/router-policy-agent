use crate::{Failure, MAX_CONFIG, RECONCILER, Result, config, identity, output, read};
mod comparison;
mod joins;
mod observations;
use crate::reader::Progress;
use clap::{Parser, Subcommand};
use comparison::Comparison;
use linux::writer::{Outcome, Readback};
use policy::timing::Timing;
use std::hash::{BuildHasher, Hash, RandomState};

use linux::{clock, files, ipc};
use policy::decision::Contribution;
use reconcile::{
    compile::Report,
    config::Mode,
    engine::{Engine, Revision},
    preview::Case,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::VecDeque, path::PathBuf, time::Duration};

pub(crate) const LIMIT: usize = 2 * 1024 * 1024;
const PAGE: usize = 32;
const RETAIN: usize = 256;

#[derive(Parser)]
pub struct Options {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    Health,
    /// Show candidate grants with an opaque, revision-pinned continuation.
    Grants {
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Inspect recent logins and their placement, accounting and eligibility.
    Admissions {
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Compare ordered flows against one owner revision and current evidence.
    Compare {
        file: PathBuf,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Read the bounded, redacted history of reconciliation outcomes.
    Audit {
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Test an operator-provided flow and ordered owner decisions.
    Explain {
        file: PathBuf,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "query", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Query {
    Health {},
    Grants {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
    },
    Admissions {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
    },
    Compare {
        input: Comparison,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
    },
    Audit {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
    },
    Explain {
        case: Box<Case>,
    },
}

#[derive(Debug, Default)]
pub(crate) struct Health {
    pub reason: String,
    pub clock_trusted: bool,
    pub desired: Option<Revision>,
    pub submitted: Option<Revision>,
    pub acknowledged: Option<Revision>,
    pub inspected: Option<Revision>,
    pub inspected_ms: Option<u64>,
    pub generation_at_ms: Option<u64>,
    pub report: Report,
    pub failures: u64,
    pub last_failure: Option<(u64, String)>,
    pub duration_ms: u64,
    pub timing: Timing,
    pub owner_revision: String,
    pub reader_failure: Option<Progress>,
    pub last_directory_ms: Option<u64>,
    pub directory_started_ms: Option<u64>,
    pub directory_completed_ms: Option<u64>,
    pub last_collection_ms: Option<u64>,
    pub inspection: Option<Readback>,
    pub withdrawal_ms: Option<u64>,
    pub last_invalidation: Option<(u64, String)>,
    joins: joins::Joins,
    pins: RandomState,
    omitted: u64,
    pub pending: usize,
    revision: u64,
    grants_version: u64,
    audit: VecDeque<Value>,
}

fn grant_summary(grant: &Contribution) -> Value {
    json!({"group":grant.provenance.group_id,"rule":grant.provenance.rule_id,
        "issuer":grant.provenance.issuer,"device_id":grant.provenance.episode.device_id,
        "revision":grant.provenance.revision,"device":grant.device,
        "episode":grant.provenance.episode.ownership_generation,
        "direction":grant.rule.direction(),"service":grant.rule.service(),
        "peer":grant.rule.peer(),"deadline":grant.deadline,"risks":grant.rule.warnings(),"observed_match":"unknown"})
}

fn page(
    version: u64,
    cursor: Option<String>,
    count: usize,
    entries: impl Iterator<Item = Value>,
) -> Value {
    let offset = match cursor {
        None => 0,
        Some(key) => match key.split_once('-') {
            Some((pin, offset)) if pin.parse::<u64>() == Ok(version) => {
                let Ok(offset) = offset.parse::<usize>() else {
                    return json!({"error":"cursor"});
                };
                offset
            }
            _ => return json!({"error":"stale_revision","restart":true}),
        },
    };
    if offset > count || !offset.is_multiple_of(PAGE) {
        return json!({"error":"cursor"});
    }
    let values: Vec<_> = entries.skip(offset).take(PAGE).collect();
    let end = offset + values.len();
    let mut result = json!({"schema":1,"revision":version,"entries":values,"truncated":end<count});
    if end < count {
        result["next"] = format!("{version}-{end}").into()
    }
    result
}

impl Health {
    fn pin(&self, value: impl Hash) -> u64 {
        // Cursors are deliberately local to one daemon lifetime and view.
        self.pins.hash_one(value)
    }
    pub fn record(&mut self, reason: &str, failed: bool) {
        let now = clock::sample();
        if failed {
            self.failures = self.failures.saturating_add(1);
            self.last_failure = Some((now.utc_ms, reason.into()));
        }
        if self.reason == reason {
            return;
        }
        self.reason = reason.into();
        self.revision = self.revision.saturating_add(1);
        if self.audit.len() == RETAIN {
            self.audit.pop_front();
            self.omitted = self.omitted.saturating_add(1);
        }
        self.audit
            .push_back(json!({"at_ms":now.utc_ms,"reason":reason,"failed":failed,
            "desired":self.desired,"inspected":self.inspected,"count":self.report.contributions}));
    }
    pub fn changed(&mut self) {
        self.grants_version = self.grants_version.wrapping_add(1);
    }
    pub fn answer(&self, mode: Mode, engine: &Engine, query: Query) -> Value {
        let now = clock::sample();
        let age = |ms| now.utc_ms.saturating_sub(ms);
        if self.reason == "superseded" && !matches!(query, Query::Health {} | Query::Audit { .. }) {
            return json!({"error":"superseded","restart":true});
        }
        match query {
            Query::Health {} => {
                let batch = engine.batch();
                let directory = engine.snapshot();
                let remaining = self
                    .inspection
                    .as_ref()
                    .map(|i| i.remaining_ms.saturating_sub(age(i.inspected_ms)));
                let installation = match self.inspection.as_ref().map(|i| i.outcome) {
                    _ if mode == Mode::Shadow => "read_only",
                    Some(Outcome::Empty) => "verified_empty",
                    Some(Outcome::Verified) if self.clock_trusted && remaining > Some(0) => {
                        "verified"
                    }
                    _ => "unverified",
                };
                let state = match self.reason.as_str() {
                    "emergency_disabled" if installation == "verified_empty" => "disabled",
                    "initializing" | "waiting" | "clock_untrusted" => "waiting",
                    "installation_unverified" | "ipc_timeout" | "ipc_transport" => "unverified",
                    _ if installation == "unverified" && mode == Mode::Enforce => "unverified",
                    _ if self.reader_failure.is_some()
                        || directory
                            .is_some_and(|d| age(d.started_ms()) >= self.timing.lifetime_ms) =>
                    {
                        "degraded"
                    }
                    "verified" | "predicted" => "healthy",
                    _ => "degraded",
                };
                let retry = self
                    .reader_failure
                    .map(|p| p.retry_boot_ms.saturating_sub(now.boot_ms))
                    .or_else(|| {
                        self.directory_started_ms
                            .map(|ms| self.timing.directory_ms.saturating_sub(age(ms)))
                    });
                let next_end = engine
                    .current()
                    .iter()
                    .map(|c| c.deadline.remaining(now))
                    .min();
                let mut view = json!({
                    "schema":1,"mode":mode,"state":state,"reason":self.reason,
                    "owner_revision":self.owner_revision,
                    "sampled_ms":now.utc_ms,"clock_trusted":self.clock_trusted,
                    "last_directory_ms":self.last_directory_ms,"last_collection_ms":self.last_collection_ms,
                    "directory_age_ms":self.last_directory_ms.map(age),
                    "directory_started_ms":self.directory_started_ms,
                    "directory_completed_ms":self.directory_completed_ms,
                    "collection_age_ms":self.last_collection_ms.map(age),
                    "reader_failure":self.reader_failure,"retry_ms":retry,
                    "evidence_issues":batch.map(|b|&b.issues),"bindings":batch.map(|b|b.bindings.len()),
                    "desired":self.desired,"submitted":self.submitted,"acknowledged":self.acknowledged,
                    "inspected":self.inspected,"inspection_age_ms":self.inspected_ms.map(age),
                    "inspection_ms":self.inspected_ms,"installation":installation,
                    "inspection":self.inspection,"remaining_ms":remaining,"next_grant_expiry_ms":next_end,
                    "prediction_age_ms":self.generation_at_ms.map(age),"report":self.report,
                    "failures":self.failures,"last_failure":self.last_failure,
                    "queue_depth":self.pending,"update_ms":self.duration_ms,"withdrawal_ms":self.withdrawal_ms,
                    "last_invalidation":self.last_invalidation,
                    "canaries":"unknown","orphaned_flows":"unknown","packet_observation":"unknown"
                });
                view["reconciler_resources"] = resources();
                view
            }
            Query::Admissions { cursor } => self.admissions(engine, cursor, now),
            Query::Compare { input, cursor } => self.compare(mode, engine, input, cursor, now),
            Query::Audit { cursor } => {
                let mut result = page(
                    self.pin(("audit", self.revision)),
                    cursor,
                    self.audit.len(),
                    self.audit.iter().rev().cloned(),
                );
                result["omitted_older"] = self.omitted.into();
                result
            }
            Query::Grants { cursor } => page(
                self.pin(("grants", self.grants_version)),
                cursor,
                engine.current().len(),
                engine.current().iter().map(grant_summary),
            ),
            Query::Explain { case } => {
                if !case.valid() {
                    return json!({"error":"invalid_case"});
                }
                let mut result = case.explain(engine.current(), now);
                result["owner_revision"] = json!(self.owner_revision);
                result["mode"] = json!(mode);
                result["basis_input"] = json!("operator_supplied");
                result["revision"] = json!(self.desired);
                result["observation_age_ms"] = json!(self.generation_at_ms.map(age));
                result
            }
        }
    }
}

fn resources() -> Value {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return json!("unknown");
    };
    let mut metrics = json!({});
    for (key, field) in [
        ("VmRSS:", "rss_kib"),
        ("VmHWM:", "peak_rss_kib"),
        ("Threads:", "threads"),
    ] {
        if let Some(value) = status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|line| line.split_whitespace().next())
            .and_then(|v| v.parse::<u64>().ok())
        {
            metrics[field] = value.into();
        }
    }
    metrics
}

// A detail query can coincide with an ordinary bank switch. Keep the
// original cursor and budget. In particular, never restart a paged query
// on another revision or substitute the previous generation's details.
async fn fetch(query: &Query) -> Result<Value> {
    let uid = files::account(RECONCILER)?;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(750);
    let mut delay = Duration::from_millis(5);
    loop {
        let response: Value = ipc::request(
            ipc::STATUS,
            uid,
            query,
            MAX_CONFIG,
            LIMIT,
            deadline.saturating_duration_since(tokio::time::Instant::now()),
        )
        .await?;
        if response["error"] != "writer_pending"
            || response["retry"] != true
            || delay > Duration::from_millis(160)
            || tokio::time::Instant::now() + delay >= deadline
        {
            return Ok(response);
        }
        tokio::time::sleep(delay).await;
        delay *= 2;
    }
}

pub async fn start(options: Options) -> Result<()> {
    let config = config()?;
    let query = match options.command.unwrap_or(Command::Health) {
        Command::Health => Query::Health {},
        Command::Grants { cursor } => Query::Grants { cursor },
        Command::Admissions { cursor } => Query::Admissions { cursor },
        Command::Compare { file, cursor } => Query::Compare {
            input: read(&file, MAX_CONFIG, None, false)?,
            cursor,
        },
        Command::Audit { cursor } => Query::Audit { cursor },
        Command::Explain { file } => Query::Explain {
            case: Box::new(read(&file, MAX_CONFIG, None, false)?),
        },
    };
    if !matches!(query, Query::Health {}) {
        identity("root")?;
    }
    if config.mode == Mode::Disabled {
        return output(
            &json!({"schema":1,"configured_mode":"disabled","readers":"disabled",
            "installation":"unverified","packet_observation":"unknown"}),
        );
    }
    let mut response = fetch(&query).await?;
    let success = response.get("error").is_none();
    if success && matches!(query, Query::Health {}) && identity("root").is_ok() {
        observations::enrich(&config, &mut response);
    }
    output(&response)?;
    match response.get("error").and_then(Value::as_str) {
        None if success => Ok(()),
        Some("writer_pending") => Err(Failure::Pending),
        Some("stale_revision" | "superseded") => Err(Failure::Stale),
        _ => Err(Failure::Request),
    }
}

pub(crate) fn without_null(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|_, v| !v.is_null());
            for v in map.values_mut() {
                without_null(v)
            }
        }
        Value::Array(items) => {
            for item in items {
                without_null(item)
            }
        }
        _ => {}
    }
}
