use crate::{Failure, MAX_CONFIG, RECONCILER, Result, config, identity, output, read};
use clap::{Parser, Subcommand};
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
    pub next_retry_ms: u64,
    pub pending: usize,
    revision: u64,
    grants_version: u64,
    audit: VecDeque<Value>,
}

fn grant_summary(grant: &Contribution) -> Value {
    json!({"group":grant.provenance.group_id,"rule":grant.provenance.rule_id,
        "revision":grant.provenance.revision,"device":grant.device,
        "episode":grant.provenance.episode.ownership_generation,
        "direction":grant.rule.direction(),"service":grant.rule.service(),
        "peer":grant.rule.peer(),"deadline":grant.deadline,"observed_match":"unknown"})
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
        }
        self.audit
            .push_back(json!({"at_ms":now.utc_ms,"reason":reason,"failed":failed,
            "desired":self.desired,"inspected":self.inspected,"count":self.report.contributions}));
    }
    pub fn changed(&mut self) {
        self.grants_version = self.grants_version.saturating_add(1);
    }
    pub fn answer(&self, mode: Mode, engine: &Engine, query: Query) -> Value {
        let now = clock::sample();
        let age = |ms| now.utc_ms.saturating_sub(ms);
        match query {
            Query::Health {} => {
                let batch = engine.batch();
                let directory = engine.snapshot();
                let state = match self.reason.as_str() {
                    "verified" | "predicted" => "healthy",
                    "initializing" | "waiting" | "clock_untrusted" => "waiting",
                    "installation_unverified" | "ipc_timeout" | "ipc_transport" => "unverified",
                    _ => "degraded",
                };
                json!({
                    "schema":1,"mode":mode,"state":state,"reason":self.reason,
                    "sampled_ms":now.utc_ms,"clock_trusted":self.clock_trusted,
                    "directory_age_ms":directory.map(|d|age(d.started_ms())),
                    "collection_age_ms":batch.map(|b|age(b.anchor.utc_ms)),
                    "evidence_issues":batch.map(|b|&b.issues),"bindings":batch.map(|b|b.bindings.len()),
                    "desired":self.desired,"submitted":self.submitted,"acknowledged":self.acknowledged,
                    "inspected":self.inspected,"inspection_age_ms":self.inspected_ms.map(age),
                    "prediction_age_ms":self.generation_at_ms.map(age),"report":self.report,
                    "failures":self.failures,"last_failure":self.last_failure,
                    "queue_depth":self.pending,"update_ms":self.duration_ms,"retry_ms":self.next_retry_ms,
                    "canaries":"unknown","orphaned_flows":"unknown","packet_observation":"unknown"
                })
            }
            Query::Audit { cursor } => page(
                self.revision,
                cursor,
                self.audit.len(),
                self.audit.iter().cloned(),
            ),
            Query::Grants { cursor } => page(
                self.grants_version,
                cursor,
                engine.current().len(),
                engine.current().iter().map(grant_summary),
            ),
            Query::Explain { case } => {
                if !case.valid() {
                    return json!({"error":"invalid_case"});
                }
                let mut result = case.explain(engine.current(), now);
                result["mode"] = json!(mode);
                result["basis_input"] = json!("operator_supplied");
                result["revision"] = json!(self.desired);
                result["observation_age_ms"] = json!(self.generation_at_ms.map(age));
                result
            }
        }
    }
}

pub async fn start(options: Options) -> Result<()> {
    let config = config()?;
    let query = match options.command.unwrap_or(Command::Health) {
        Command::Health => Query::Health {},
        Command::Grants { cursor } => Query::Grants { cursor },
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
    let response: Value = ipc::request(
        ipc::STATUS,
        files::account(RECONCILER)?,
        &query,
        MAX_CONFIG,
        LIMIT,
        Duration::from_millis(750),
    )
    .await?;
    let success = response.get("error").is_none();
    output(&response)?;
    if success {
        Ok(())
    } else {
        Err(Failure::Request)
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
