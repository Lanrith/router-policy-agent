//! One task owns all policy revisions. Each role has a separate bounded
//! listener so a blocked diagnostic or a slow LDAP frame cannot serialize
//! evidence processing. Each listener allows one outstanding request.
use crate::{
    COLLECTOR, Failure, HELPER, HISTORY, MAX_BATCH, MAX_CONFIG, READER, RECONCILER, Result,
    collector::{Ack, Update},
    event,
    reader::{MAX_READ, Progress, VerifiedRead},
    service,
    status::{self, Health, Query},
};
use linux::{
    clock, control, files, ipc,
    writer::{Outcome, Publish, Readback, Request},
};
use policy::timing::{Clock, Profile};
use reconcile::{
    config::Mode,
    engine::{Engine, Proposal},
    state::Store,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{path::Path, time::Duration};
use tokio::{
    sync::{mpsc, oneshot},
    time::{Instant, MissedTickBehavior},
};

type Message<T, R> = (T, oneshot::Sender<R>);
type Inbox<T, R> = mpsc::Receiver<Message<T, R>>;

fn listener<T: DeserializeOwned + Send + 'static, R: Serialize + Send + Sync + 'static>(
    path: &str,
    uid: u32,
    limit: usize,
    reply_limit: usize,
    reply_budget_ms: u64,
) -> Result<Inbox<T, R>> {
    let socket = ipc::bind(path)?;
    let (sender, receiver) = mpsc::channel(1);
    tokio::spawn(async move {
        let budget = Duration::from_millis(500);
        loop {
            let Ok((mut stream, _)) = socket.accept().await else {
                break;
            };
            if ipc::authenticate(&stream, uid).is_err() {
                continue;
            }
            let Ok(value) = ipc::receive::<T>(&mut stream, limit, budget).await else {
                continue;
            };
            let (reply, answer) = oneshot::channel();
            if sender.send((value, reply)).await.is_err() {
                break;
            }
            if let Ok(Ok(result)) =
                tokio::time::timeout(Duration::from_millis(reply_budget_ms), answer).await
            {
                let _ = ipc::send(&mut stream, &result, reply_limit, budget).await;
            }
        }
    });
    Ok(receiver)
}

/// Keep at most one diagnostic in memory, including when a select loses
/// to a higher-priority event. A long writer call cannot consume the
/// entire status transport budget. Expensive detail work stays outside it.
struct Diagnostics {
    inbox: Inbox<Query, Value>,
    pending: Option<(Instant, Message<Query, Value>)>,
}

impl Diagnostics {
    async fn next(&mut self, during_write: bool) -> Result<Message<Query, Value>> {
        if self.pending.is_none() {
            let job = self.inbox.recv().await.ok_or(Failure::Request)?;
            self.pending = Some((Instant::now(), job));
        }
        if during_write && let Some((since, _)) = &self.pending {
            tokio::time::sleep_until(*since + Duration::from_millis(150)).await;
        }
        self.pending
            .take()
            .map(|(_, job)| job)
            .ok_or(Failure::Request)
    }
}

struct Owner {
    mode: Mode,
    owner_revision: String,
    armed: Option<control::Arm>,
    profile: Profile,
    writer: Option<u32>,
    engine: Engine,
    health: Health,
    queries: Diagnostics,
}

impl Owner {
    fn now(&mut self) -> Result<Clock> {
        if self.mode == Mode::Enforce {
            let current = control::require_arm(&self.owner_revision);
            if self.armed.as_ref() != current.as_ref().ok() {
                self.engine.invalidate_clock(clock::sample());
                self.health.changed();
                self.health.inspected = None;
                self.health.inspected_ms = None;
                self.health.inspection = None;
                self.armed = current.as_ref().ok().cloned();
            }
            current?;
        }
        match clock::trusted(self.profile) {
            Ok(now) => {
                self.engine.observe_clock(now)?;
                self.health.clock_trusted = true;
                Ok(now)
            }
            Err(e) => {
                self.health.clock_trusted = false;
                self.engine.invalidate_clock(clock::sample());
                self.health.changed();
                Err(e.into())
            }
        }
    }

    async fn submit(&mut self, request: Request) -> Result<Readback> {
        // Bound transport separately from the immutable kernel deadline.
        // The helper rechecks the original anchor around staging and commit.
        let budget = self.profile.timing().withdrawal_ms.min(5_000);
        let send = ipc::request(
            ipc::WRITER,
            self.writer.ok_or(Failure::Mode)?,
            &request,
            MAX_BATCH,
            4096,
            Duration::from_millis(budget),
        );
        tokio::pin!(send);
        loop {
            tokio::select! {
                biased;
                response = &mut send => return Ok(response?),
                message = self.queries.next(true) => {
                    let (query, reply) = message?;
                    if reply.is_closed() {
                        continue;
                    }
                    let mut view = if matches!(query, Query::Health {}) {
                        let mut view = self.health.answer(self.mode, &self.engine, query);
                        view["state"] = "unverified".into();
                        view["installation"] = "unverified".into();
                        view["reason"] = match request {
                            Request::Withdraw {} => "withdrawal_pending",
                            _ => "publication_pending",
                        }.into();
                        view
                    } else {
                        serde_json::json!({"error":"writer_pending", "retry":true})
                    };
                    status::without_null(&mut view);
                    let _ = reply.send(view);
                }
            }
        }
    }

    fn emergency_proof(&mut self) -> bool {
        if self.mode != Mode::Enforce {
            return false;
        }
        let Ok(readback) = control::withdrawal(&self.owner_revision) else {
            return false;
        };
        self.health.inspected = None;
        self.health.inspected_ms = Some(readback.inspected_ms);
        self.health.inspection = Some(readback);
        self.health.record("emergency_disabled", false);
        true
    }

    async fn withdraw(&mut self) -> Result<()> {
        if self.mode == Mode::Shadow || self.emergency_proof() {
            return Ok(());
        }
        let start = Instant::now();
        self.health.inspected = None;
        self.health.inspection = None;
        self.health.inspected_ms = None;
        let result = self.submit(Request::Withdraw {}).await?;
        if result.outcome != Outcome::Empty || result.entries != 0 {
            return Err(Failure::Refused);
        }
        self.health.inspected_ms = Some(result.inspected_ms);
        self.health.inspection = Some(result);
        self.health.withdrawal_ms = Some(start.elapsed().as_millis() as u64);
        Ok(())
    }

    fn superseded(&mut self) {
        // No activation took place. The previous lease still has its
        // original cutoff. Reconcile the next collector frame without
        // reporting the pending generation as installed.
        self.health.inspection = None;
        self.health.inspected = None;
        self.health.inspected_ms = None;
        self.health.record("superseded", false);
    }

    async fn publish(&mut self, plan: Proposal) -> Result<()> {
        let revision = plan.revision;
        self.health.report = plan.report.clone();
        self.health.desired = Some(revision);
        let mut limited = false;
        let mut verified = None;
        if self.mode == Mode::Enforce {
            let batch = self.engine.batch().ok_or(Failure::Mismatch)?;
            let anchor = batch.anchor;
            let request = Publish::new(&self.owner_revision, batch, &plan)?;
            let now = self.now()?;
            match self.engine.check(&plan, now) {
                Err(reconcile::engine::Error::Expired) => {
                    self.superseded();
                    return Ok(());
                }
                result => result?,
            }
            self.health.submitted = Some(revision);
            let response = self.submit(Request::Publish(request)).await?;
            self.health.acknowledged = response.revision;
            let now = self.now()?;
            if response.outcome == Outcome::Superseded {
                self.superseded();
                return Ok(());
            }
            if response.outcome != Outcome::Verified
                || response.revision != Some(revision)
                || response.inspected_ms < anchor.utc_ms
                || response.inspected_ms > now.utc_ms
                || response.remaining_ms <= now.utc_ms - response.inspected_ms
            {
                return Err(reconcile::engine::Error::Verification.into());
            }
            limited = response.unsupported != 0;
            verified = response.revision;
            self.health.inspected = verified;
            self.health.inspected_ms = Some(response.inspected_ms);
            self.health.inspection = Some(response);
        }
        let now = self.now()?;
        let different = self.engine.current().len() != plan.surviving().count()
            || self
                .engine
                .current()
                .iter()
                .zip(plan.surviving())
                .any(|(a, b)| {
                    a.provenance != b.provenance
                        || a.device != b.device
                        || a.deadline.utc_ms() != b.deadline.utc_ms()
                });
        let lost = self.engine.current().len() > plan.surviving().count();
        if different {
            self.health.invalidated(&self.engine, &plan, now.utc_ms);
        }
        self.engine.finish(plan, now, verified)?;
        if different {
            self.health.changed()
        }
        self.health.generation_at_ms = Some(now.utc_ms);
        let report = &self.health.report;
        let reason = if limited {
            "unsupported_path"
        } else if self
            .engine
            .batch()
            .is_some_and(|batch| batch.issues.contains_key("nas_resync_required"))
        {
            "nas_resync_required"
        } else if report.overflow
            || self
                .engine
                .batch()
                .is_some_and(|batch| batch.issues.contains_key("excess_sessions"))
        {
            "capacity"
        } else if report.invalid_groups > 0 {
            "invalid_groups"
        } else if report.stale_bindings > 0 || report.inactive_rules > 0 {
            "stale_evidence"
        } else if self.mode == Mode::Shadow {
            "predicted"
        } else {
            "verified"
        };
        if lost {
            self.health.last_invalidation = Some((
                now.utc_ms,
                match reason {
                    "predicted" | "verified" => "contribution_removed",
                    _ => reason,
                }
                .into(),
            ));
        }
        self.health.record(reason, false);
        Ok(())
    }

    async fn refresh(&mut self, unchanged_source: bool) -> Result<()> {
        let now = self.now()?;
        let plan = self.engine.prepare(now)?;
        // A fresh poll can prove exactly the same permissions. Avoid a
        // redundant bank switch only early in an already verified window.
        // No new positive state, confirmation, deadline or revision is
        // published. Every new directory read and journal position still
        // goes to the writer, as does a shorter UTC or elapsed cutoff.
        // A later cutoff stays at its old value until actually published.
        if unchanged_source
            && self.mode == Mode::Enforce
            && self.health.reason == "verified"
            && self.health.report == plan.report
            && plan.can_defer_extension(self.engine.current())
            && let Some(last) = &self.health.inspection
            && last.revision == self.health.inspected
            && last.revision == self.health.desired
            && early_renewal(last, &plan, &self.engine, self.profile, clock::sample())
        {
            return Ok(());
        }
        self.publish(plan).await
    }

    async fn failed(&mut self, error: Failure) {
        let reason = error.to_string();
        let wait = reason == "waiting";
        let first = self.health.reason != reason;
        if self.engine.clear_predictions() || self.health.report.contributions > 0 {
            self.health.changed();
            self.health.report.contributions = 0;
            self.health.last_invalidation = Some((clock::sample().utc_ms, reason.clone()));
        }
        if matches!(error, Failure::Writer(linux::writer::Error::Disabled))
            && self.emergency_proof()
        {
            return;
        }
        self.health.record(&reason, !wait);
        if first && !wait {
            event(&reason, self.health.failures)
        }
        if self.mode == Mode::Enforce
            && (self.health.submitted.is_some() || first)
            && self.withdraw().await.is_err()
        {
            self.health.record("installation_unverified", true)
        }
    }

    async fn collect(&mut self, update: Update) -> Ack {
        let mut ack = Ack {
            accepted: false,
            checkpoint: None,
        };
        match update {
            Update::Resume {} => {
                ack.accepted = true;
                ack.checkpoint = self.engine.history().journal.clone();
            }
            Update::Unavailable {} => {
                if self.engine.disconnect().is_ok() {
                    self.failed(Failure::Mismatch).await;
                }
            }
            Update::Evidence { batch, recent } => {
                let started = Instant::now();
                let same_origin = self
                    .engine
                    .history()
                    .journal
                    .as_ref()
                    .is_some_and(|j| j.epoch == batch.checkpoint.epoch);
                let valid = recent.valid(batch.checkpoint.cursor);
                let anchor = batch.anchor;
                let unchanged_source = self.engine.batch().is_some_and(|last| {
                    last.checkpoint == batch.checkpoint
                        && last.issues == batch.issues
                        && last.topology_generation == batch.topology_generation
                });
                match self
                    .now()
                    .and_then(|now| self.engine.collect(*batch, now).map_err(Into::into))
                {
                    Ok(()) => {
                        self.health.last_collection_ms = Some(anchor.utc_ms);
                        if valid {
                            self.health.recent(recent, same_origin);
                        } else {
                            self.health.recent(Default::default(), false);
                        }
                        // collect has committed the cursor even when we are
                        // still waiting for the first directory snapshot.
                        match self.refresh(unchanged_source).await {
                            Ok(()) => ack.accepted = true,
                            Err(error) => {
                                ack.accepted = !matches!(
                                    error,
                                    Failure::State(_)
                                        | Failure::Engine(reconcile::engine::Error::History)
                                );
                                self.failed(error).await
                            }
                        }
                    }
                    Err(error) => self.failed(error).await,
                }
                self.health.duration_ms = started.elapsed().as_millis() as u64;
            }
        }
        ack
    }

    async fn handle_directory(&mut self, read: VerifiedRead) -> ipc::Receipt {
        let started = read.snapshot.started_ms();
        let collected = read.started.utc_ms;
        let completed = read.completed.utc_ms;
        let result = self.now().and_then(|now| {
            read.validate(now, self.profile)?;
            self.engine
                .directory(read.snapshot, now)
                .map_err(Into::into)
        });
        match result {
            Ok(()) => {
                self.health.directory_changed();
                self.health.reader_failure = None;
                self.health.last_directory_ms = Some(started);
                self.health.directory_started_ms = Some(collected);
                self.health.directory_completed_ms = Some(completed);
                if let Err(error) = self.refresh(false).await {
                    self.failed(error).await
                }
                ipc::Receipt {
                    accepted: true,
                    sequence: self.engine.history().generation,
                }
            }
            Err(error) => {
                if !self.emergency_proof() {
                    self.health.record(&error.to_string(), true);
                }
                ipc::Receipt {
                    accepted: false,
                    sequence: 0,
                }
            }
        }
    }
}

fn early_renewal(
    last: &Readback,
    plan: &Proposal,
    engine: &Engine,
    profile: Profile,
    now: Clock,
) -> bool {
    let earliest = engine
        .current()
        .iter()
        .map(|entry| entry.deadline.remaining(now))
        .fold(plan.guard.remaining(now), u64::min);
    spare_window(last, earliest, profile, now)
}

fn spare_window(last: &Readback, earliest: u64, profile: Profile, now: Clock) -> bool {
    let t = profile.timing();
    let Some(age) = now.utc_ms.checked_sub(last.inspected_ms) else {
        return false;
    };
    let reserve = t.withdrawal_ms / 2 + t.clock_error_ms + 2 * t.timer_error_ms;
    last.outcome == Outcome::Verified
        && last.revision.is_some()
        && last.unsupported == 0
        && age < (t.withdrawal_ms / 4).min(500)
        && last.remaining_ms.saturating_sub(age) > reserve
        && earliest > reserve
}

pub(crate) async fn serve() -> Result<()> {
    let Some(config) = service(RECONCILER)? else {
        return Ok(());
    };
    let mode = config.mode;
    let profile = config.validate()?.ok_or(Failure::Mode)?;
    let owner_revision = config
        .installation
        .as_ref()
        .ok_or(Failure::Mode)?
        .owner_revision
        .clone();
    let (writer, durable) = if mode == Mode::Enforce {
        (
            Some(files::account(HELPER)?),
            Some(Store::resume(Path::new(HISTORY))?),
        )
    } else {
        (None, None)
    };
    let engine = Engine::start(config, clock::sample(), durable)?;
    let mut owner = Owner {
        mode,
        profile,
        armed: if mode == Mode::Enforce {
            control::require_arm(&owner_revision).ok()
        } else {
            None
        },
        owner_revision,
        writer,
        engine,
        health: Health::default(),
        queries: Diagnostics {
            inbox: listener(ipc::STATUS, 0, MAX_CONFIG, status::LIMIT, 500)?,
            pending: None,
        },
    };
    owner.health.timing = profile.timing();
    owner
        .health
        .owner_revision
        .clone_from(&owner.owner_revision);
    owner.health.record("initializing", false);
    let mut reader_progress = listener::<Progress, ipc::Receipt>(
        ipc::READER_PROGRESS,
        files::account(READER)?,
        1024,
        1024,
        100,
    )?;
    let mut directory = listener::<VerifiedRead, ipc::Receipt>(
        ipc::DIRECTORY,
        files::account(READER)?,
        MAX_READ,
        1024,
        profile.timing().installation_ms,
    )?;
    let mut batches = listener::<Update, Ack>(
        ipc::COLLECTION,
        files::account(COLLECTOR)?,
        MAX_BATCH,
        MAX_BATCH,
        profile.timing().withdrawal_ms.min(5_000),
    )?;
    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| Failure::Request)?;
    let mut watchdog = tokio::time::interval(Duration::from_millis(
        (profile.timing().withdrawal_ms / 4).clamp(20, 500),
    ));
    watchdog.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        owner.health.pending = directory.len() + batches.len();
        tokio::select! {
            biased;
            _=stop.recv()=>return owner.withdraw().await,
            // A verified read may contain withdrawals. Drain it before
            // trying another renewal with the previous snapshot.
            snapshot=directory.recv()=>{
                let (snapshot,ack)=snapshot.ok_or(Failure::Request)?;
                let _=ack.send(owner.handle_directory(snapshot).await);
            }
            update=batches.recv()=>{
                let (update,ack)=update.ok_or(Failure::Request)?;
                let _=ack.send(owner.collect(update).await);
            }
            _=watchdog.tick()=>{
                match owner.now(){
                    Ok(now) if owner.engine.batch().is_some_and(|b|profile.guard(b.anchor).remaining(now)==0)=>{
                        owner.engine.disconnect()?;
                        owner.failed(reconcile::engine::Error::Expired.into()).await;
                    }
                    Err(error)=>owner.failed(error).await,
                    _=>{}
                }
            }
            progress=reader_progress.recv()=>{
                let (report,reply)=progress.ok_or(Failure::Request)?;
                let now=clock::sample();
                let accepted=report.attempt_ms<=now.utc_ms && report.consecutive>0
                    && report.retry_boot_ms<=now.boot_ms.saturating_add(profile.timing().directory_ms)
                    && owner.health.directory_started_ms.is_none_or(|ms|report.attempt_ms>=ms);
                if accepted {
                    owner.health.reader_failure=Some(report);
                    if owner.health.reason!="emergency_disabled" {
                        owner.health.record("reader_failure",true);
                    }
                }
                let _=reply.send(ipc::Receipt{accepted,sequence:0});
            }
            query=owner.queries.next(false)=>{
                let (query,reply)=query?;
                if reply.is_closed() { continue; }
                let mut answer=owner.health.answer(mode,&owner.engine,query);
                status::without_null(&mut answer);
                let _=reply.send(answer);
            }
        }
    }
}

#[test]
fn t05_identical_polls_never_move_a_guard_or_a_contributor_cutoff() {
    use policy::timing::Timing;
    use reconcile::engine::Revision;
    let timing = Timing::default();
    let profile = timing.validate(60_000).unwrap();
    let now = Clock {
        utc_ms: 10_000,
        boot_ms: 1_000,
    };
    let reserve = timing.withdrawal_ms / 2 + timing.clock_error_ms + 2 * timing.timer_error_ms;
    let mut last = Readback {
        outcome: Outcome::Verified,
        inspected_ms: now.utc_ms - 499,
        remaining_ms: reserve + 500,
        revision: Some(Revision {
            writer_epoch: 1,
            generation: 1,
            topology_generation: 1,
        }),
        entries: 1,
        unsupported: 0,
    };
    assert!(spare_window(&last, reserve + 1, profile, now));
    assert!(!spare_window(&last, reserve, profile, now));
    last.remaining_ms -= 1;
    assert!(!spare_window(&last, reserve + 1, profile, now));
    last.remaining_ms = 1900;
    for inspected in [now.utc_ms + 1, now.utc_ms - 500] {
        last.inspected_ms = inspected;
        assert!(!spare_window(&last, reserve + 1, profile, now));
    }
    last.inspected_ms = now.utc_ms;
    last.unsupported = 1;
    assert!(!spare_window(&last, reserve + 1, profile, now));
    last.unsupported = 0;
    last.outcome = Outcome::Superseded;
    assert!(!spare_window(&last, reserve + 1, profile, now));
}
