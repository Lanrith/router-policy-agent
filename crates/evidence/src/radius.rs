//! Replay the local admission and accounting stream. Only Journal authenticates
//! provenance in service operation. Replay itself has no I/O or ambient clock.
mod capacity;
mod journal;
mod recent;
mod retirement;
pub use journal::{Authority, Journal, JournalError, Position};
pub use recent::{MAX_RECENT, Reading, Recent};
pub use retirement::Retirements;

use crate::{Mac, digest, identifier};
use policy::timing::{Clock, Observation, accounting_time};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::IpAddr,
};

pub const MAX_SESSIONS: usize = 4096;
pub const MAX_EVENTS: usize = 65_536;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Upstream,
    LocalDefault,
    OutageCache,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Placement {
    Fixed,
    Dynamic,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Upstream {
    Accept,
    Reject,
    Challenge,
    Timeout,
    Invalid,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectAction {
    Reject,
    AcceptLocal,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    pub id: String,
    pub mac: Mac,
    pub device_key: String,
    pub attachment: String,
    pub placement: Placement,
    pub upstream: Upstream,
    pub reject_action: RejectAction,
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supplied_vlan: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_vlan: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_limit_s: Option<u32>,
}

impl Admission {
    fn valid(&self) -> bool {
        if !identifier(&self.id)
            || !identifier(&self.device_key)
            || !identifier(&self.attachment)
            || self
                .expected_network
                .as_deref()
                .is_some_and(|name| !identifier(name))
            || self.supplied_vlan.is_some_and(|v| !(1..=4094).contains(&v))
            || self.sent_vlan.is_some_and(|v| !(1..=4094).contains(&v))
            || (self.placement == Placement::Fixed && self.sent_vlan.is_some())
            || (self.placement == Placement::Dynamic && self.expected_network.is_some())
        {
            return false;
        }
        match (self.accepted, self.source) {
            (false, None) => self.sent_vlan.is_none(),
            (true, Some(Source::Upstream)) => {
                self.upstream == Upstream::Accept
                    && (self.placement == Placement::Fixed || self.supplied_vlan == self.sent_vlan)
            }
            (true, Some(Source::LocalDefault)) => {
                self.upstream == Upstream::Reject && self.reject_action == RejectAction::AcceptLocal
            }
            (true, Some(Source::OutageCache)) => self.upstream == Upstream::Timeout,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub admission_id: String,
    pub session_id: String,
    pub attachment: String,
    pub mac: Mac,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
    pub addresses: Vec<IpAddr>,
    pub event_s: u64,
    pub delay_s: u32,
    pub session_s: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    Admission(Admission),
    Start(Report),
    Interim(Report),
    Stop {
        admission_id: String,
        session_id: String,
    },
    NasOn,
    NasOff,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub schema: u8,
    pub cursor: u64,
    pub received_ms: u64,
    pub nas_id: String,
    pub event: Event,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub epoch: String,
    pub cursor: u64,
    pub chain: String,
    pub retired: Retirements,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("radius_untrusted")]
    Untrusted,
    #[error("radius_record")]
    Malformed,
    #[error("radius_gap")]
    Gap,
    #[error("radius_conflict")]
    Conflict,
    #[error("radius_capacity")]
    Capacity,
    #[error("radius_stale")]
    Stale,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Observed,
    Duplicate,
    Withdrawn,
    Skew,
    Uncorrelated,
    Refused,
    Ineligible,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Session {
    pub admission: Admission,
    pub nas_id: String,
    pub nas_epoch: String,
    pub session_id: String,
    pub started_ms: u64,
    pub observed: Observation,
    pub vlan: Option<u16>,
    pub addresses: BTreeSet<IpAddr>,
    pub duration_s: u64,
    pub receipt_ms: u64,
    pub placement_since_ms: u64,
    pub placement_cursor: u64,
    pub address_cursors: BTreeMap<IpAddr, u64>,
    pub coherent: bool,
}

#[derive(Clone, Debug)]
struct Decision {
    nas: String,
    epoch: String,
    at_ms: u64,
    until_ms: u64,
    login: Admission,
}

#[derive(Clone, Debug)]
pub struct Replay {
    allowed: BTreeSet<String>,
    restart_ms: u64,
    checkpoint: Checkpoint,
    // Last receipt that could change any established binding or conflict.
    // A collector restart must establish its own baseline.
    changed: u64,
    seen: VecDeque<String>,
    recent: VecDeque<Reading>,
    omitted: u64,
    epochs: BTreeMap<String, u64>,
    down: BTreeSet<String>,
    admissions: BTreeMap<String, Decision>,
    occupancy: capacity::Occupancy,
    sessions: BTreeMap<String, Session>,
    pub skew_count: u64,
    pub uncorrelated_count: u64,
    valid: bool,
}

impl Replay {
    pub fn new(epoch: String, allowed: BTreeSet<String>, restart_ms: u64) -> Result<Self, Error> {
        if !identifier(&epoch)
            || allowed.is_empty()
            || allowed.len() > 64
            || !allowed.iter().all(|s| identifier(s))
        {
            return Err(Error::Untrusted);
        }
        let checkpoint = Checkpoint {
            chain: digest(epoch.as_bytes()),
            epoch,
            cursor: 0,
            retired: Retirements::default(),
        };
        Ok(Self {
            allowed,
            restart_ms,
            checkpoint,
            changed: 0,
            seen: VecDeque::new(),
            recent: VecDeque::new(),
            omitted: 0,
            epochs: BTreeMap::new(),
            down: BTreeSet::new(),
            admissions: BTreeMap::new(),
            occupancy: capacity::Occupancy::default(),
            sessions: BTreeMap::new(),
            skew_count: 0,
            uncorrelated_count: 0,
            valid: true,
        })
    }

    pub fn checkpoint(&self) -> Result<&Checkpoint, Error> {
        if !self.valid {
            return Err(Error::Gap);
        }
        Ok(&self.checkpoint)
    }

    /// Prove that the authenticated suffix has no effect on the bindings
    /// in a pending proposal. Never move an observation in the proposal.
    /// Every new Start requires a new computation, including a potential
    /// conflicting claim from a session that cannot contribute grants.
    pub fn unchanged_since(&self, position: &Position) -> bool {
        self.valid
            && self.checkpoint.epoch == position.epoch
            && (self.changed..=self.checkpoint.cursor).contains(&position.cursor)
    }

    pub fn sessions(&self) -> impl Iterator<Item = &Session> {
        self.observed_sessions()
            .filter(|session| session.admission.source == Some(Source::Upstream))
    }

    /// Authenticated accounting may establish placement for an admission
    /// which can never contribute policy. Keep it out of positive bindings.
    pub(crate) fn observed_sessions(&self) -> impl Iterator<Item = &Session> {
        self.sessions.values().filter(|session| {
            self.valid
                && !self.occupancy.excess.contains(&session.admission.id)
                && session.coherent
                && session.receipt_ms >= self.restart_ms
                && session.observed.observed_ms >= self.restart_ms
        })
    }

    pub fn all_sessions(&self) -> impl Iterator<Item = &Session> {
        self.sessions.values().filter(|_| self.valid)
    }

    pub fn apply(&mut self, frame: &Frame, now: Clock) -> Result<Outcome, Error> {
        if !self.allowed.contains(&frame.nas_id) {
            return Err(Error::Untrusted);
        }
        if !self.valid {
            return Err(Error::Gap);
        }
        let result = self.advance(frame, now);
        if result.is_err() {
            self.valid = false;
        }
        result
    }

    fn advance(&mut self, frame: &Frame, now: Clock) -> Result<Outcome, Error> {
        if frame.schema != 1 || frame.cursor == 0 || frame.received_ms == 0 {
            return Err(Error::Malformed);
        }
        let bytes = serde_json::to_vec(frame).map_err(|_| Error::Malformed)?;
        let hash = digest(&bytes);
        if frame.cursor <= self.checkpoint.cursor {
            let distance = self.checkpoint.cursor - frame.cursor;
            let old = self
                .seen
                .len()
                .checked_sub(distance as usize + 1)
                .and_then(|i| self.seen.get(i));
            return if old == Some(&hash) {
                Ok(Outcome::Duplicate)
            } else {
                Err(Error::Conflict)
            };
        }
        if frame.cursor != self.checkpoint.cursor + 1 {
            return Err(Error::Gap);
        }
        if self.checkpoint.retired.full() {
            return Err(Error::Capacity);
        }
        let nas = &frame.nas_id;
        let prior_sessions = self.sessions.len();
        let same_session = match &frame.event {
            Event::Interim(report) => self.sessions.get(&report.admission_id).is_some_and(|old| {
                old.coherent
                    && old.nas_id == *nas
                    && old.session_id == report.session_id
                    && old.admission.mac == report.mac
                    && old.admission.attachment == report.attachment
                    && old.vlan == report.vlan
                    && old.addresses == report.addresses.iter().copied().collect()
                    && old.receipt_ms >= self.restart_ms
                    && old.observed.observed_ms >= self.restart_ms
            }),
            _ => false,
        };
        let outcome = match &frame.event {
            Event::Admission(login) => {
                let result = self.admit(frame, login, now)?;
                if result != Outcome::Duplicate {
                    self.remember(frame, login);
                }
                result
            }
            Event::Start(report) | Event::Interim(report) => self.account(frame, report, now)?,
            Event::Stop {
                admission_id,
                session_id,
            } => {
                if !identifier(admission_id) || !identifier(session_id) {
                    return Err(Error::Malformed);
                }
                if self
                    .admissions
                    .get(admission_id)
                    .is_some_and(|d| d.nas == *nas)
                    && self
                        .sessions
                        .get(admission_id)
                        .is_none_or(|s| s.session_id == *session_id)
                {
                    self.retire(admission_id);
                    Outcome::Withdrawn
                } else {
                    Outcome::Uncorrelated
                }
            }
            Event::NasOn | Event::NasOff => {
                self.retire_matching(|decision| decision.nas == *nas);
                self.occupancy.change_epoch(nas);
                self.epochs.insert(nas.clone(), frame.cursor);
                if frame.event == Event::NasOff {
                    self.down.insert(nas.clone());
                } else {
                    self.down.remove(nas);
                }
                Outcome::Withdrawn
            }
        };
        if !matches!(&frame.event, Event::Admission(login)
            if login.accepted && self.admissions.contains_key(&login.id)
            && retirement::issuance(&login.id) == Some(frame.cursor))
        {
            self.checkpoint.retired.close(frame.cursor);
        }
        // An admission can only remove live sessions, never create or
        // alter one. Replacement, reclamation and overflow all go through
        // retire(). A refused login or an unrelated pending admission has
        // no ownership until a Start and must not interrupt an existing flow.
        let safe_admission = matches!(frame.event, Event::Admission(_))
            && self.sessions.len() == prior_sessions
            && self.resync_required() == 0;
        let refresh = same_session && matches!(outcome, Outcome::Observed | Outcome::Duplicate);
        if !safe_admission && !refresh {
            self.changed = frame.cursor;
        }
        if outcome == Outcome::Skew {
            self.skew_count += 1;
        }
        if outcome == Outcome::Uncorrelated {
            self.uncorrelated_count += 1;
        }
        self.checkpoint.chain = digest(format!("{}{hash}", self.checkpoint.chain).as_bytes());
        if self.seen.len() == MAX_EVENTS {
            self.seen.pop_front();
        }
        self.seen.push_back(hash);
        self.checkpoint.cursor = frame.cursor;
        Ok(outcome)
    }

    fn retire(&mut self, id: &str) {
        self.sessions.remove(id);
        if let Some(decision) = self.admissions.remove(id) {
            self.occupancy.forget(decision);
        }
        self.checkpoint.retired.insert(id);
    }

    fn retire_matching(&mut self, predicate: impl Fn(&Decision) -> bool) {
        let retired: Vec<_> = self
            .admissions
            .iter()
            .filter(|(_, decision)| predicate(decision))
            .map(|(key, _)| key.clone())
            .collect();
        for id in retired {
            self.retire(&id);
        }
    }

    fn admit(&mut self, frame: &Frame, login: &Admission, now: Clock) -> Result<Outcome, Error> {
        if !login.valid() || retirement::issuance(&login.id).is_some_and(|n| n != frame.cursor) {
            return Err(Error::Malformed);
        }
        if !login.accepted {
            return Ok(Outcome::Refused);
        }
        if self.checkpoint.retired.contains(&login.id) {
            return Ok(Outcome::Duplicate);
        }
        if let Some(existing) = self.admissions.get(&login.id) {
            return if existing.login == *login && existing.nas == frame.nas_id {
                Ok(Outcome::Duplicate)
            } else {
                Err(Error::Conflict)
            };
        }
        let nas = &frame.nas_id;
        self.replace_attachment(nas, login);
        if self.down.contains(nas) || frame.received_ms > now.utc_ms {
            self.retire(&login.id);
            return Ok(Outcome::Ineligible);
        }
        if !self.reserve(nas, login, frame.received_ms) {
            return Ok(Outcome::Ineligible);
        }
        let epoch = format!(
            "{}-{}",
            self.checkpoint.epoch,
            self.epochs.get(nas).unwrap_or(&0)
        );
        let limit = login
            .session_limit_s
            .map(|s| frame.received_ms.saturating_add(u64::from(s) * 1000));
        let decision = Decision {
            nas: nas.clone(),
            epoch,
            at_ms: frame.received_ms,
            until_ms: self.occupancy.end(frame.received_ms, limit),
            login: login.clone(),
        };
        self.occupancy.index(&decision);
        self.admissions.insert(login.id.clone(), decision);
        Ok(if login.source == Some(Source::Upstream) {
            Outcome::Observed
        } else {
            Outcome::Ineligible
        })
    }

    fn account(&mut self, frame: &Frame, report: &Report, now: Clock) -> Result<Outcome, Error> {
        if !identifier(&report.admission_id)
            || !identifier(&report.session_id)
            || !identifier(&report.attachment)
            || report.addresses.len() > 32
            || report.vlan.is_some_and(|v| v > 4094)
        {
            return Err(Error::Malformed);
        }
        let id = &report.admission_id;
        if matches!(frame.event, Event::Start(_)) && frame.received_ms <= now.utc_ms {
            self.reclaim(frame.received_ms);
        }
        let Some(decision) = self.admissions.get(id) else {
            return Ok(Outcome::Uncorrelated);
        };
        if decision.nas != frame.nas_id {
            return Ok(Outcome::Uncorrelated);
        }
        if report.mac != decision.login.mac
            || report.attachment != decision.login.attachment
            || self
                .sessions
                .get(id)
                .is_some_and(|s| s.session_id != report.session_id)
        {
            self.retire(id);
            return Ok(Outcome::Withdrawn);
        }
        let Ok(at_ms) = accounting_time(
            report.event_s,
            u64::from(report.delay_s),
            frame.received_ms,
            now,
        ) else {
            if let Some(existing) = self.sessions.get_mut(id) {
                existing.coherent = false;
            }
            return Ok(Outcome::Skew);
        };
        let start = matches!(frame.event, Event::Start(_));
        if start && self.sessions.contains_key(id) {
            return Ok(Outcome::Duplicate);
        }
        if !start && !self.sessions.contains_key(id) {
            return Ok(Outcome::Uncorrelated);
        }
        let Some(origin) = at_ms.checked_sub(report.session_s.saturating_mul(1000)) else {
            return Ok(Outcome::Skew);
        };
        if start && (report.session_s != 0 || origin.saturating_add(1000) < decision.at_ms) {
            return Ok(Outcome::Skew);
        }
        let limit = decision
            .login
            .session_limit_s
            .map(|s| decision.at_ms.saturating_add(u64::from(s) * 1000));
        let observed = Observation {
            observed_ms: at_ms,
            valid_until_ms: limit,
        };
        let addresses: BTreeSet<_> = report.addresses.iter().copied().collect();
        if let Some(session) = self.sessions.get_mut(id) {
            if report.session_s <= session.duration_s || at_ms <= session.observed.observed_ms {
                return Ok(Outcome::Duplicate);
            }
            if origin.abs_diff(session.started_ms) > 5000 || frame.received_ms < session.receipt_ms
            {
                session.coherent = false;
                return Ok(Outcome::Skew);
            }
            if matches!((report.vlan,session.vlan),(Some(a),Some(b)) if a!=b) {
                self.retire(id);
                return Ok(Outcome::Withdrawn);
            }
            // Preserve the original placement through an unchanged refresh.
            // An intermediate loss and reappearance must change the episode
            // even if both frames are consumed in one poll.
            if !session.coherent || session.vlan != report.vlan {
                session.placement_since_ms = frame.received_ms;
                session.placement_cursor = frame.cursor;
            }
            session
                .address_cursors
                .retain(|address, _| addresses.contains(address));
            for ip in &addresses {
                session.address_cursors.entry(*ip).or_insert(frame.cursor);
            }
            session.duration_s = report.session_s;
            session.observed = observed;
            session.addresses = addresses;
            session.vlan = report.vlan;
            session.receipt_ms = frame.received_ms;
            session.coherent = true;
        } else {
            let over_limit = self.sessions.len() - self.occupancy.excess.len() >= MAX_SESSIONS;
            self.sessions.insert(
                id.clone(),
                Session {
                    admission: decision.login.clone(),
                    nas_id: decision.nas.clone(),
                    nas_epoch: decision.epoch.clone(),
                    session_id: report.session_id.clone(),
                    started_ms: origin,
                    observed,
                    vlan: report.vlan,
                    placement_since_ms: frame.received_ms,
                    placement_cursor: frame.cursor,
                    address_cursors: addresses.iter().map(|ip| (*ip, frame.cursor)).collect(),
                    addresses,
                    duration_s: report.session_s,
                    receipt_ms: frame.received_ms,
                    coherent: true,
                },
            );
            if over_limit {
                self.occupancy.excess.insert(id.clone());
            }
        }
        let decision = self.admissions.get_mut(id).ok_or(Error::Conflict)?;
        self.occupancy.refresh(decision, at_ms, limit);
        Ok(if self.occupancy.excess.contains(id) {
            Outcome::Ineligible
        } else {
            Outcome::Observed
        })
    }
}
