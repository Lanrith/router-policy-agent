//! Admission receipts without a Start are not live sessions. Keep a
//! separate, bounded reserve for pending logins and negative observations.
//! Overflow must never stop the journal before a subsequent Stop.
use super::{Admission, Decision, MAX_SESSIONS, Replay};
use crate::Mac;
use policy::timing::Timing;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const MAX_TRACKED: usize = MAX_SESSIONS * 2;
type AttachmentKey = (String, Mac, String);

fn attachment(nas: &str, login: &Admission) -> AttachmentKey {
    (nas.to_owned(), login.mac, login.attachment.clone())
}

#[derive(Clone, Debug)]
pub(super) struct Occupancy {
    pub(super) lifetime_ms: u64,
    sites: BTreeMap<AttachmentKey, String>,
    deadlines: BTreeSet<(u64, String)>,
    // Retain excess sessions only as evidence of conflicts. An opening
    // later in the run cannot promote an already rejected incarnation.
    pub(super) excess: BTreeSet<String>,
    // When even this reserve is gone, unknown conflicts require a new
    // authenticated NAS epoch from every source with an untracked login.
    resync: BTreeSet<String>,
}

impl Default for Occupancy {
    fn default() -> Self {
        Self {
            lifetime_ms: Timing::default().lifetime_ms,
            sites: BTreeMap::new(),
            deadlines: BTreeSet::new(),
            excess: BTreeSet::new(),
            resync: BTreeSet::new(),
        }
    }
}

impl Occupancy {
    pub(super) fn change_epoch(&mut self, nas: &str) {
        self.resync.remove(nas);
    }

    pub(super) fn index(&mut self, entry: &Decision) {
        self.sites
            .insert(attachment(&entry.nas, &entry.login), entry.login.id.clone());
        self.deadlines
            .insert((entry.until_ms, entry.login.id.clone()));
    }

    pub(super) fn forget(&mut self, entry: Decision) {
        self.sites.remove(&attachment(&entry.nas, &entry.login));
        self.excess.remove(&entry.login.id);
        self.deadlines.remove(&(entry.until_ms, entry.login.id));
    }

    pub(super) fn end(&self, observation_ms: u64, limit: Option<u64>) -> u64 {
        observation_ms
            .saturating_add(self.lifetime_ms)
            .min(limit.unwrap_or(u64::MAX))
    }

    pub(super) fn refresh(&mut self, entry: &mut Decision, observed: u64, limit: Option<u64>) {
        self.deadlines
            .remove(&(entry.until_ms, entry.login.id.clone()));
        entry.until_ms = self.end(observed, limit);
        self.deadlines
            .insert((entry.until_ms, entry.login.id.clone()));
    }
}

impl Replay {
    pub(super) fn replace_attachment(&mut self, nas: &str, login: &Admission) {
        if let Some(prior) = self.occupancy.sites.get(&attachment(nas, login)).cloned() {
            self.retire(&prior);
        }
    }

    pub(super) fn reserve(&mut self, nas: &str, login: &Admission, at_ms: u64) -> bool {
        self.reclaim(at_ms);
        if self.admissions.len() >= MAX_TRACKED || !self.occupancy.resync.is_empty() {
            // No address or MAC can be proved undisputed with unseen
            // claimants. Close old positions, keep consuming negatives,
            // and never convert a previously refused login into a grant.
            self.retire_matching(|_| true);
            self.occupancy.resync.insert(nas.to_owned());
            self.retire(&login.id);
            return false;
        }
        true
    }

    pub(super) fn reclaim(&mut self, received_ms: u64) {
        if self.admissions.len() < MAX_SESSIONS {
            return;
        }
        // Use the authenticated frame's original time, never the time
        // of replay. Both the eviction and its tombstone must reproduce.
        while let Some((until, id)) = self.occupancy.deadlines.first() {
            if *until > received_ms {
                break;
            }
            let id = id.clone();
            self.retire(&id);
        }
    }

    pub fn excess_sessions(&self) -> usize {
        self.occupancy.excess.len()
    }

    pub fn resync_required(&self) -> usize {
        self.occupancy.resync.len()
    }
}
