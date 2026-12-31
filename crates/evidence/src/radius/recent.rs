//! A bounded view of recent admissions for the authenticated operator.
//! This history is independent of the replay checkpoint and never restored
//! as authority. A refused request is useful evidence even without a session.
use super::{Admission, Frame, Replay};
use crate::binding::Issue;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_RECENT: usize = 256;

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Recent {
    pub omitted: u64,
    pub entries: Vec<Reading>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Reading {
    pub number: u64,
    pub at_ms: u64,
    pub nas: String,
    // Only the collector and the reconciliation owner receive this field.
    // The status service builds a separate view with no Class or session ID.
    pub admission: Admission,
    pub retired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounting_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_vlan: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_network: Option<String>,
    pub issues: BTreeSet<Issue>,
}

impl Replay {
    pub(super) fn remember(&mut self, frame: &Frame, login: &Admission) {
        if self.recent.len() == MAX_RECENT {
            self.recent.pop_front();
            self.omitted = self.omitted.saturating_add(1);
        }
        self.recent.push_back(Reading {
            number: frame.cursor,
            at_ms: frame.received_ms,
            nas: frame.nas_id.clone(),
            admission: login.clone(),
            retired: false,
            accounting_ms: None,
            observed_vlan: None,
            verified_network: None,
            issues: BTreeSet::new(),
        });
    }

    pub fn recent(&self) -> Recent {
        let entries = self
            .recent
            .iter()
            .rev()
            .cloned()
            .map(|mut entry| {
                let id = &entry.admission.id;
                if entry.admission.accepted {
                    entry.retired = !self.valid || !self.admissions.contains_key(id);
                    if self.occupancy.excess.contains(id) {
                        entry.issues.insert(Issue::Capacity);
                    }
                    if let Some(session) = self.sessions.get(id) {
                        entry.accounting_ms = Some(session.observed.observed_ms);
                        entry.observed_vlan = session.vlan;
                    }
                }
                entry
            })
            .collect();
        Recent {
            omitted: self.omitted,
            entries,
        }
    }
}

impl Recent {
    pub fn valid(&self, cursor: u64) -> bool {
        self.entries.len() <= MAX_RECENT
            && self.entries.windows(2).all(|w| w[0].number > w[1].number)
            && self.entries.iter().all(|r| {
                (1..=cursor).contains(&r.number)
                    && r.at_ms != 0
                    && crate::identifier(&r.nas)
                    && r.admission.valid()
                    && r.verified_network.as_deref().is_none_or(crate::identifier)
            })
    }
}
