//! Only the privileged diagnostic endpoint can construct a device view.
//! Scope, MAC and placement are useful here. Class, device keys, raw
//! accounting, session identifiers and directory attributes never leave.
use super::{Health, page};
use evidence::radius::{Placement, Reading, Recent, Source};
use linux::clock;
use policy::timing::Clock;
use reconcile::engine::Engine;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default)]
pub(super) struct Joins {
    recent: Recent,
    version: u64,
    changed: BTreeMap<u64, (u64, &'static str)>,
}

#[derive(Default)]
struct Detail {
    addresses: usize,
    active: bool,
    contributors: usize,
}

fn explain(
    row: &Reading,
    detail: &Detail,
    loss: Option<&(u64, &str)>,
    now: Clock,
    current: bool,
) -> Value {
    let login = &row.admission;
    let cache = (login.source == Some(Source::OutageCache)).then_some(match login.placement {
        Placement::Fixed => "unexpired_wired_accept_unchanged_port_and_network",
        Placement::Dynamic => "unexpired_wired_accept_same_approved_vlan",
    });
    let reason = if !login.accepted {
        "refused_before_admission"
    } else if row.retired {
        "retired"
    } else if login.source != Some(Source::Upstream) {
        "admission_only"
    } else if row.issues.contains(&evidence::binding::Issue::Capacity) {
        "capacity"
    } else if !current {
        "evidence_unavailable"
    } else if row.accounting_ms.is_none() {
        "awaiting_accounting"
    } else if row.verified_network.is_none() {
        "placement_unverified"
    } else if detail.addresses == 0 {
        "ownership_unverified"
    } else if !detail.active {
        "directory_unverified"
    } else if detail.contributors == 0 {
        "no_current_rule"
    } else {
        "eligible"
    };
    json!({
        "receipt":row.number,"at_ms":row.at_ms,"age_ms":now.utc_ms.saturating_sub(row.at_ms),
        "nas":row.nas,"scope":login.attachment,"mac":login.mac,"upstream":login.upstream,
        "reject_action":login.reject_action,"accepted":login.accepted,"source":login.source,
        "cache_basis":cache,"placement":login.placement,"expected_network":login.expected_network,
        "supplied_vlan":login.supplied_vlan,"sent_vlan":login.sent_vlan,
        "stripped":login.accepted && login.placement==Placement::Fixed && login.supplied_vlan.is_some(),
        "accounting_vlan":row.observed_vlan,"last_accounting_ms":row.accounting_ms,
        "verified_network":row.verified_network,"verified_addresses":detail.addresses,
        "eligible":reason=="eligible","reason":reason,"issues":row.issues,
        "contributors":detail.contributors,"last_invalidation":loss,
        "packet_observation":"unknown"
    })
}

impl Health {
    pub fn recent(&mut self, upcoming: Recent, same_origin: bool) {
        if !same_origin {
            self.joins.changed.clear();
        }
        if same_origin && upcoming == self.joins.recent {
            return;
        }
        let now = clock::sample().utc_ms;
        let previous: BTreeMap<_, _> = self
            .joins
            .recent
            .entries
            .iter()
            .map(|r| (r.number, r))
            .collect();
        self.joins
            .changed
            .retain(|number, _| upcoming.entries.iter().any(|r| r.number == *number));
        for row in &upcoming.entries {
            let Some(last) = previous.get(&row.number).filter(|_| same_origin) else {
                continue;
            };
            let reason = if row.retired && !last.retired {
                "session_retired"
            } else if last.verified_network.is_some()
                && row.verified_network != last.verified_network
            {
                "placement_changed"
            } else if !row.issues.is_empty() && row.issues != last.issues {
                "evidence_conflict"
            } else {
                continue;
            };
            self.joins.changed.insert(row.number, (now, reason));
        }
        self.joins.recent = upcoming;
        self.joins.version = self.joins.version.wrapping_add(1);
    }

    pub fn directory_changed(&mut self) {
        self.joins.version = self.joins.version.wrapping_add(1);
    }
    pub fn invalidated(
        &mut self,
        engine: &Engine,
        proposal: &reconcile::engine::Proposal,
        at_ms: u64,
    ) {
        let old: BTreeSet<_> = engine
            .current()
            .iter()
            .map(|g| g.provenance.episode.admission_id.as_str())
            .collect();
        if old.is_empty() {
            return;
        }
        let active: BTreeSet<_> = proposal
            .surviving()
            .map(|g| g.provenance.episode.admission_id.as_str())
            .collect();
        for row in &self.joins.recent.entries {
            let id = row.admission.id.as_str();
            if old.contains(id) && !active.contains(id) && !row.retired && row.issues.is_empty() {
                self.joins
                    .changed
                    .insert(row.number, (at_ms, "last_contributor_removed"));
            }
        }
    }

    pub(super) fn admissions(&self, engine: &Engine, cursor: Option<String>, now: Clock) -> Value {
        let recent = &self.joins.recent;
        let mut details: BTreeMap<_, Detail> = recent
            .entries
            .iter()
            .filter(|r| r.admission.accepted && !r.retired)
            .map(|r| (r.admission.id.as_str(), Detail::default()))
            .collect();
        if let Some(batch) = engine.batch() {
            let identities = engine
                .snapshot()
                .map(|d| d.records().unique_devices())
                .unwrap_or_default();
            for binding in &batch.bindings {
                if let Some(detail) = details.get_mut(binding.admission_id.as_str()) {
                    detail.addresses += 1;
                    detail.active = identities
                        .get(binding.device_key.as_str())
                        .is_some_and(|v| v.is_some_and(|d| d.mac == binding.mac));
                }
            }
        }
        for item in engine.current() {
            if let Some(detail) = details.get_mut(item.provenance.episode.admission_id.as_str())
                && item.deadline.remaining(now) > 0
            {
                detail.contributors += 1;
            }
        }
        let empty = Detail::default();
        let mut answer = page(
            self.pin(("joins", self.joins.version, self.grants_version)),
            cursor,
            recent.entries.len(),
            recent.entries.iter().map(|row| {
                let detail = details.get(row.admission.id.as_str()).unwrap_or(&empty);
                explain(
                    row,
                    detail,
                    self.joins.changed.get(&row.number),
                    now,
                    engine.batch().is_some(),
                )
            }),
        );
        answer["omitted_older"] = json!(recent.omitted);
        answer["history_current"] = json!(engine.batch().is_some());
        answer
    }
}
