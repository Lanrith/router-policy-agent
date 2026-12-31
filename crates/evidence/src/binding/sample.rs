//! Join exact owner observations to a session. The owner sampler has no
//! access to LDAP, policy grants or RADIUS Class values for ordinary DHCP.
use super::{Facts, Index, Issue, Ownership, PlacementProof, ProofKind, State};
use crate::{
    Mac,
    radius::{Replay, Session},
};
use policy::{
    decision::Attachment,
    timing::{Clock, Observation, Profile},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    pub nas_id: String,
    pub attachment: String,
    pub session_id: String,
    pub admission_id: String,
    pub mac: Mac,
    pub network: String,
    pub observed: Observation,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Links {
    pub sampled: Clock,
    pub verified: BTreeSet<String>,
    pub assignments: Vec<Assignment>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Address {
    pub network: String,
    pub address: IpAddr,
    pub mac: Mac,
    pub kind: ProofKind,
    pub observed: Observation,
    pub state: State,
    pub generation: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegations: Vec<super::Delegation>,
    pub schema: u8,
    pub topology_generation: u64,
    pub before: Links,
    pub addresses: Vec<Address>,
    pub after: Links,
}

/// If placement is absent from accounting, an owner attestation must bind
/// this exact NAS session and admission. A configured expectation never does.
struct VerifiedLinks<'a> {
    sampled: Clock,
    verified: &'a BTreeSet<String>,
    assignments: BTreeMap<&'a str, Option<&'a Assignment>>,
}

impl Links {
    fn index(&self) -> Result<VerifiedLinks<'_>, Issue> {
        if self.verified.len() > 512 || self.assignments.len() > 4096 {
            return Err(Issue::Capacity);
        }
        let mut assignments = BTreeMap::new();
        for item in &self.assignments {
            assignments
                .entry(item.admission_id.as_str())
                .and_modify(|v| *v = None)
                .or_insert(Some(item));
        }
        Ok(VerifiedLinks {
            sampled: self.sampled,
            verified: &self.verified,
            assignments,
        })
    }
}

impl VerifiedLinks<'_> {
    fn proof(&self, site: &Index<'_>, s: &Session) -> Option<PlacementProof> {
        let login = &s.admission;
        let port = site
            .ports
            .get(&(s.nas_id.as_str(), login.attachment.as_str()))?;
        if s.placement_since_ms > self.sampled.utc_ms {
            return None;
        }
        let (network, observed) = if let Some(item) = self.assignments.get(login.id.as_str()) {
            let item = item.as_ref()?;
            if item.nas_id != s.nas_id
                || item.attachment != login.attachment
                || item.mac != login.mac
                || item.session_id != s.session_id
                || item.observed.valid_until_ms.is_none()
                || item.observed.observed_ms > self.sampled.utc_ms
            {
                return None;
            }
            (item.network.as_str(), item.observed)
        } else {
            let vlan = s.vlan?;
            let network = port.networks.iter().find(|n| {
                site.networks
                    .get(n.as_str())
                    .is_some_and(|net| net.link.vlan == vlan)
            })?;
            (
                network.as_str(),
                Observation {
                    observed_ms: self.sampled.utc_ms,
                    valid_until_ms: None,
                },
            )
        };
        if !self.verified.contains(network) {
            return None;
        }
        let link: &Attachment = &site.networks.get(network)?.link;
        Some(PlacementProof {
            admission_id: login.id.clone(),
            nas_id: s.nas_id.clone(),
            session_id: s.session_id.clone(),
            attachment: login.attachment.clone(),
            mac: login.mac,
            link: link.clone(),
            observed,
            ingress_verified: true,
            delivery_verified: true,
        })
    }
}

struct Continuity {
    lease: u64,
    admission: String,
    placement: u64,
    report: Option<u64>,
    generation: u64,
    end: u64,
}

#[derive(Default)]
pub struct Episodes {
    // The same lease may persist through several logins. Re-use a generation
    // only for uninterrupted observations of that address and incarnation.
    current: BTreeMap<IpAddr, Continuity>,
}

impl Episodes {
    pub fn correlate(
        &mut self,
        site: &Index<'_>,
        sample: Sample,
        replay: &Replay,
        now: Clock,
        profile: Profile,
    ) -> Result<Facts, Issue> {
        let first = sample.before.sampled;
        let last = sample.after.sampled;
        if sample.schema != 2
            || sample.topology_generation != site.generation
            || sample.addresses.len() > 32_768
        {
            return Err(Issue::Topology);
        }
        if now.check(last, profile).is_err()
            || last.check(first, profile).is_err()
            || profile.guard(first).remaining(now) == 0
        {
            return Err(Issue::Stale);
        }
        let before = sample.before.index()?;
        let after = sample.after.index()?;
        let mut facts = Facts {
            schema: 1,
            topology_generation: site.generation,
            sequence: first.utc_ms,
            before: Vec::new(),
            after: Vec::new(),
            ownership: Vec::new(),
        };
        let mut sessions = BTreeMap::new();
        for session in replay.observed_sessions() {
            if let (Some(a), Some(b)) = (before.proof(site, session), after.proof(site, session))
                && a.link == b.link
            {
                if session.admission.source == Some(crate::radius::Source::Upstream) {
                    sessions.insert((session.admission.mac, a.link.network.clone()), session);
                }
                facts.before.push(a);
                facts.after.push(b);
            }
        }
        let mut next = BTreeMap::new();
        let mut seen = BTreeSet::new();
        let mut duplicates = BTreeSet::new();
        for row in &sample.addresses {
            if !seen.insert(row.address) {
                duplicates.insert(row.address);
            }
        }
        for row in sample.addresses {
            let Some(session) = sessions.get(&(row.mac, row.network.clone())) else {
                continue;
            };
            let Some(network) = site.networks.get(row.network.as_str()) else {
                continue;
            };
            let id = &session.admission.id;
            let report = if row.kind == ProofKind::AuthenticatedIpv6 {
                session.address_cursors.get(&row.address).copied()
            } else {
                None
            };
            let generation = self
                .current
                .get(&row.address)
                .filter(|old| {
                    row.generation == old.lease
                        && *id == old.admission
                        && old.placement == session.placement_cursor
                        && old.report == report
                        && old.end > first.utc_ms
                })
                .map_or(first.utc_ms, |old| old.generation);
            let state = if duplicates.contains(&row.address)
                || row.generation == 0
                || row.observed.observed_ms > last.utc_ms
            {
                State::Disputed
            } else {
                row.state
            };
            if state == State::Current
                && network.prefixes.iter().any(|n| n.contains(&row.address))
                && let Ok(end) = row.observed.end(now, profile)
            {
                next.insert(
                    row.address,
                    Continuity {
                        lease: row.generation,
                        admission: id.clone(),
                        placement: session.placement_cursor,
                        report,
                        generation,
                        end,
                    },
                );
            }
            facts.ownership.push(Ownership {
                admission_id: id.clone(),
                address: row.address,
                link: network.link.clone(),
                mac: row.mac,
                generation,
                kind: row.kind,
                state,
                observed: row.observed,
                link_observed: (row.kind == ProofKind::AuthenticatedIpv6).then_some(row.observed),
            });
        }
        self.current = next;
        Ok(facts)
    }
}
