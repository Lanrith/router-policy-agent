//! Reference flow ledger for shadow comparison and path qualification.
//! This is never a userspace packet verdict service. A kernel path must
//! implement equivalent correlation before that path can be enabled.
use crate::engine::Proposal;
use policy::{
    decision::{Baseline, Contribution, Decision, Initiation, Transport, decide},
    schema::unicast,
    timing::{Clock, Deadline, Observation, Profile},
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, net::IpAddr};

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Tuple {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub transport: Transport,
}

impl Tuple {
    pub fn reply(&self) -> Option<Self> {
        let transport = match self.transport {
            Transport::Tcp {
                source,
                destination,
            } => Transport::Tcp {
                source: destination,
                destination: source,
            },
            Transport::Udp {
                source,
                destination,
            } => Transport::Udp {
                source: destination,
                destination: source,
            },
            Transport::Icmp {
                kind: 8,
                code: 0,
                identifier,
            } => Transport::Icmp {
                kind: 0,
                code: 0,
                identifier,
            },
            Transport::Icmpv6 {
                kind: 128,
                code: 0,
                identifier,
            } => Transport::Icmpv6 {
                kind: 129,
                code: 0,
                identifier,
            },
            _ => return None,
        };
        Some(Self {
            source: self.destination,
            destination: self.source,
            transport,
        })
    }

    fn valid(&self) -> bool {
        self.source.is_ipv4() == self.destination.is_ipv4()
            && unicast(self.source)
            && unicast(self.destination)
            && self.transport.valid_for(self.destination)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Translation {
    WanNat,
    Nat64,
    Nat46,
    Hairpin,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Leg {
    pub tuple: Tuple,
    pub ingress: String,
    pub egress: String,
    pub zone: u16,
    pub connection: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub kind: Translation,
    pub id: u64,
    pub generation: u64,
    pub before: Leg,
    pub after: Leg,
}

fn same_protocol(a: Transport, b: Transport) -> bool {
    match (a, b) {
        (Transport::Tcp { .. }, Transport::Tcp { .. })
        | (Transport::Udp { .. }, Transport::Udp { .. }) => true,
        (
            Transport::Icmp {
                kind: 8, code: 0, ..
            },
            Transport::Icmpv6 {
                kind: 128, code: 0, ..
            },
        )
        | (
            Transport::Icmpv6 {
                kind: 128, code: 0, ..
            },
            Transport::Icmp {
                kind: 8, code: 0, ..
            },
        ) => true,
        _ => a == b,
    }
}

impl Mapping {
    fn coherent(&self) -> bool {
        let a = &self.before.tuple;
        let b = &self.after.tuple;
        self.id != 0
            && self.generation != 0
            && a != b
            && same_protocol(a.transport, b.transport)
            && match self.kind {
                Translation::WanNat | Translation::Hairpin => {
                    a.source.is_ipv4() == b.source.is_ipv4()
                }
                Translation::Nat64 => a.source.is_ipv6() && b.source.is_ipv4(),
                Translation::Nat46 => a.source.is_ipv4() && b.source.is_ipv6(),
            }
    }
}

/// Each userspace translation has a separate pair of tracked identities.
/// A translator address, conntrack mark or reverse route is insufficient.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Path {
    pub initiation: Initiation,
    pub first: Leg,
    pub translations: Vec<Mapping>,
    pub route_generation: u64,
    pub source_episode: u64,
    pub destination_episode: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PathEvidence {
    pub verified_mappings: Vec<Mapping>,
    pub independent: Vec<Baseline>,
    pub observations: Vec<Observation>,
    pub route_generation: u64,
    pub identity_verified: bool,
    pub packet_valid: bool,
    pub final_delivery_verified: bool,
}

fn interface(endpoint: &policy::decision::Endpoint) -> &str {
    use policy::decision::Location;
    match &endpoint.location {
        Location::Network { link, .. } => &link.interface,
        Location::Internet { interface, .. } | Location::Routed { interface } => interface,
    }
}

impl Path {
    fn same_episode(&self, grant: &Contribution) -> bool {
        let generation = match grant.rule.direction() {
            policy::Direction::FromDevice => self.source_episode,
            policy::Direction::ToDevice => self.destination_episode,
        };
        generation != 0 && grant.provenance.episode.ownership_generation == generation
    }

    fn leg(&self, index: usize) -> Option<&Leg> {
        if index == 0 {
            Some(&self.first)
        } else {
            self.translations.get(index - 1).map(|map| &map.after)
        }
    }

    fn coherent(&self, evidence: &PathEvidence) -> bool {
        let flow = &self.initiation;
        if self.route_generation == 0
            || self.route_generation != evidence.route_generation
            || self.translations.len() > 8
            || self.translations != evidence.verified_mappings
            || self.first.tuple.source != flow.source.address
            || self.first.ingress != interface(&flow.source)
            || !evidence.identity_verified
            || !evidence.final_delivery_verified
            || !evidence.packet_valid
            || evidence.observations.len() < 1 + self.translations.len()
            || evidence.observations.len() > 32
        {
            return false;
        }
        let mut leg = &self.first;
        for map in &self.translations {
            if !map.coherent()
                || *leg != map.before
                || !leg.tuple.valid()
                || leg.connection == 0
                || leg.ingress.is_empty()
                || leg.egress.is_empty()
            {
                return false;
            }
            if map.kind == Translation::Hairpin
                && [&flow.source, &flow.destination].iter().any(|endpoint| {
                    matches!(
                        endpoint.location,
                        policy::decision::Location::Internet { .. }
                    )
                })
            {
                return false;
            }
            leg = &map.after;
        }
        leg.tuple.valid()
            && leg.connection != 0
            && !leg.ingress.is_empty()
            && !leg.egress.is_empty()
            && leg.egress == interface(&flow.destination)
            && leg.tuple.destination == flow.destination.address
            && leg.tuple.transport == flow.transport
    }

    fn owner(&self, evidence: &PathEvidence) -> Result<Baseline, Refusal> {
        if evidence.independent.len() != self.translations.len() + 1 {
            return Err(Refusal::Path);
        }
        let mut independent = true;
        for verdict in &evidence.independent {
            match verdict {
                Baseline::Allow => {}
                Baseline::Unmatched => independent = false,
                veto => return Ok(*veto),
            }
        }
        Ok(if independent {
            Baseline::Allow
        } else {
            Baseline::Unmatched
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    Path,
    Expired,
    State,
    Capacity,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Independent(Baseline),
    Granted {
        generation: u64,
        contributors: usize,
        until_ms: u64,
    },
    Fallback(Refusal),
}

#[derive(Clone, Debug)]
struct Live {
    path_deadline: Deadline,
    deadline: Deadline,
    last_ms: u64,
    generation: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Packet {
    New {
        syn_only: bool,
    },
    Forward {
        leg: usize,
        tuple: Tuple,
    },
    Reply {
        leg: usize,
        tuple: Tuple,
    },
    RelatedError {
        leg: usize,
        quoted: Tuple,
        mtu_verified: bool,
    },
}

impl Packet {
    fn matches(&self, path: &Path) -> bool {
        match self {
            Self::New { syn_only } => match path.first.tuple.transport {
                Transport::Tcp { .. } => *syn_only,
                Transport::Icmp {
                    kind: 0 | 3 | 4 | 5 | 11 | 12,
                    ..
                }
                | Transport::Icmpv6 {
                    kind: 0..=4 | 129 | 133..=137,
                    ..
                } => false,
                _ => true,
            },
            Self::Forward { leg, tuple } => {
                path.leg(*leg).is_some_and(|found| found.tuple == *tuple)
            }
            Self::Reply { leg, tuple } => path
                .leg(*leg)
                .is_some_and(|found| found.tuple.reply().as_ref() == Some(tuple)),
            Self::RelatedError {
                leg,
                quoted,
                mtu_verified,
            } => {
                *mtu_verified
                    && path.leg(*leg).is_some_and(|found| {
                        found.tuple == *quoted || found.tuple.reply().as_ref() == Some(quoted)
                    })
            }
        }
    }
}

pub struct Ledger {
    profile: Profile,
    max_flows: usize,
    udp_idle_ms: u64,
    entries: HashMap<Path, Live>,
}

fn latest(entries: &[&Contribution], now: Clock) -> Option<Deadline> {
    entries
        .iter()
        .map(|entry| entry.deadline)
        .max_by_key(|d| d.remaining(now))
}

impl Ledger {
    pub fn new(profile: Profile, max_flows: usize, udp_idle_ms: u64) -> Result<Self, Refusal> {
        if !(1..=262_144).contains(&max_flows) || !(1..=300_000).contains(&udp_idle_ms) {
            return Err(Refusal::Capacity);
        }
        Ok(Self {
            profile,
            max_flows,
            udp_idle_ms,
            entries: HashMap::new(),
        })
    }

    pub fn count(&self) -> usize {
        self.entries.len()
    }

    /// Recompute before every activation, including a withdrawal made
    /// between packets. A later addition cannot reopen a retired flow.
    pub fn reconcile(&mut self, plan: &Proposal, now: Clock) {
        self.entries.retain(|path, live| {
            if live.deadline.remaining(now) == 0
                || plan.guard.remaining(now) == 0
                || live.generation > plan.revision.generation
                || (matches!(path.initiation.transport, Transport::Udp { .. })
                    && now.boot_ms.saturating_sub(live.last_ms) >= self.udp_idle_ms)
            {
                return false;
            }
            let Decision::Dynamic(mut grants) = decide(
                Baseline::Unmatched,
                true,
                &path.initiation,
                &plan.desired,
                now,
            ) else {
                return false;
            };
            grants.retain(|grant| path.same_episode(grant));
            let Some(limit) = latest(&grants, now) else {
                return false;
            };
            // Paths have their own evidence deadlines. Only a new verified
            // path observation may move that bound.
            live.generation = plan.revision.generation;
            live.deadline = limit.earlier(plan.guard).earlier(live.path_deadline);
            live.deadline.remaining(now) > 0
        });
    }

    pub fn evaluate(
        &mut self,
        path: &Path,
        evidence: &PathEvidence,
        packet: &Packet,
        plan: &Proposal,
        now: Clock,
    ) -> Verdict {
        match path.owner(evidence) {
            Ok(Baseline::Unmatched) => {}
            Ok(independent) => {
                self.entries.remove(path);
                return Verdict::Independent(independent);
            }
            Err(reason) => return Verdict::Fallback(reason),
        }
        if !path.coherent(evidence) || !packet.matches(path) {
            return Verdict::Fallback(Refusal::Path);
        }
        if !matches!(packet, Packet::New { .. }) {
            let Some(live) = self.entries.get(path) else {
                return Verdict::Fallback(Refusal::State);
            };
            if live.deadline.remaining(now) == 0
                || live.generation != plan.revision.generation
                || (matches!(path.initiation.transport, Transport::Udp { .. })
                    && now.boot_ms.saturating_sub(live.last_ms) >= self.udp_idle_ms)
            {
                self.entries.remove(path);
                return Verdict::Fallback(Refusal::Expired);
            }
        }
        let Decision::Dynamic(mut matches) = decide(
            Baseline::Unmatched,
            true,
            &path.initiation,
            &plan.desired,
            now,
        ) else {
            self.entries.remove(path);
            return Verdict::Independent(Baseline::Unmatched);
        };
        let Ok(path_deadline) = self.profile.lease(now, &evidence.observations, None) else {
            return Verdict::Fallback(Refusal::Expired);
        };
        matches.retain(|grant| path.same_episode(grant));
        let Some(limit) = latest(&matches, now) else {
            return Verdict::Fallback(Refusal::Expired);
        };
        let deadline = limit.earlier(plan.guard).earlier(path_deadline);
        if deadline.remaining(now) == 0 {
            return Verdict::Fallback(Refusal::Expired);
        }
        if self.entries.len() >= self.max_flows && !self.entries.contains_key(path) {
            return Verdict::Fallback(Refusal::Capacity);
        }
        let generation = plan.revision.generation;
        if !matches!(packet, Packet::RelatedError { .. }) {
            self.entries.insert(
                path.clone(),
                Live {
                    deadline,
                    path_deadline,
                    last_ms: now.boot_ms,
                    generation,
                },
            );
        }
        Verdict::Granted {
            generation,
            contributors: matches.len(),
            until_ms: deadline.utc_ms(),
        }
    }
}
