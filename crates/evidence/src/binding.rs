//! Join independently collected attachment and address observations with
//! a live upstream session. No DHCP, ARP or NDP probes are generated.
mod delegation;
pub use delegation::Delegation;
pub mod sample;
use crate::{
    Mac, identifier,
    radius::{Replay, Session},
};
use ipnet::IpNet;
use policy::{
    decision::{Attachment, Endpoint, Episode, Location},
    timing::{Clock, Observation, Profile},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub link: Attachment,
    pub prefixes: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet_id: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Port {
    pub nas_id: String,
    pub attachment: String,
    pub networks: BTreeSet<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Topology {
    pub schema: u8,
    pub generation: u64,
    pub networks: Vec<Network>,
    pub ports: Vec<Port>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementProof {
    pub admission_id: String,
    pub nas_id: String,
    pub session_id: String,
    pub attachment: String,
    pub mac: Mac,
    pub link: Attachment,
    pub observed: Observation,
    pub ingress_verified: bool,
    pub delivery_verified: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofKind {
    Dhcp,
    Static,
    AuthenticatedIpv6,
    Enforced,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Current,
    Released,
    Declined,
    Disputed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ownership {
    pub admission_id: String,
    pub address: IpAddr,
    pub link: Attachment,
    pub mac: Mac,
    pub generation: u64,
    pub kind: ProofKind,
    pub state: State,
    pub observed: Observation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_observed: Option<Observation>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    pub schema: u8,
    pub topology_generation: u64,
    pub sequence: u64,
    pub before: Vec<PlacementProof>,
    pub ownership: Vec<Ownership>,
    pub after: Vec<PlacementProof>,
}

#[derive(
    Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize, thiserror::Error,
)]
#[serde(rename_all = "snake_case")]
pub enum Issue {
    #[error("topology")]
    Topology,
    #[error("duplicate_session")]
    DuplicateSession,
    #[error("placement")]
    Placement,
    #[error("missing_ownership")]
    MissingOwnership,
    #[error("disputed_ownership")]
    DisputedOwnership,
    #[error("stale")]
    Stale,
    #[error("ipv6_evidence")]
    Ipv6Evidence,
    #[error("capacity")]
    Capacity,
}

pub struct Index<'a> {
    networks: BTreeMap<&'a str, &'a Network>,
    ports: BTreeMap<(&'a str, &'a str), &'a Port>,
    generation: u64,
}

impl Topology {
    pub fn index(&self) -> Result<Index<'_>, Issue> {
        if self.schema != 1
            || self.generation == 0
            || self.networks.len() > 512
            || self.ports.len() > 4096
        {
            return Err(Issue::Topology);
        }
        let mut networks = BTreeMap::new();
        let mut subnet_ids = BTreeSet::new();
        for network in &self.networks {
            let link = &network.link;
            if !identifier(&link.network)
                || !identifier(&link.interface)
                || !identifier(&link.parent)
                || link.interface.len() > 15
                || link.parent.len() > 15
                || link.incarnation == 0
                || link.vlan > 4094
                || (network.prefixes.is_empty() && network.subnet_id.is_none())
                || network
                    .subnet_id
                    .is_some_and(|id| id >= (1_u64 << 61) || !subnet_ids.insert(id))
                || network.prefixes.len() > 128
                || network
                    .prefixes
                    .iter()
                    .any(|prefix| prefix.addr() != prefix.network())
                || networks.insert(link.network.as_str(), network).is_some()
            {
                return Err(Issue::Topology);
            }
        }
        let mut ports = BTreeMap::new();
        for port in &self.ports {
            let key = (port.nas_id.as_str(), port.attachment.as_str());
            if !identifier(key.0)
                || !identifier(key.1)
                || port.networks.is_empty()
                || ports.insert(key, port).is_some()
            {
                return Err(Issue::Topology);
            }
            let mut vlans = BTreeSet::new();
            for name in &port.networks {
                let network = networks.get(name.as_str()).ok_or(Issue::Topology)?;
                if !vlans.insert(network.link.vlan) {
                    return Err(Issue::Topology);
                }
            }
        }
        Ok(Index {
            networks,
            ports,
            generation: self.generation,
        })
    }
}

impl Index<'_> {
    pub fn has_network(&self, name: &str) -> bool {
        self.networks.contains_key(name)
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub device_key: String,
    pub mac: Mac,
    pub admission_id: String,
    pub nas: String,
    pub nas_epoch: String,
    pub session: String,
    pub attachment: String,
    pub generation: u64,
    pub endpoint: Endpoint,
    pub observations: Vec<Observation>,
}

impl Binding {
    pub fn episode(&self, device_id: &str) -> Episode {
        Episode {
            device_id: device_id.to_owned(),
            admission_id: self.admission_id.clone(),
            nas: self.nas.clone(),
            nas_epoch: self.nas_epoch.clone(),
            session: self.session.clone(),
            attachment: self.attachment.clone(),
            address: self.endpoint.address,
            ownership_generation: self.generation,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Verification {
    pub recent: crate::radius::Recent,
    pub bindings: Vec<Binding>,
    pub issues: BTreeMap<Issue, usize>,
}

impl Verification {
    fn record(&mut self, row: Option<usize>, issue: Issue) {
        if let Some(index) = row {
            self.recent.entries[index].issues.insert(issue);
        }
        *self.issues.entry(issue).or_default() += 1;
    }
}

fn placement<'a>(
    proof: &PlacementProof,
    session: &Session,
    topology: &'a Index<'_>,
    now: Clock,
    profile: Profile,
) -> Result<&'a Network, Issue> {
    let login = &session.admission;
    let link = &proof.link;
    let port = topology
        .ports
        .get(&(session.nas_id.as_str(), login.attachment.as_str()))
        .ok_or(Issue::Placement)?;
    let network = topology
        .networks
        .get(link.network.as_str())
        .ok_or(Issue::Placement)?;
    if proof.admission_id != login.id
        || proof.nas_id != session.nas_id
        || proof.session_id != session.session_id
        || proof.attachment != login.attachment
        || proof.mac != login.mac
        || !proof.ingress_verified
        || !proof.delivery_verified
        || network.link != *link
        || !port.networks.contains(&link.network)
        || session.vlan.is_some_and(|v| v != link.vlan)
        || login
            .expected_network
            .as_ref()
            .is_some_and(|name| name != &link.network)
        || login.sent_vlan.is_some_and(|v| v != link.vlan)
        || proof.observed.observed_ms < session.started_ms
    {
        return Err(Issue::Placement);
    }
    proof.observed.end(now, profile).map_err(|_| Issue::Stale)?;
    Ok(network)
}

fn verify_address(
    session: &Session,
    network: &Network,
    owner: &Ownership,
    mut evidence: Vec<Observation>,
    now: Clock,
    profile: Profile,
) -> Result<Binding, Issue> {
    let login = &session.admission;
    if owner.state != State::Current
        || owner.generation == 0
        || owner.mac != login.mac
        || owner.link != network.link
        || owner.observed.valid_until_ms.is_none()
        || owner.admission_id != login.id
    {
        return Err(Issue::DisputedOwnership);
    }
    let prefix = network
        .prefixes
        .iter()
        .filter(|prefix| prefix.contains(&owner.address))
        .max_by_key(|prefix| prefix.prefix_len())
        .ok_or(Issue::MissingOwnership)?;
    let endpoint = Endpoint {
        address: owner.address,
        location: Location::Network {
            link: network.link.clone(),
            prefix: *prefix,
            mac: owner.mac.to_string(),
        },
    };
    if !endpoint.valid() {
        return Err(Issue::MissingOwnership);
    }
    match (owner.address, owner.kind) {
        (IpAddr::V4(_), ProofKind::Dhcp | ProofKind::Static) => {}
        (_, ProofKind::Enforced) => {}
        (IpAddr::V6(_), ProofKind::AuthenticatedIpv6) => {
            let link = owner.link_observed.ok_or(Issue::Ipv6Evidence)?;
            if !session.addresses.contains(&owner.address) || link.observed_ms < session.started_ms
            {
                return Err(Issue::Ipv6Evidence);
            }
            evidence.push(link);
        }
        _ => return Err(Issue::MissingOwnership),
    }
    evidence.push(owner.observed);
    profile
        .lease(now, &evidence, None)
        .map_err(|_| Issue::Stale)?;
    Ok(Binding {
        device_key: login.device_key.clone(),
        mac: login.mac,
        admission_id: login.id.clone(),
        nas: session.nas_id.clone(),
        nas_epoch: session.nas_epoch.clone(),
        session: session.session_id.clone(),
        attachment: login.attachment.clone(),
        generation: owner.generation,
        endpoint,
        observations: evidence,
    })
}

fn placements(proofs: &[PlacementProof]) -> BTreeMap<&str, Option<&PlacementProof>> {
    let mut map = BTreeMap::new();
    for proof in proofs {
        map.entry(proof.admission_id.as_str())
            .and_modify(|v| *v = None)
            .or_insert(Some(proof));
    }
    map
}

/// A single disputed IP removes only that address. A disputed MAC or device
/// identity withholds both claimants, including a roaming overlap.
pub fn verify(
    topology: &Index<'_>,
    facts: &Facts,
    replay: &Replay,
    now: Clock,
    profile: Profile,
) -> Result<Verification, Issue> {
    if facts.schema != 1 || facts.topology_generation != topology.generation || facts.sequence == 0
    {
        return Err(Issue::Topology);
    }
    if facts.before.len() > 4096 || facts.after.len() > 4096 || facts.ownership.len() > 32_768 {
        return Err(Issue::Capacity);
    }
    let mut result = Verification {
        recent: replay.recent(),
        ..Verification::default()
    };
    let rows: BTreeMap<_, _> = result
        .recent
        .entries
        .iter()
        .enumerate()
        .filter(|(_, r)| r.admission.accepted && !r.retired)
        .map(|(idx, r)| (r.admission.id.clone(), idx))
        .collect();
    let mut macs = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut conflict_macs = BTreeSet::new();
    let mut conflict_keys = BTreeSet::new();
    for session in replay
        .all_sessions()
        .filter(|s| s.observed.end(now, profile).is_ok())
    {
        let login = &session.admission;
        if !macs.insert(login.mac) {
            conflict_macs.insert(login.mac);
        }
        if !keys.insert(&login.device_key) {
            conflict_keys.insert(&login.device_key);
        }
    }
    let before = placements(&facts.before);
    let after = placements(&facts.after);
    let mut owners = BTreeMap::<&str, Vec<&Ownership>>::new();
    let mut addresses = BTreeSet::new();
    let mut disputed = BTreeSet::new();
    for claim in &facts.ownership {
        owners.entry(&claim.admission_id).or_default().push(claim);
        let key = (claim.link.routing_domain, claim.address);
        if !addresses.insert(key) {
            disputed.insert(key);
        }
    }
    for session in replay.observed_sessions() {
        let login = &session.admission;
        let row = rows.get(&login.id).copied();
        let eligible = login.source == Some(crate::radius::Source::Upstream);
        if !eligible && row.is_none() {
            continue;
        }
        if conflict_macs.contains(&login.mac) || conflict_keys.contains(&login.device_key) {
            result.record(row, Issue::DuplicateSession);
            continue;
        }
        let id = login.id.as_str();
        let (Some(Some(first)), Some(Some(last))) = (before.get(id), after.get(id)) else {
            result.record(row, Issue::Placement);
            continue;
        };
        let network = match (
            placement(first, session, topology, now, profile),
            placement(last, session, topology, now, profile),
        ) {
            (Ok(a), Ok(b)) if a == b && first.observed.observed_ms <= last.observed.observed_ms => {
                a
            }
            (Err(issue), _) | (_, Err(issue)) => {
                result.record(row, issue);
                continue;
            }
            _ => {
                result.record(row, Issue::Placement);
                continue;
            }
        };
        if let Some(index) = row {
            result.recent.entries[index].verified_network = Some(network.link.network.clone());
        }
        // A local or cached admission can be diagnosed, never compiled.
        if !eligible {
            continue;
        }
        let Some(claims) = owners.get(id) else {
            result.record(row, Issue::MissingOwnership);
            continue;
        };
        for owner in claims {
            if disputed.contains(&(owner.link.routing_domain, owner.address)) {
                result.record(row, Issue::DisputedOwnership);
                continue;
            }
            let evidence = vec![session.observed, first.observed, last.observed];
            match verify_address(session, network, owner, evidence, now, profile) {
                Ok(binding) => result.bindings.push(binding),
                Err(issue) => result.record(row, issue),
            }
        }
    }
    Ok(result)
}
