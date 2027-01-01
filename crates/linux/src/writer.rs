//! Typed, finite authority for the privileged element writer. No object
//! names, nft expressions, paths, command lines or modes cross this boundary.
use evidence::{Mac, digest};
use policy::{
    Direction, Peer, Service,
    decision::{Contribution, Endpoint, Location},
    schema::{MAX_PORTS, unicast},
    timing::{Clock, Profile},
};
use reconcile::{
    config::{Installation, is_digest},
    engine::{Proposal, Revision},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub endpoint: Endpoint,
    pub episode: String,
    pub direction: Direction,
    pub peer: Peer,
    pub service: Service,
    pub expires_ms: u64,
    pub expires_boot_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Publish {
    pub schema: u8,
    pub owner_revision: String,
    pub revision: Revision,
    pub anchor: Clock,
    pub directory_receipt: String,
    pub position: evidence::radius::Position,
    pub grants: Vec<Grant>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Publish(Publish),
    Withdraw {},
    Inspect {},
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Verified,
    Empty,
    Superseded,
    Unsupported,
    Disabled,
    Unverified,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Readback {
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<Revision>,
    pub inspected_ms: u64,
    pub entries: usize,
    pub remaining_ms: u64,
    pub unsupported: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("writer_clock")]
    Clock,
    #[error("writer_guard")]
    Guard,
    #[error("writer_staging")]
    Staging,
    #[error("writer_element_timeout")]
    ElementTimeout,
    #[error("writer_kernel_timeout")]
    KernelTimeout,
    #[error("writer_inspection_timeout")]
    InspectionTimeout,
    #[error("writer_activation_timeout")]
    ActivationTimeout,
    #[error("writer_authority")]
    Authority,
    #[error("writer_superseded")]
    Superseded,
    #[error("writer_activation_superseded")]
    ActivationSuperseded,
    #[error("writer_generation")]
    Generation,
    #[error("writer_expired")]
    Expired,
    #[error("writer_capacity")]
    Capacity,
    #[error("writer_disabled")]
    Disabled,
    #[error("writer_contract")]
    Contract,
    #[error("writer_program")]
    Program,
    #[error("writer_layout")]
    Layout,
    #[error("writer_route_unavailable")]
    RouteUnavailable,
    #[error("writer_route_replaced")]
    RouteReplaced,
    #[error("writer_route_authority")]
    RouteAuthority,
    #[error("writer_route_capacity")]
    RouteCapacity,
    #[error("writer_route_syntax")]
    RouteSyntax,
    #[error("writer_route_shape")]
    RouteShape,
    #[error("writer_route_clock")]
    RouteClock,
    #[error("writer_route_age")]
    RouteAge,
    #[error("writer_route_layout")]
    RouteLayout,
    #[error("writer_link")]
    Link,
    #[error("writer_tracking_capacity")]
    TrackingCapacity,
    #[error("writer_element_count")]
    ElementCount,
    #[error("writer_element_lifetime")]
    ElementLifetime,
    #[error("writer_readback")]
    Verification,
    #[error("writer_netlink")]
    Kernel,
}

impl Grant {
    fn from_contribution(value: &Contribution) -> Result<Self, Error> {
        let episode =
            digest(&serde_json::to_vec(&value.provenance.episode).map_err(|_| Error::Authority)?);
        Ok(Self {
            endpoint: value.device.clone(),
            episode,
            direction: value.rule.direction(),
            peer: value.rule.peer().clone(),
            service: value.rule.service().clone(),
            expires_ms: value.deadline.utc_ms(),
            expires_boot_ms: value.deadline.boot_ms(),
        })
    }
    pub fn remaining(&self, now: Clock) -> u64 {
        self.expires_ms
            .saturating_sub(now.utc_ms)
            .min(self.expires_boot_ms.saturating_sub(now.boot_ms))
    }
    fn valid(&self, site: &Installation, now: Clock) -> bool {
        let Location::Network { link, prefix, mac } = &self.endpoint.location else {
            return false;
        };
        let service = match &self.service {
            Service::Tcp(ports) | Service::Udp(ports) => {
                (1..=MAX_PORTS).contains(&ports.len())
                    && ports.iter().all(|p| p.from <= p.to)
                    && ports
                        .windows(2)
                        .all(|p| p[0].to.get().saturating_add(1) < p[1].from.get())
            }
            Service::Icmp(types) | Service::Icmpv6(types) => !types.is_empty(),
            Service::All => true,
        };
        let peer = match &self.peer {
            Peer::Host(ip) => unicast(*ip),
            Peer::Cidr(prefix) => {
                prefix.network() == prefix.addr()
                    && !matches!(prefix.addr(),std::net::IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
            }
            Peer::Network(name) => site
                .topology
                .networks
                .iter()
                .any(|n| n.link.network == *name),
            Peer::Internet => true,
        };
        service
            && peer
            && self.endpoint.valid()
            && mac.parse::<Mac>().is_ok_and(|id| id.to_string() == *mac)
            && site
                .topology
                .networks
                .iter()
                .any(|n| n.link == *link && n.admits(prefix))
            && is_digest(&self.episode)
            && self.expires_ms.saturating_sub(now.utc_ms) <= site.timing.lifetime_ms
            && self.expires_boot_ms.saturating_sub(now.boot_ms) <= site.timing.lifetime_ms
    }
}

impl Publish {
    pub fn new(
        owner_revision: &str,
        batch: &reconcile::engine::Collection,
        plan: &Proposal,
    ) -> Result<Self, Error> {
        // Keep each contributor and deadline in reconciliation. Only
        // identical wire entries can share one encoder and kernel projection.
        let mut seen = std::collections::HashSet::new();
        Ok(Self {
            schema: 1,
            owner_revision: owner_revision.into(),
            revision: plan.revision,
            anchor: batch.anchor,
            directory_receipt: plan.directory_receipt.clone(),
            position: (&batch.checkpoint).into(),
            grants: plan
                .surviving()
                .filter(|grant| {
                    seen.insert((
                        &grant.provenance.episode,
                        &grant.device,
                        grant.rule.direction(),
                        grant.rule.peer(),
                        grant.rule.service(),
                        grant.deadline.utc_ms(),
                        grant.deadline.boot_ms(),
                    ))
                })
                .map(Grant::from_contribution)
                .collect::<Result<_, _>>()?,
        })
    }
    pub fn validate(
        &self,
        site: &Installation,
        profile: Profile,
        last: Option<Revision>,
        now: Clock,
    ) -> Result<(), Error> {
        let rev = self.revision;
        if self.schema != 1
            || !is_digest(&self.directory_receipt)
            || !evidence::identifier(&self.position.epoch)
            || self.owner_revision != site.owner_revision
            || rev.topology_generation != site.topology.generation
        {
            return Err(Error::Authority);
        }
        if rev.generation == 0
            || rev.writer_epoch == 0
            || last.is_some_and(|old| {
                (rev.writer_epoch, rev.generation) <= (old.writer_epoch, old.generation)
            })
        {
            return Err(Error::Generation);
        }
        if now.check(self.anchor, profile).is_err()
            || profile.guard(self.anchor).remaining(now) <= site.timing.timer_error_ms
        {
            return Err(Error::Guard);
        }
        if self.grants.len() > site.capacity {
            return Err(Error::Capacity);
        }
        let mut identities = BTreeMap::new();
        let mut overtaken = false;
        for grant in &self.grants {
            overtaken |= grant.remaining(now) <= 2 * profile.timing().timer_error_ms;
            if !grant.valid(site, now) {
                return Err(Error::Authority);
            }
            let Location::Network { link, .. } = &grant.endpoint.location else {
                return Err(Error::Authority);
            };
            let key = (link.routing_domain, grant.endpoint.address);
            let holder = (&grant.episode, &grant.endpoint);
            if identities
                .insert(key, holder)
                .is_some_and(|prior| prior != holder)
            {
                return Err(Error::Authority);
            }
        }
        // Transport and queueing can consume the remaining timer margin.
        // No kernel operation has occurred. Leave the prior lease untouched
        // and require a new proposal with the independent survivors.
        if overtaken {
            return Err(Error::Superseded);
        }
        Ok(())
    }
}
