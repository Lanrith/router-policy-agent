//! Initiation semantics, after owner route and translation validation.
//! An endpoint's enrollment is relevant only on its contributing side.
use crate::{
    Direction, Peer, Rule, Service,
    schema::unicast,
    timing::{Clock, Deadline},
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, num::NonZeroU16, sync::Arc};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Hash, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    pub network: String,
    pub interface: String,
    pub parent: String,
    pub routing_domain: u32,
    pub incarnation: u64,
    pub vlan: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Hash, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Location {
    /// The selected route and address must both resolve into this network.
    Network {
        link: Attachment,
        prefix: IpNet,
        mac: String,
    },
    /// Attested external route only. An offline WAN has no such location.
    Internet { interface: String, generation: u64 },
    /// VPN, site and other routed peers selected explicitly by address.
    Routed { interface: String },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Hash, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub address: IpAddr,
    pub location: Location,
}

impl Endpoint {
    pub fn valid(&self) -> bool {
        unicast(self.address)
            && match &self.location {
                Location::Network { link, prefix, .. } => {
                    !link.network.is_empty()
                        && !link.interface.is_empty()
                        && link.incarnation != 0
                        && prefix.contains(&self.address)
                        && match (prefix, self.address) {
                            (IpNet::V4(net), IpAddr::V4(ip)) if net.prefix_len() < 31 => {
                                ip != net.network() && ip != net.broadcast()
                            }
                            _ => true,
                        }
                }
                Location::Internet {
                    interface,
                    generation,
                } => !interface.is_empty() && *generation != 0,
                Location::Routed { interface } => !interface.is_empty(),
            }
    }

    pub fn selected_by(&self, peer: &Peer) -> bool {
        match peer {
            Peer::Host(ip) => self.address == *ip,
            Peer::Cidr(prefix) => prefix.contains(&self.address),
            Peer::Network(name) => matches!(&self.location,
                Location::Network { link, prefix, .. } if link.network == *name && prefix.contains(&self.address)),
            Peer::Internet => matches!(self.location, Location::Internet { .. }),
        }
    }
}

/// Protocol, destination service and ICMP type on the final destination
/// leg. Source ports are used only to correlate replies.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Transport {
    Tcp {
        source: NonZeroU16,
        destination: NonZeroU16,
    },
    Udp {
        source: NonZeroU16,
        destination: NonZeroU16,
    },
    Icmp {
        kind: u8,
        code: u8,
        identifier: u16,
    },
    Icmpv6 {
        kind: u8,
        code: u8,
        identifier: u16,
    },
    Other(u8),
}

impl Transport {
    pub fn valid_for(self, destination: IpAddr) -> bool {
        match self {
            Self::Icmp { .. } => destination.is_ipv4(),
            Self::Icmpv6 { .. } => destination.is_ipv6(),
            // Do not let a second encoding bypass protocol or extension-header validation.
            Self::Other(number) => !matches!(number, 0 | 1 | 6 | 17 | 43 | 44 | 58 | 59 | 60 | 255),
            _ => true,
        }
    }
    pub fn matches(self, service: &Service) -> bool {
        match (self, service) {
            (_, Service::All) => true,
            (Self::Tcp { destination, .. }, Service::Tcp(ports))
            | (Self::Udp { destination, .. }, Service::Udp(ports)) => ports
                .iter()
                .any(|port| port.from <= destination && destination <= port.to),
            (Self::Icmp { kind, .. }, Service::Icmp(types))
            | (Self::Icmpv6 { kind, .. }, Service::Icmpv6(types)) => types.contains(&kind),
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Initiation {
    pub source: Endpoint,
    pub destination: Endpoint,
    pub transport: Transport,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
pub struct Episode {
    pub device_id: String,
    pub admission_id: String,
    pub nas: String,
    pub nas_epoch: String,
    pub session: String,
    pub attachment: String,
    pub address: IpAddr,
    pub ownership_generation: u64,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Ord, PartialOrd)]
pub struct Provenance {
    pub issuer: String,
    pub group_id: String,
    pub revision: String,
    pub rule_id: String,
    pub episode: Episode,
}

#[derive(Clone, Debug)]
pub struct Contribution {
    pub provenance: Provenance,
    pub device: Endpoint,
    pub rule: Arc<Rule>,
    pub deadline: Deadline,
}

impl Contribution {
    pub fn permits(&self, flow: &Initiation, now: Clock) -> bool {
        let (device, peer) = match self.rule.direction() {
            Direction::FromDevice => (&flow.source, &flow.destination),
            Direction::ToDevice => (&flow.destination, &flow.source),
        };
        self.deadline.remaining(now) > 0
            && self.provenance.episode.address == device.address
            && self.device == *device
            && matches!(device.location, Location::Network { .. })
            && device.valid()
            && peer.valid()
            && peer.selected_by(self.rule.peer())
            && flow.transport.valid_for(flow.destination.address)
            && flow.transport.matches(self.rule.service())
    }
}

/// Lanrith supplies its original ordered decision, including any mandatory
/// later veto, for the actual connection state on every applicable leg.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Baseline {
    Allow,
    Deny,
    Reject,
    Protected,
    Unmatched,
}

#[derive(Debug)]
pub enum Decision<'a> {
    Original(Baseline),
    Dynamic(Vec<&'a Contribution>),
}

pub fn decide<'a>(
    independent: Baseline,
    eligible: bool,
    flow: &Initiation,
    contributions: &'a [Contribution],
    now: Clock,
) -> Decision<'a> {
    if independent != Baseline::Unmatched || !eligible {
        return Decision::Original(independent);
    }
    let matching: Vec<_> = contributions
        .iter()
        .filter(|entry| entry.permits(flow, now))
        .collect();
    if matching.is_empty() {
        Decision::Original(independent)
    } else {
        Decision::Dynamic(matching)
    }
}
