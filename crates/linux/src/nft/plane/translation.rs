//! Pair the two conntrack namespaces of an owner-configured, one-to-one
//! translator. Partition first on real addresses and the real service. Only
//! then materialize the two wire representations with a common flow token.
use super::{
    Basis, Cell, Direction, Element, Error, Family, Grant, Manifest, Path, Region, Result, Role,
    Routes, Service, Span, number, peer, services,
};
use ipnet::Ipv6Net;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Translation {
    Nat64,
    Nat46,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub interface: String,
    pub index: u32,
    pub kind: Translation,
    pub prefix: Ipv6Net,
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

pub(super) fn validate(routes: &Routes, physical: &BTreeSet<u32>) -> Result<()> {
    if routes.mappings.len() > 4096 {
        return Err(Error::Capacity);
    }
    let mut by_index = BTreeMap::new();
    let mut by_name = BTreeMap::new();
    let mut aliases = BTreeSet::new();
    let mut originals = BTreeSet::new();
    for m in &routes.mappings {
        if m.index == 0
            || physical.contains(&m.index)
            || m.interface.is_empty()
            || m.interface.len() > 15
            || !m
                .interface
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
            || m.prefix.prefix_len() != 96
            || m.prefix.addr() != m.prefix.network()
            || m.prefix.contains(&m.ipv6)
            || !policy::schema::unicast(m.ipv4.into())
            || !policy::schema::unicast(m.ipv6.into())
            || !aliases.insert((m.index, m.ipv4))
            || !originals.insert((m.index, m.ipv6))
            || by_index
                .insert(m.index, (&m.interface, m.kind, m.prefix))
                .is_some_and(|v| v != (&m.interface, m.kind, m.prefix))
            || by_name
                .insert(&m.interface, m.index)
                .is_some_and(|v| v != m.index)
        {
            return Err(Error::Contract);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct Relay {
    index: u32,
    kind: Translation,
    prefix: u128,
    alias: u128,
    real: u128,
}

fn embed(span: Span, prefix: u128) -> Span {
    Span {
        lo: span.lo | prefix,
        hi: span.hi | prefix,
    }
}

impl Relay {
    fn new(mapping: &Mapping) -> Self {
        Self {
            index: mapping.index,
            kind: mapping.kind,
            prefix: mapping.prefix.network().to_bits(),
            alias: mapping.ipv4.to_bits().into(),
            real: mapping.ipv6.to_bits(),
        }
    }

    pub(super) fn families(self) -> (Family, Family) {
        match self.kind {
            Translation::Nat64 => (Family::V6, Family::V4),
            Translation::Nat46 => (Family::V4, Family::V6),
        }
    }

    fn legs(self, region: Region) -> Result<(Region, Region)> {
        let [src, dst, proto, service] = region.0;
        let alias = Span::one(self.alias);
        let (target, origin) = match self.kind {
            Translation::Nat64 if src == Span::one(self.real) && dst.hi <= u32::MAX.into() => {
                (embed(dst, self.prefix), alias)
            }
            Translation::Nat46 if dst == Span::one(self.real) && src.hi <= u32::MAX.into() => {
                (alias, embed(src, self.prefix))
            }
            _ => return Err(Error::Contract),
        };
        // Echo requests are types 8 and 128 respectively. Neither arbitrary
        // numeric ICMP types nor an unsupported protocol are copied across.
        let (wire_proto, wire_port) = match (self.kind, proto.lo, proto.hi, service) {
            (_, 6, 6, _) | (_, 17, 17, _) => (proto, service),
            (Translation::Nat64, 1, 1, Span { lo: 2048, hi: 2048 }) => {
                (Span::one(58), Span::one(32768))
            }
            (
                Translation::Nat46,
                58,
                58,
                Span {
                    lo: 32768,
                    hi: 32768,
                },
            ) => (Span::one(1), Span::one(2048)),
            _ => return Err(Error::Contract),
        };
        Ok((
            Region([src, target, wire_proto, wire_port]),
            Region([origin, dst, proto, service]),
        ))
    }

    pub(super) fn emit(self, cell: &Cell, path: Path, out: &mut Manifest) -> Result<()> {
        let (first, last) = self.legs(cell.region)?;
        let (client, server) = self.families();
        cell.leg(
            Path {
                family: client,
                egress: self.index,
                ..path
            },
            first,
            out,
        )?;
        cell.leg(
            Path {
                family: server,
                ingress: self.index,
                ..path
            },
            last,
            out,
        )?;
        // A sender may defer its identity check to the physical receiver
        // only for as long as that receiver independently confers a grant.
        // The same physical link can be on both sides of a translation.
        // Bind the sender family too, so its proof cannot authorize the
        // reverse handoff or borrow the other endpoint's deadline.
        for (endpoint, (ingress, family)) in cell
            .basis
            .0
            .iter()
            .zip([(path.egress, server), (path.ingress, client)])
        {
            if let Some(owner) = endpoint {
                let mut key = cell.delivery.to_ne_bytes().to_vec();
                key.extend(ingress.to_ne_bytes());
                out.push(Role::Relay(family), Element::plain(key, owner.until))?;
            }
        }
        Ok(())
    }
}

fn transport(service: &Service, family: Family) -> Vec<(Span, Span)> {
    let echo = if family == Family::V4 {
        (Span::one(1), Span::one(2048))
    } else {
        (Span::one(58), Span::one(32768))
    };
    match service {
        Service::All => vec![
            (Span::one(6), Span { lo: 1, hi: 65535 }),
            (Span::one(17), Span { lo: 1, hi: 65535 }),
            echo,
        ],
        Service::Tcp(_) | Service::Udp(_) => services(service, family),
        Service::Icmp(types) if family == Family::V4 && types.contains(&8) => vec![echo],
        Service::Icmpv6(types) if family == Family::V6 && types.contains(&128) => vec![echo],
        _ => Vec::new(),
    }
}

pub(super) fn project(
    routes: &Routes,
    grouped: &mut BTreeMap<Path, Vec<(Region, Basis)>>,
    grant: &Grant,
    basis: &Basis,
    device_index: u32,
    work: &mut usize,
    count: &mut usize,
) -> Result<()> {
    let from = grant.direction == Direction::FromDevice;
    let address = grant.endpoint.address;
    let device = Span::one(number(address));
    *work = work
        .checked_sub(routes.mappings.len())
        .ok_or(Error::Capacity)?;
    for mapping in &routes.mappings {
        let relay = Relay::new(mapping);
        let (client, server) = relay.families();
        let mapped_device = from == (mapping.kind == Translation::Nat64);
        if mapped_device && address != IpAddr::V6(mapping.ipv6)
            || !mapped_device && !address.is_ipv4()
        {
            continue;
        }
        let transport = transport(&grant.service, server);
        if transport.is_empty() {
            continue;
        }
        *work = work
            .checked_sub(routes.routes.len())
            .ok_or(Error::Capacity)?;
        for route in &routes.routes {
            if route.prefix.addr().is_ipv4() != mapped_device {
                continue;
            }
            let Some(mut other) = peer(route, &grant.peer) else {
                continue;
            };
            if !mapped_device {
                let Some(exact) = other.intersect(Span::one(relay.real)) else {
                    continue;
                };
                other = exact;
            }
            let index = routes
                .interfaces
                .get(&route.interface)
                .ok_or(Error::Contract)?
                .index;
            let (ingress, egress, src, dst) = if from {
                (device_index, index, device, other)
            } else {
                (index, device_index, other, device)
            };
            let path = Path {
                family: client,
                ingress,
                egress,
                relay: Some(relay),
            };
            for (proto, service) in &transport {
                *count += 1;
                if *count > super::MAX_CELLS * 4 {
                    return Err(Error::Capacity);
                }
                grouped
                    .entry(path)
                    .or_default()
                    .push((Region([src, dst, *proto, *service]), basis.clone()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn mapping(kind: Translation) -> Mapping {
        Mapping {
            interface: "tun".into(),
            index: 4,
            kind,
            prefix: "fd64::/96".parse().unwrap(),
            ipv4: "10.0.0.42".parse().unwrap(),
            ipv6: "fd00::1".parse().unwrap(),
        }
    }
    #[test]
    fn t07_hairpin_handoff_is_family_and_endpoint_specific() {
        let relay = Relay::new(&mapping(Translation::Nat64));
        let client = "fd00::1".parse().unwrap();
        let server = "192.0.2.72".parse().unwrap();
        let region = Region([
            Span::one(number(client)),
            Span::one(number(server)),
            Span::one(17),
            Span::one(53),
        ]);
        let path = Path {
            family: Family::V6,
            ingress: 3,
            egress: 3,
            relay: Some(relay),
        };
        let identity = |address, until| super::super::Identity {
            address,
            until,
            mac: "02:00:00:01:02:03".parse().unwrap(),
            episode: "e".repeat(64),
        };
        let mut cell = Cell {
            region,
            flow: 0xa0000001,
            delivery: 0xa0000002,
            basis: Basis([Some(identity(client, 137)), Some(identity(server, 580))]),
        };
        let mut manifest = Manifest::default();
        cell.emit(path, &mut manifest, &Default::default()).unwrap();
        let client_send = Role::Relay(Family::V6);
        let server_send = Role::Relay(Family::V4);
        assert_eq!(manifest.0[&client_send][0].until, 580);
        assert_eq!(manifest.0[&server_send][0].until, 137);
        assert_eq!(
            manifest.0[&client_send][0].key,
            manifest.0[&server_send][0].key
        );
        cell.basis.0[0] = None;
        let mut survivor = Manifest::default();
        cell.emit(path, &mut survivor, &Default::default()).unwrap();
        assert!(!survivor.0.contains_key(&server_send));
        assert_eq!(survivor.0[&client_send][0].until, 580);
    }

    #[test]
    fn t07_arbitrary_prefix_exact_encodings_and_icmp_service_semantics() {
        let address = Span::one(number("fd00::1".parse().unwrap()));
        let remote = Span::prefix("192.0.2.128/25".parse().unwrap());
        let alias = Span::one(number("10.0.0.42".parse().unwrap()));
        let embedded = Span::prefix("fd64::c000:280/121".parse().unwrap());
        let v4 = Span::one(1);
        let echo4 = Span::one(8 << 8);
        let v6 = Span::one(58);
        let echo6 = Span::one(128 << 8);
        let request = Region([address, remote, v4, echo4]);
        let nat64 = Relay::new(&mapping(Translation::Nat64));
        let (client, server) = nat64.legs(request).unwrap();
        assert_eq!(client.0, [address, embedded, v6, echo6]);
        assert_eq!(server.0, [alias, remote, v4, echo4]);
        let nat46 = Relay::new(&mapping(Translation::Nat46));
        let (client, server) = nat46.legs(Region([remote, address, v6, echo6])).unwrap();
        assert_eq!(client.0, [remote, alias, v4, echo4]);
        assert_eq!(server.0, [embedded, address, v6, echo6]);
        assert!(nat46.legs(Region([remote, address, v4, echo4])).is_err());
        assert!(
            nat64
                .legs(Region([address, remote, v4, Span::one(0)]))
                .is_err()
        );
        assert!(nat64.legs(Region([alias, remote, v4, echo4])).is_err());
        assert!(transport(&Service::Icmpv6(BTreeSet::from([128])), Family::V4).is_empty());
    }
}
