//! Disjoint packet ranges for the owner-installed program. No address,
//! protocol or port range is enumerated. On narrowing only the continuously
//! justified intersection keeps its conntrack token.
use super::{
    Error, Result,
    objects::{Element, Family, Manifest, Role},
};
use crate::writer::{Grant, Publish};
use evidence::Mac;
use ipnet::IpNet;
use policy::{
    Direction, Peer, Service,
    decision::Location,
    timing::{Clock, Profile},
};
use reconcile::config::Installation;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

mod networks;
use networks::Networks;
mod translation;
use translation::Relay;
pub use translation::{Mapping, Translation};

const MAX_CELLS: usize = 16_384;
const MAX_WORK: usize = 4_194_304;
pub const DYNAMIC: u32 = 0xa0000000;
pub const DELIVERY: u32 = 0x10000000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Class {
    Network(String),
    Routed,
    Internet,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub interface: String,
    pub prefix: IpNet,
    pub class: Class,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub index: u32,
    pub incarnation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Routes {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegations: Vec<evidence::binding::Delegation>,
    pub schema: u8,
    pub topology_generation: u64,
    pub generation: u64,
    pub sampled: Clock,
    pub interfaces: BTreeMap<String, Link>,
    pub routes: Vec<Route>,
    #[serde(default)]
    pub mappings: Vec<Mapping>,
    pub wan_online: bool,
    pub unsupported_paths: usize,
}

impl Routes {
    /// Accept an independent owner refresh only if it confirms the entire
    /// staged projection. A newer sample cannot extend this transaction.
    pub fn confirm(&self, mut current: Self, now: Clock, profile: Profile) -> Result<()> {
        current
            .sampled
            .check(self.sampled, profile)
            .map_err(|_| Error::RouteClock)?;
        now.check(current.sampled, profile)
            .map_err(|_| Error::RouteClock)?;
        now.check(self.sampled, profile)
            .map_err(|_| Error::RouteClock)?;
        if now.boot_ms - self.sampled.boot_ms >= profile.timing().withdrawal_ms {
            return Err(Error::RouteAge);
        }
        current.sampled = self.sampled;
        if current != *self {
            return Err(Error::Generation);
        }
        Ok(())
    }

    pub fn validate(
        &self,
        site: &Installation,
        profile: Profile,
        now: Clock,
        guarded: &BTreeSet<String>,
    ) -> Result<()> {
        if self.schema != 1
            || self.topology_generation != site.topology.generation
            || self.generation == 0
            || self.routes.len() > 4096
            || self.interfaces.len() > 512
            || self.interfaces.keys().any(|name| !guarded.contains(name))
        {
            return Err(Error::RouteLayout);
        }
        now.check(self.sampled, profile)
            .map_err(|_| Error::RouteClock)?;
        if now.boot_ms - self.sampled.boot_ms >= site.timing.withdrawal_ms {
            return Err(Error::RouteAge);
        }
        let mut seen = BTreeSet::new();
        for link in self.interfaces.values() {
            if link.index == 0 || link.incarnation == 0 || !seen.insert(link.index) {
                return Err(Error::RouteLayout);
            }
        }
        translation::validate(self, &seen)?;
        let resolved = site
            .topology
            .resolve(&self.delegations)
            .map_err(|_| Error::RouteLayout)?;
        let mut ranges = BTreeMap::new();
        for route in &self.routes {
            let link = self
                .interfaces
                .get(&route.interface)
                .ok_or(Error::RouteLayout)?;
            let lo = route.prefix.network();
            let hi = route.prefix.broadcast();
            if lo != route.prefix.addr() || ranges.insert(lo, hi).is_some() {
                return Err(Error::RouteLayout);
            }
            match &route.class {
                Class::Network(name) => {
                    if !resolved.networks.iter().any(|network| {
                        network.link.network == *name
                            && network.link.interface == route.interface
                            && network.link.incarnation == link.incarnation
                            && network.prefixes.iter().any(|n| n.contains(&route.prefix))
                    }) {
                        return Err(Error::RouteLayout);
                    }
                }
                Class::Internet => {
                    if !self.wan_online
                        || self.delegations.iter().any(|d| {
                            let pool = IpNet::V6(d.pool);
                            pool.contains(&route.prefix) || route.prefix.contains(&pool)
                        })
                        || resolved.networks.iter().any(|network| {
                            network.link.interface == route.interface
                                || network
                                    .prefixes
                                    .iter()
                                    .any(|n| n.contains(&lo) || route.prefix.contains(&n.addr()))
                        })
                    {
                        return Err(Error::RouteLayout);
                    }
                }
                Class::Routed => {}
            }
        }
        // An overlapping route would make the interface/address pairing
        // ambiguous. The owner supplies a disjoint longest-prefix partition.
        let mut previous = None;
        for (start, end) in ranges {
            if previous.is_some_and(|last| last >= start) {
                return Err(Error::RouteLayout);
            }
            previous = Some(end)
        }
        Ok(())
    }

    fn device(&self, grant: &Grant) -> Result<u32> {
        let Location::Network { link, prefix, .. } = &grant.endpoint.location else {
            return Err(Error::Authority);
        };
        let interface = self
            .interfaces
            .get(&link.interface)
            .ok_or(Error::Contract)?;
        if link.routing_domain != 0
            || link.incarnation != interface.incarnation
            || !self.routes.iter().any(|r| {
                r.interface == link.interface
                    && prefix.contains(&r.prefix)
                    && r.prefix.contains(&grant.endpoint.address)
                    && matches!(&r.class,Class::Network(name) if *name==link.network)
            })
        {
            return Err(Error::Contract);
        }
        Ok(interface.index)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Span {
    lo: u128,
    hi: u128,
}
impl Span {
    fn one(value: u128) -> Self {
        Self {
            lo: value,
            hi: value,
        }
    }
    fn intersect(self, b: Self) -> Option<Self> {
        let lo = self.lo.max(b.lo);
        let hi = self.hi.min(b.hi);
        (lo <= hi).then_some(Self { lo, hi })
    }
    fn prefix(net: IpNet) -> Self {
        Self {
            lo: number(net.network()),
            hi: number(net.broadcast()),
        }
    }
}

fn number(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(a) => u128::from(a.to_bits()),
        IpAddr::V6(a) => a.to_bits(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Path {
    family: Family,
    relay: Option<Relay>,
    ingress: u32,
    egress: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Region([Span; 4]);

impl Region {
    fn key(self, path: Path, upper: bool) -> Vec<u8> {
        // nft evaluates interval concatenations in network byte order.
        // Two- and one-byte registers occupy four bytes in the ABI.
        let mut data = Vec::with_capacity(48);
        data.extend(path.ingress.to_be_bytes());
        data.extend(path.egress.to_be_bytes());
        let [source, destination, protocol, port] = self.0.map(|s| if upper { s.hi } else { s.lo });
        for address in [source, destination] {
            data.extend(&address.to_be_bytes()[16 - path.family.size()..]);
        }
        data.extend([protocol as u8, 0, 0, 0]);
        data.extend((port as u16).to_be_bytes());
        data.extend([0, 0]);
        data
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Identity {
    address: IpAddr,
    mac: Mac,
    episode: String,
    until: u64,
}

impl Identity {
    fn same(&self, b: &Self) -> bool {
        self.address == b.address && self.mac == b.mac && self.episode == b.episode
    }
    fn emit(&self, out: &mut Manifest, family: Family, index: u32, token: u32) -> Result<()> {
        let mut key = token.to_ne_bytes().to_vec();
        key.extend(index.to_ne_bytes());
        key.extend(&number(self.address).to_be_bytes()[16 - family.size()..]);
        out.push(
            Role::Target(family),
            Element::plain(key.clone(), self.until),
        )?;
        key.extend(self.mac.octets());
        key.extend([0, 0]);
        out.push(
            Role::Source(family),
            Element::plain(key.clone(), self.until),
        )?;
        key[..4].copy_from_slice(&(token | DELIVERY).to_ne_bytes());
        out.push(Role::Delivery(family), Element::plain(key, self.until))
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Basis([Option<Identity>; 2]);

impl Basis {
    fn until(&self) -> Result<u64> {
        self.0
            .iter()
            .flatten()
            .map(|h| h.until)
            .max()
            .ok_or(Error::Authority)
    }
    fn merge(&mut self, other: &Self) -> Result<()> {
        for (ours, theirs) in self.0.iter_mut().zip(&other.0) {
            let Some(new) = theirs else { continue };
            if let Some(current) = ours {
                if !current.same(new) {
                    return Err(Error::Authority);
                }
                current.until = current.until.max(new.until)
            } else {
                *ours = Some(new.clone())
            }
        }
        Ok(())
    }
    fn same_owners(&self, other: &Self) -> bool {
        self.0.iter().zip(&other.0).all(|(a, b)| match (a, b) {
            (Some(left), Some(right)) => left.same(right),
            (None, None) => true,
            _ => false,
        })
    }
    fn continuous_until(&self, prior: &Self) -> u64 {
        let mut overlap = 0;
        for (new, old) in self.0.iter().zip(&prior.0) {
            if let (Some(new), Some(old)) = (new, old) {
                if !old.same(new) {
                    return 0;
                }
                overlap = overlap.max(old.until);
            }
        }
        overlap
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Cell {
    region: Region,
    basis: Basis,
    flow: u32,
    delivery: u32,
}

impl Cell {
    fn leg(&self, path: Path, region: Region, out: &mut Manifest) -> Result<()> {
        let until = self.basis.until()?;
        let lo = region.key(path, false);
        let hi = region.key(path, true);
        let checked = |key: &[u8]| [&self.flow.to_be_bytes()[..], key].concat();
        out.push(
            Role::Check(path.family),
            Element {
                key: checked(&lo),
                end: Some(checked(&hi)),
                value: Some(self.delivery.to_ne_bytes().to_vec()),
                until,
            },
        )?;
        out.push(
            Role::Start(path.family),
            Element {
                key: lo,
                end: Some(hi),
                value: Some(self.flow.to_ne_bytes().to_vec()),
                until,
            },
        )?;
        Ok(())
    }

    fn emit(&self, path: Path, out: &mut Manifest, networks: &Networks) -> Result<()> {
        let until = self.basis.until()?;
        if let Some(relay) = path.relay {
            relay.emit(self, path, out)?;
        } else if !networks.emit_cell(self, path, out)? {
            self.leg(path, self.region, out)?;
        }
        out.push(
            Role::Live,
            Element::plain(self.delivery.to_ne_bytes().to_vec(), until),
        )?;
        for (index, basis) in [path.ingress, path.egress].into_iter().zip(&self.basis.0) {
            if let Some(identity) = basis {
                let family = if identity.address.is_ipv4() {
                    Family::V4
                } else {
                    Family::V6
                };
                identity.emit(out, family, index, self.delivery)?
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Input<'a> {
    Current(&'a Basis),
    Previous(&'a Cell),
}

/// Sweep all lower and upper boundaries in one dimension, retaining
/// only regions which cover each interval. This avoids the full Cartesian
/// product, especially for independent devices on the same network.
struct Partition<'a, F> {
    issue: &'a mut F,
    remaining: &'a mut usize,
    continuity: &'a mut Option<u64>,
    now: u64,
    margin: u64,
    cells: Vec<Cell>,
}

impl<F: FnMut() -> Result<u32>> Partition<'_, F> {
    fn split(
        &mut self,
        dimension: usize,
        mut region: Region,
        items: &[(Region, Input<'_>)],
    ) -> Result<()> {
        *self.remaining = self
            .remaining
            .checked_sub(items.len())
            .ok_or(Error::Capacity)?;
        if dimension == 4 {
            if self.cells.len() >= MAX_CELLS {
                return Err(Error::Capacity);
            }
            let mut basis = Basis::default();
            let mut previous = None;
            for (_, item) in items {
                match item {
                    Input::Current(add) => basis.merge(add)?,
                    Input::Previous(cell) => previous = Some(*cell),
                }
            }
            let mut prior = None;
            if let Some(cell) = previous {
                // An earlier readback proved at least the nominal lifetime
                // less three timer margins. Never carry a token across the
                // uncertainty at that boundary. Paced map renewals always
                // outlast both old guard elements, removed at activation.
                let end = basis
                    .continuous_until(&cell.basis)
                    .saturating_sub(3 * self.margin);
                if end > self.now.saturating_add(2 * self.margin) {
                    *self.continuity = Some(self.continuity.unwrap_or(u64::MAX).min(end));
                    prior = Some(cell);
                }
            }
            let flow = if let Some(cell) = prior {
                cell.flow
            } else {
                (self.issue)()?
            };
            let delivery = if let Some(cell) =
                prior.filter(|c| c.region == region && c.basis.same_owners(&basis))
            {
                cell.delivery
            } else {
                (self.issue)()?
            };
            self.cells.push(Cell {
                region,
                basis,
                flow,
                delivery,
            });
            return Ok(());
        }
        let mut changes = BTreeMap::<u128, Vec<(usize, bool)>>::new();
        for (index, (r, _)) in items.iter().enumerate() {
            let span = r.0[dimension];
            changes.entry(span.lo).or_default().push((index, true));
            if let Some(end) = span.hi.checked_add(1) {
                changes.entry(end).or_default().push((index, false))
            }
        }
        let mut active = BTreeSet::new();
        let mut changes = changes.into_iter().peekable();
        while let Some((lo, events)) = changes.next() {
            for (index, present) in events {
                if present {
                    active.insert(index);
                } else {
                    active.remove(&index);
                }
            }
            if active.len() > *self.remaining {
                return Err(Error::Capacity);
            }
            if active.is_empty()
                || !active
                    .iter()
                    .any(|i| matches!(items[*i].1, Input::Current(_)))
            {
                continue;
            }
            let hi = changes.peek().map_or(u128::MAX, |(next, _)| next - 1);
            region.0[dimension] = Span { lo, hi };
            let subset: Vec<_> = active.iter().map(|i| items[*i]).collect();
            self.split(dimension + 1, region, &subset)?;
        }
        Ok(())
    }
}

fn peer(route: &Route, target: &Peer) -> Option<Span> {
    let span = Span::prefix(route.prefix);
    match target {
        Peer::Host(ip) if route.prefix.contains(ip) => Some(Span::one(number(*ip))),
        Peer::Cidr(net) if net.addr().is_ipv4() == route.prefix.addr().is_ipv4() => {
            span.intersect(Span::prefix(*net))
        }
        Peer::Network(name) if matches!(&route.class,Class::Network(network) if name==network) => {
            Some(span)
        }
        Peer::Internet if route.class == Class::Internet => Some(span),
        _ => None,
    }
}

fn services(service: &Service, family: Family) -> Vec<(Span, Span)> {
    match service {
        Service::All => vec![(Span { lo: 1, hi: 254 }, Span { lo: 0, hi: 65535 })],
        Service::Tcp(ports) | Service::Udp(ports) => {
            let protocol = Span::one(if matches!(service, Service::Tcp(_)) {
                6
            } else {
                17
            });
            ports
                .iter()
                .map(|p| {
                    (
                        protocol,
                        Span {
                            lo: p.from.get().into(),
                            hi: p.to.get().into(),
                        },
                    )
                })
                .collect()
        }
        Service::Icmp(types) if family == Family::V4 => icmp(1, types),
        Service::Icmpv6(types) if family == Family::V6 => icmp(58, types),
        _ => vec![],
    }
}

fn icmp(protocol: u128, types: &BTreeSet<u8>) -> Vec<(Span, Span)> {
    types
        .iter()
        .map(|kind| {
            let lo = u128::from(*kind) << 8;
            (Span::one(protocol), Span { lo, hi: lo + 255 })
        })
        .collect()
}

#[derive(Debug, Default)]
pub struct Plane {
    generation: u64,
    paths: BTreeMap<(u32, Family), PathProof>,
    mappings: Vec<Mapping>,
    cells: BTreeMap<Path, Vec<Cell>>,
    networks: Networks,
    pub unsupported: usize,
    pub(super) continuity: Option<u64>,
}

#[derive(Debug, Eq, PartialEq)]
struct PathProof {
    name: String,
    incarnation: u64,
    networks: Vec<(IpNet, Class)>,
}

fn proofs(routes: &Routes) -> Result<BTreeMap<(u32, Family), PathProof>> {
    let mut proofs = BTreeMap::new();
    for route in &routes.routes {
        let link = routes
            .interfaces
            .get(&route.interface)
            .ok_or(Error::Contract)?;
        let family = if route.prefix.addr().is_ipv4() {
            Family::V4
        } else {
            Family::V6
        };
        let proof = proofs
            .entry((link.index, family))
            .or_insert_with(|| PathProof {
                name: route.interface.clone(),
                incarnation: link.incarnation,
                networks: Vec::new(),
            });
        proof.networks.push((route.prefix, route.class.clone()));
    }
    for proof in proofs.values_mut() {
        proof.networks.sort_by_key(|(prefix, _)| *prefix);
    }
    Ok(proofs)
}

impl Plane {
    pub fn project(
        update: &Publish,
        routes: &Routes,
        now: Clock,
        profile: Profile,
        previous: Option<&Self>,
        mut issue: impl FnMut() -> Result<u32>,
    ) -> Result<Self> {
        let paths = proofs(routes)?;
        // Route generations fence all submissions. At reconciliation an
        // unchanged pair of links can keep its established exchanges when
        // an unrelated route goes offline. The relay identity is in Path.
        let old = previous.filter(|prev| {
            prev.generation == routes.generation
                || prev.paths != paths
                || prev.mappings != routes.mappings
        });
        let stable = paths
            .iter()
            .filter_map(|(id, proof)| (old?.paths.get(id) == Some(proof)).then_some(*id))
            .collect::<BTreeSet<_>>();
        let mut result = Self {
            generation: routes.generation,
            paths,
            mappings: routes.mappings.clone(),
            unsupported: routes.unsupported_paths,
            ..Self::default()
        };
        let mut work = MAX_WORK;
        let mut grouped = BTreeMap::<Path, Vec<(Region, Basis)>>::new();
        let mut count = 0;
        for grant in &update.grants {
            let Ok(device_index) = routes.device(grant) else {
                result.unsupported += 1;
                continue;
            };
            let address = grant.endpoint.address;
            let device = Span::one(number(address));
            let family = if address.is_ipv4() {
                Family::V4
            } else {
                Family::V6
            };
            let Location::Network { mac, .. } = &grant.endpoint.location else {
                return Err(Error::Authority);
            };
            let identity = Identity {
                address,
                mac: mac.parse().map_err(|_| Error::Authority)?,
                episode: grant.episode.clone(),
                until: now.boot_ms.saturating_add(grant.remaining(now)),
            };
            let from = grant.direction == Direction::FromDevice;
            let mut basis = Basis::default();
            basis.0[usize::from(!from)] = Some(identity);
            let transport = services(&grant.service, family);
            let initial = count;
            work = work
                .checked_sub(routes.routes.len())
                .ok_or(Error::Capacity)?;
            for route in &routes.routes {
                let Some(index) = routes
                    .interfaces
                    .get(&route.interface)
                    .map(|link| link.index)
                else {
                    return Err(Error::Contract);
                };
                if address.is_ipv4() != route.prefix.addr().is_ipv4() {
                    continue;
                }
                let Some(peer) = peer(route, &grant.peer) else {
                    continue;
                };
                let (ingress, egress, src, dst) = if from {
                    (device_index, index, device, peer)
                } else {
                    (index, device_index, peer, device)
                };
                let path = Path {
                    relay: None,
                    family,
                    ingress,
                    egress,
                };
                for (protocol, port) in &transport {
                    count += 1;
                    if count > MAX_CELLS * 4 {
                        return Err(Error::Capacity);
                    }
                    grouped
                        .entry(path)
                        .or_default()
                        .push((Region([src, dst, *protocol, *port]), basis.clone()));
                }
            }
            translation::project(
                routes,
                &mut grouped,
                grant,
                &basis,
                device_index,
                &mut work,
                &mut count,
            )?;
            if initial == count {
                result.unsupported += 1
            }
        }
        let mut total = 0;
        for (path, regions) in grouped {
            let mut items: Vec<_> = regions
                .iter()
                .map(|(r, b)| (*r, Input::Current(b)))
                .collect();
            let remote = path.relay.map_or(path.family, |relay| relay.families().1);
            if stable.contains(&(path.ingress, path.family))
                && stable.contains(&(path.egress, remote))
                && let Some(cells) = old.and_then(|old| old.cells.get(&path))
            {
                items.extend(cells.iter().map(|c| (c.region, Input::Previous(c))));
            }
            let mut partition = Partition {
                issue: &mut issue,
                now: now.boot_ms,
                margin: profile.timing().timer_error_ms,
                remaining: &mut work,
                continuity: &mut result.continuity,
                cells: Vec::new(),
            };
            partition.split(0, Region([Span::one(0); 4]), &items)?;
            total += partition.cells.len();
            if total > MAX_CELLS {
                return Err(Error::Capacity);
            }
            result.cells.insert(path, partition.cells);
        }
        result.networks = Networks::collect(&result, previous, issue)?;
        Ok(result)
    }
    pub fn manifest(&self) -> Result<Manifest> {
        let mut result = Manifest::default();
        self.networks.emit(&mut result)?;
        for (path, cells) in &self.cells {
            for cell in cells {
                cell.emit(*path, &mut result, &self.networks)?
            }
        }
        Ok(result)
    }
    pub fn count(&self) -> usize {
        self.cells.values().map(Vec::len).sum()
    }
}
