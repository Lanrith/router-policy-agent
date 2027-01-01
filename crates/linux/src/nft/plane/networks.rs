//! Factor common peer prefixes out of exact TCP and UDP service lookups.
//! The prefix carries no permission. The second key still binds both
//! interfaces, direction, device, transport, service and (on recheck) flow.
//! Every remaining range uses the original disjoint interval maps.
use super::{BTreeMap, BTreeSet, Cell, Element, Family, Manifest, Path, Plane, Result, Role, Span};
use crate::nft::{Error, objects::Side};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Network {
    family: Family,
    index: u32,
    span: Span,
}

#[derive(Debug)]
struct Prefix {
    code: u32,
    until: u64,
}

#[derive(Debug, Default)]
pub(super) struct Networks(BTreeMap<Network, Prefix>);

impl Network {
    fn key(self, address: u128) -> Vec<u8> {
        // Interval concatenations use network byte order throughout.
        let mut key = self.index.to_be_bytes().to_vec();
        key.extend(&address.to_be_bytes()[16 - self.family.size()..]);
        key
    }
}

fn candidates(path: Path, cell: &Cell) -> impl Iterator<Item = (Network, Side, u128)> {
    let [source, destination, protocol, port] = cell.region.0;
    let exact = path.relay.is_none()
        && matches!(protocol.lo, 6 | 17)
        && protocol.lo == protocol.hi
        && port.lo == port.hi;
    [
        (Side::From, source, destination, path.egress),
        (Side::To, destination, source, path.ingress),
    ]
    .into_iter()
    .filter_map(move |(side, device, span, index)| {
        (exact && device.lo == device.hi).then_some((
            Network {
                family: path.family,
                index,
                span,
            },
            side,
            device.lo,
        ))
    })
}

impl Networks {
    pub(super) fn collect(
        plane: &Plane,
        previous: Option<&Plane>,
        mut issue: impl FnMut() -> Result<u32>,
    ) -> Result<Self> {
        let mut allowed = BTreeSet::new();
        for (&(index, family), proof) in &plane.paths {
            for (prefix, _) in &proof.networks {
                allowed.insert(Network {
                    index,
                    family,
                    span: Span::prefix(*prefix),
                });
            }
        }
        let mut entries = BTreeMap::<Network, Prefix>::new();
        for (&path, cells) in &plane.cells {
            for cell in cells {
                let Some((network, _, _)) =
                    candidates(path, cell).find(|(network, ..)| allowed.contains(network))
                else {
                    continue;
                };
                let until = cell.basis.until()?;
                if let Some(prefix) = entries.get_mut(&network) {
                    prefix.until = prefix.until.max(until);
                } else {
                    // Never recycle a classifier for another route, even if
                    // a packet spans two generation switches or a restart.
                    let code = match previous.and_then(|p| p.networks.0.get(&network)) {
                        Some(old) => old.code,
                        None => issue()? & 0x0fff_ffff,
                    };
                    if code == 0 {
                        return Err(Error::Contract);
                    }
                    entries.insert(network, Prefix { code, until });
                }
            }
        }
        Ok(Self(entries))
    }

    pub(super) fn emit(&self, out: &mut Manifest) -> Result<()> {
        for (network, prefix) in &self.0 {
            out.push(
                Role::Prefix(network.family),
                Element {
                    key: network.key(network.span.lo),
                    end: Some(network.key(network.span.hi)),
                    value: Some(prefix.code.to_ne_bytes().to_vec()),
                    until: prefix.until,
                },
            )?;
        }
        Ok(())
    }

    pub(super) fn emit_cell(&self, cell: &Cell, path: Path, out: &mut Manifest) -> Result<bool> {
        let Some((prefix, side, device)) =
            candidates(path, cell).find_map(|(network, side, device)| {
                self.0.get(&network).map(|prefix| (prefix, side, device))
            })
        else {
            return Ok(false);
        };
        let until = cell.basis.until()?;
        let [_, _, protocol, port] = cell.region.0;
        // Exact keys keep host-order scalars in native order. Address and
        // service bytes retain network order and the ABI pads short fields.
        let mut key = path.ingress.to_ne_bytes().to_vec();
        key.extend(path.egress.to_ne_bytes());
        key.extend(&device.to_be_bytes()[16 - path.family.size()..]);
        key.extend(prefix.code.to_ne_bytes());
        key.extend([protocol.lo as u8, 0, 0, 0]);
        key.extend((port.lo as u16).to_be_bytes());
        key.extend([0, 0]);
        out.push(
            Role::Match(path.family, side),
            Element {
                key: [&cell.flow.to_ne_bytes()[..], &key].concat(),
                end: None,
                value: Some(cell.delivery.to_ne_bytes().to_vec()),
                until,
            },
        )?;
        out.push(
            Role::Open(path.family, side),
            Element {
                key,
                end: None,
                value: Some(cell.flow.to_ne_bytes().to_vec()),
                until,
            },
        )?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nft::{
        observation::expand,
        plane::{Basis, Class, DYNAMIC, Identity, PathProof, Region, number},
    };
    use ipnet::IpNet;
    use std::net::IpAddr;

    fn plane(family: Family, side: Side) -> (Plane, Path) {
        let (device, prefix): (IpAddr, IpNet) = match family {
            Family::V4 => (
                "192.0.2.150".parse().unwrap(),
                "198.51.100.128/25".parse().unwrap(),
            ),
            Family::V6 => (
                "2001:db8:1234::ffff".parse().unwrap(),
                "2001:db8:abcd::/56".parse().unwrap(),
            ),
        };
        let path = Path {
            family,
            ingress: 259,
            egress: 517,
            relay: None,
        };
        let mut plane = Plane::default();
        let from = side == Side::From;
        let index = if from { path.egress } else { path.ingress };
        plane.paths.insert(
            (index, family),
            PathProof {
                name: "lan".into(),
                incarnation: 1,
                networks: vec![(prefix, Class::Routed)],
            },
        );
        let device_slot = usize::from(!from);
        for (i, proto, until) in [(0, 6, 400), (1, 17, 750)] {
            let mut basis = Basis::default();
            basis.0[device_slot] = Some(Identity {
                address: device,
                mac: "02:00:00:01:02:03".parse().unwrap(),
                episode: "b".repeat(64),
                until,
            });
            let mut region = Region([
                Span::prefix(prefix),
                Span::prefix(prefix),
                Span::one(proto),
                Span::one(8443),
            ]);
            region.0[device_slot] = Span::one(number(device));
            plane.cells.entry(path).or_default().push(Cell {
                region,
                basis,
                flow: DYNAMIC + 1 + i,
                delivery: DYNAMIC + 3 + i,
            });
        }
        plane.networks = Networks::collect(&plane, None, || Ok(DYNAMIC + 300)).unwrap();
        (plane, path)
    }

    #[test]
    fn t09_shared_prefix_preserves_each_disjoint_key_and_cutoff() {
        for family in [Family::V4, Family::V6] {
            for side in [Side::From, Side::To] {
                let (plane, path) = plane(family, side);
                let projected = plane.manifest().unwrap();
                assert!(!projected.0.contains_key(&Role::Start(family)));
                assert_eq!(projected.0[&Role::Open(family, side)].len(), 2);
                let prefixes = &projected.0[&Role::Prefix(family)];
                assert_eq!(prefixes.len(), 1);
                assert_eq!(prefixes[0].until, 750);
                let mut by_code = BTreeMap::from([(300, prefixes[0].clone())]);
                let checks = &projected.0[&Role::Match(family, side)];
                for (check, cell) in checks.iter().zip(&plane.cells[&path]) {
                    let mut original = Manifest::default();
                    cell.leg(path, cell.region, &mut original).unwrap();
                    let restored = expand(family, side, check.clone(), &by_code).unwrap();
                    assert_eq!(restored, original.0[&Role::Check(family)][0]);
                    assert_eq!(
                        expand(family, side, check.clone(), &BTreeMap::new()),
                        Err(Error::Verification)
                    );
                }
                by_code.get_mut(&300).unwrap().key[1] ^= 1;
                assert_eq!(
                    expand(family, side, checks[0].clone(), &by_code),
                    Err(Error::Verification)
                );
            }
        }
    }

    #[test]
    fn t02_partial_networks_and_ranges_never_round_up_to_a_complete_prefix() {
        let family = Family::V6;
        let (mut plane, path) = plane(family, Side::From);
        let cells = plane.cells.get_mut(&path).unwrap();
        cells[0].region.0[1].lo += 1;
        cells[1].region.0[3].hi += 1;
        plane.networks = Networks::collect(&plane, None, || panic!("unexpected prefix")).unwrap();
        let projected = plane.manifest().unwrap();
        assert!(!projected.0.contains_key(&Role::Prefix(family)));
        assert_eq!(projected.0[&Role::Start(family)].len(), 2);
        assert_eq!(projected.0[&Role::Check(family)].len(), 2);
    }
}
