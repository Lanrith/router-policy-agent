//! Passive accounting of the reserved flow ledger. Never inspect or remove
//! arbitrary conntrack objects. A surviving key in a retired region is a
//! residual ledger entry, not a claim that a packet was allowed or delivered.
use super::{
    Error, Result, generation,
    install::marker,
    objects::{Bank, Element, Family, Role, Side, Table},
    plane::{DELIVERY, DYNAMIC},
    seal::Seal,
    wire::{self, Attributes, Read},
};
use crate::clock;
use reconcile::engine::Revision;
use serde::Serialize;
use std::collections::BTreeMap;

const LIMIT: usize = 32_768;
const COMPARISONS: usize = 2_000_000;

#[derive(Debug, Default, Serialize)]
pub struct Ledger {
    pub records: usize,
    pub orphaned: usize,
    pub sampled_ms: u64,
    pub duration_ms: u64,
}

fn bank(revision: Option<Revision>, minimum: &mut u64) -> Result<Option<Bank>> {
    let mut selected = None;
    for bank in [Bank::A, Bank::B] {
        let mut gates = 0;
        for table in [Table::Inet, Table::Egress] {
            let entries = Role::Gate(table).dump(bank)?;
            if let [gate] = entries.as_slice() {
                let windows = Role::Window(table).dump(bank)?;
                let [window] = windows.as_slice() else {
                    return Err(Error::Verification);
                };
                if gate.key != [0; 4] || window.key != [0; 4] {
                    return Err(Error::Verification);
                }
                gates += 1;
                *minimum = (*minimum).min(gate.until).min(window.until);
            }
        }
        if gates != 0 {
            let revision = revision.ok_or(Error::Verification)?;
            let versions = Role::Revision.dump(bank)?;
            let [active] = versions.as_slice() else {
                return Err(Error::Verification);
            };
            if gates != 2 || active.key != marker(revision) || selected.is_some() {
                return Err(Error::Verification);
            }
            *minimum = (*minimum).min(active.until);
            selected = Some(bank);
        }
    }
    if selected.is_some() != revision.is_some() {
        return Err(Error::Verification);
    }
    Ok(selected)
}

// The check map concatenates mark, iif, oif, addresses, protocol and
// service in network order. A token can survive only part of an interval
// split. Counting tokens alone would miss the retired side of that split.
fn matches(
    region: &Element,
    size: usize,
    source: &[u8],
    destination: &[u8],
    protocol: u8,
    service: &[u8],
) -> bool {
    let Some(end) = &region.end else { return false };
    let lo = &region.key[12..];
    let hi = &end[12..];
    let at = 2 * size;
    &lo[..size] <= source
        && source <= &hi[..size]
        && &lo[size..at] <= destination
        && destination <= &hi[size..at]
        && (lo[at]..=hi[at]).contains(&protocol)
        && &lo[at + 4..at + 6] <= service
        && service <= &hi[at + 4..at + 6]
}

fn covered(
    key: &[u8],
    size: usize,
    regions: &BTreeMap<u32, Vec<Element>>,
    budget: &mut usize,
) -> Result<bool> {
    // ct id, ct mark, original and reply source addresses, protocol,
    // original source port, reply source port, original destination port.
    // Only the mark is a native-order scalar. Registers are word aligned.
    if key.len() != 24 + 2 * size {
        return Err(Error::Contract);
    }
    let mark = u32::from_ne_bytes(key[4..8].try_into().map_err(|_| Error::Contract)?);
    if mark & 0xe0000000 != DYNAMIC {
        return Err(Error::Contract);
    }
    let at = 8 + 2 * size;
    let protocol = key[at];
    let source = &key[8..8 + size];
    let destination = &key[8 + size..at];
    let (source, destination, port) = if mark & DELIVERY != 0 {
        if protocol != 17 {
            return Err(Error::Contract);
        }
        (destination, source, at + 4)
    } else {
        (
            source,
            destination,
            if matches!(protocol, 1 | 58) {
                at + 12
            } else {
                at + 8
            },
        )
    };
    if let Some(candidates) = regions.get(&(mark & !DELIVERY)) {
        for region in candidates {
            *budget = budget.checked_sub(1).ok_or(Error::Capacity)?;
            if matches(
                region,
                size,
                source,
                destination,
                protocol,
                &key[port..port + 2],
            ) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

// Reconstruct the same disjoint region as an ordinary interval check.
// Prefixes carry no grant on their own. An incomplete or ambiguous join
// gives unknown coverage, never a positive result or an orphan estimate.
pub(super) fn expand(
    family: Family,
    side: Side,
    item: Element,
    prefixes: &BTreeMap<u32, Element>,
) -> Result<Element> {
    let n = family.size();
    if item.key.len() != Role::Match(family, side).key_len() {
        return Err(Error::Contract);
    }
    let native = |offset: usize| -> Result<u32> {
        Ok(u32::from_ne_bytes(
            item.key[offset..offset + 4]
                .try_into()
                .map_err(|_| Error::Contract)?,
        ))
    };
    let head = [native(0)?, native(4)?, native(8)?];
    let device = &item.key[12..12 + n];
    let code = native(12 + n)?;
    let prefix = prefixes.get(&code).ok_or(Error::Verification)?;
    let peer = if side == Side::From { head[2] } else { head[1] };
    let restore = |bound: &[u8]| {
        if bound.len() != 4 + n || bound[..4] != peer.to_be_bytes() {
            return Err(Error::Verification);
        }
        let mut key: Vec<_> = head.into_iter().flat_map(u32::to_be_bytes).collect();
        let endpoints = match side {
            Side::From => [device, &bound[4..]],
            Side::To => [&bound[4..], device],
        };
        for address in endpoints {
            key.extend_from_slice(address);
        }
        key.extend_from_slice(&item.key[16 + n..]);
        Ok(key)
    };
    Ok(Element {
        key: restore(&prefix.key)?,
        end: Some(restore(prefix.end.as_deref().ok_or(Error::Verification)?)?),
        until: item.until.min(prefix.until),
        value: item.value,
    })
}

fn active_regions(family: Family, bank: Bank) -> Result<Vec<Element>> {
    let mut items = Role::Check(family).dump(bank)?;
    let mut prefixes = BTreeMap::new();
    for entry in Role::Prefix(family).dump(bank)? {
        let code = u32::from_ne_bytes(
            entry
                .value
                .as_deref()
                .ok_or(Error::Contract)?
                .try_into()
                .map_err(|_| Error::Contract)?,
        );
        if !(1..=0x0fff_ffff).contains(&code) || prefixes.insert(code, entry).is_some() {
            return Err(Error::Verification);
        }
    }
    for side in [Side::From, Side::To] {
        for entry in Role::Match(family, side).dump(bank)? {
            if items.len() >= Role::Check(family).capacity() {
                return Err(Error::Capacity);
            }
            items.push(expand(family, side, entry, &prefixes)?);
        }
    }
    Ok(items)
}

fn count(
    family: Family,
    active: Option<Bank>,
    ledger: &mut Ledger,
    budget: &mut usize,
    minimum: &mut u64,
) -> Result<()> {
    let mut regions: BTreeMap<u32, Vec<Element>> = BTreeMap::new();
    if let Some(active) = active {
        for item in active_regions(family, active)? {
            let mark = u32::from_be_bytes(item.key[..4].try_into().map_err(|_| Error::Contract)?);
            *minimum = (*minimum).min(item.until);
            regions.entry(mark).or_default().push(item);
        }
    }
    let name = match family {
        Family::V4 => "r3_flow4",
        Family::V6 => "r3_flow6",
    };
    let mut query = Attributes::default();
    query.string(1, Table::Inet.name())?;
    query.string(2, name)?;
    let mut records = 0;
    for row in wire::read(Read::Elements, Table::Inet as u8, query)? {
        if row.family != Table::Inet as u8
            || wire::string(&row.body, 1)? != Table::Inet.name()
            || wire::string(&row.body, 2)? != name
        {
            return Err(Error::Contract);
        }
        for (_, data) in wire::fields(wire::get(&row.body, 3)?)? {
            records += 1;
            if records > LIMIT {
                return Err(Error::Capacity);
            }
            let key = wire::get(wire::get(data, 1)?, 1)?;
            if !covered(key, family.size(), &regions, budget)? {
                ledger.orphaned += 1;
            }
        }
    }
    ledger.records += records;
    Ok(())
}

/// Take this bounded diagnostic in the local operator process, never on
/// the writer or reconciliation queues. A changing generation, unsupported
/// ledger or short remaining validity produces unknown coverage.
pub fn observe(seal: &Seal, revision: Option<Revision>) -> Result<Ledger> {
    let start = clock::sample();
    let version = seal.inspect()?;
    let mut minimum = u64::MAX;
    let active = bank(revision, &mut minimum)?;
    let mut result = Ledger {
        sampled_ms: start.utc_ms,
        ..Ledger::default()
    };
    let mut budget = COMPARISONS;
    for family in [Family::V4, Family::V6] {
        count(family, active, &mut result, &mut budget, &mut minimum)?;
    }
    if generation()? != version {
        return Err(Error::Generation);
    }
    result.duration_ms = clock::boot_ms().saturating_sub(start.boot_ms);
    if result.duration_ms >= minimum {
        return Err(Error::InspectionTimeout);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger(mark: u32, proto: u8) -> Vec<u8> {
        let mut bytes = vec![0; 32];
        bytes[4..8].copy_from_slice(&mark.to_ne_bytes());
        bytes[8..12].copy_from_slice(&[192, 0, 2, 1]);
        bytes[12..16].copy_from_slice(&[192, 0, 2, 8]);
        bytes[16] = proto;
        bytes[20..22].copy_from_slice(&101_u16.to_be_bytes());
        bytes[24..26].copy_from_slice(&202_u16.to_be_bytes());
        bytes[28..30].copy_from_slice(&0x0800_u16.to_be_bytes());
        bytes
    }

    fn check(lo: u16, hi: u16, proto: u8, reverse: bool) -> BTreeMap<u32, Vec<Element>> {
        let key = |service: u16| {
            let mut buf = vec![0; 28];
            buf[..4].copy_from_slice(&(DYNAMIC | 5).to_be_bytes());
            buf[12..16].copy_from_slice(&[192, 0, 2, if reverse { 8 } else { 1 }]);
            buf[16..20].copy_from_slice(&[192, 0, 2, if reverse { 1 } else { 8 }]);
            buf[20] = proto;
            buf[24..26].copy_from_slice(&service.to_be_bytes());
            buf
        };
        BTreeMap::from([(
            DYNAMIC | 5,
            vec![Element {
                key: key(lo),
                end: Some(key(hi)),
                value: None,
                until: 1,
            }],
        )])
    }

    #[test]
    fn partial_retirement_counts_only_the_lost_region() {
        let mut budget = 8;
        let record = ledger(DYNAMIC | 5, 17);
        for (lo, hi, expected) in [
            (201, 202, true),
            (202, 202, true),
            (100, 201, false),
            (203, 300, false),
        ] {
            assert_eq!(
                covered(&record, 4, &check(lo, hi, 17, false), &mut budget),
                Ok(expected)
            );
        }
        assert_eq!(
            covered(&record, 4, &check(202, 202, 6, false), &mut budget),
            Ok(false)
        );
        let mut other = record;
        other[15] = 9;
        assert_eq!(
            covered(&other, 4, &check(202, 202, 17, false), &mut budget),
            Ok(false)
        );
    }

    #[test]
    fn reverse_udp_and_icmp_use_their_original_services() {
        let reverse = ledger(DYNAMIC | DELIVERY | 5, 17);
        let echo = ledger(DYNAMIC | 5, 1);
        let mut budget = 2;
        assert_eq!(
            covered(&reverse, 4, &check(101, 101, 17, true), &mut budget),
            Ok(true)
        );
        assert_eq!(
            covered(&echo, 4, &check(2048, 2303, 1, false), &mut budget),
            Ok(true)
        );
        assert_eq!(
            covered(&echo, 4, &check(2048, 2303, 1, false), &mut budget),
            Err(Error::Capacity)
        );
        assert_eq!(
            covered(&echo[..31], 4, &check(2048, 2303, 1, false), &mut budget),
            Err(Error::Contract)
        );
    }
}
