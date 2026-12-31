use super::{
    Error, Result,
    wire::{self, Attributes, Read},
};
use crate::clock;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Bank {
    A,
    B,
}
impl Bank {
    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
    fn short(self) -> char {
        match self {
            Self::A => 'a',
            Self::B => 'b',
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum Table {
    Inet = 1,
    Egress = 5,
}
impl Table {
    pub fn name(self) -> &'static str {
        match self {
            Self::Inet => "lanrith",
            Self::Egress => "lanrith_policy",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Family {
    V4,
    V6,
}
impl Family {
    pub fn size(self) -> usize {
        match self {
            Self::V4 => 4,
            Self::V6 => 16,
        }
    }
    fn digit(self) -> char {
        match self {
            Self::V4 => '4',
            Self::V6 => '6',
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Side {
    From,
    To,
}
impl Side {
    fn name(self) -> &'static str {
        match self {
            Self::From => "from",
            Self::To => "to",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Role {
    Gate(Table),
    Window(Table),
    Revision,
    Prefix(Family),
    Open(Family, Side),
    Match(Family, Side),
    Start(Family),
    Check(Family),
    Target(Family),
    Source(Family),
    Relay(Family),
    Delivery(Family),
    Live,
}

pub const ROLES: [Role; 28] = [
    Role::Gate(Table::Inet),
    Role::Gate(Table::Egress),
    Role::Window(Table::Inet),
    Role::Window(Table::Egress),
    Role::Revision,
    Role::Relay(Family::V4),
    Role::Relay(Family::V6),
    Role::Prefix(Family::V4),
    Role::Prefix(Family::V6),
    Role::Open(Family::V4, Side::From),
    Role::Open(Family::V4, Side::To),
    Role::Open(Family::V6, Side::From),
    Role::Open(Family::V6, Side::To),
    Role::Match(Family::V4, Side::From),
    Role::Match(Family::V4, Side::To),
    Role::Match(Family::V6, Side::From),
    Role::Match(Family::V6, Side::To),
    Role::Start(Family::V4),
    Role::Start(Family::V6),
    Role::Check(Family::V4),
    Role::Check(Family::V6),
    Role::Target(Family::V4),
    Role::Target(Family::V6),
    Role::Source(Family::V4),
    Role::Source(Family::V6),
    Role::Delivery(Family::V4),
    Role::Delivery(Family::V6),
    Role::Live,
];

impl Role {
    pub fn table(self) -> Table {
        match self {
            Self::Gate(t) | Self::Window(t) => t,
            Self::Delivery(_) | Self::Live => Table::Egress,
            _ => Table::Inet,
        }
    }
    pub fn key_len(self) -> usize {
        match self {
            Self::Gate(_) | Self::Window(_) | Self::Live => 4,
            Self::Revision => 24,
            Self::Relay(_) => 8,
            Self::Prefix(f) => 4 + f.size(),
            Self::Open(f, _) => 20 + f.size(),
            Self::Match(f, _) => 24 + f.size(),
            Self::Start(f) => 16 + 2 * f.size(),
            Self::Check(f) => 20 + 2 * f.size(),
            Self::Source(f) | Self::Delivery(f) => 16 + f.size(),
            Self::Target(f) => 8 + f.size(),
        }
    }
    pub fn capacity(self) -> usize {
        match self {
            Self::Gate(_) | Self::Window(_) | Self::Revision => 1,
            _ => 16384,
        }
    }
    pub fn name(self, bank: Bank) -> String {
        let name = match self {
            Self::Gate(_) => "gate".into(),
            Self::Window(_) => "window".into(),
            Self::Revision => "version".into(),
            Self::Relay(f) => format!("relay{}", f.digit()),
            Self::Live => "live".into(),
            Self::Prefix(f) => format!("subnet{}", f.digit()),
            Self::Open(f, side) => format!("open_{}{}", side.name(), f.digit()),
            Self::Match(f, side) => format!("match_{}{}", side.name(), f.digit()),
            Self::Start(f) => format!("start{}", f.digit()),
            Self::Check(f) => format!("check{}", f.digit()),
            Self::Target(f) => format!("to{}", f.digit()),
            Self::Source(f) => format!("in{}", f.digit()),
            Self::Delivery(f) => format!("out{}", f.digit()),
        };
        format!("r3_{}_{name}", bank.short())
    }
    fn interval(self) -> bool {
        matches!(self, Self::Start(_) | Self::Check(_) | Self::Prefix(_))
    }
    fn is_map(self) -> bool {
        self.interval() || matches!(self, Self::Open(..) | Self::Match(..))
    }
    fn flags(self) -> u32 {
        if self.interval() {
            0x9c
        } else if self.is_map() {
            0x18
        } else {
            0x10
        }
    }
    fn selector(self, bank: Bank) -> Result<Attributes> {
        let mut data = Attributes::default();
        data.string(1, self.table().name())?;
        data.string(2, &self.name(bank))?;
        Ok(data)
    }
    pub fn dump(self, bank: Bank) -> Result<Vec<Element>> {
        let rows = wire::read(Read::Elements, self.table() as u8, self.selector(bank)?)?;
        let mut result = Vec::new();
        for row in rows {
            if row.family != self.table() as u8
                || wire::string(&row.body, 1)? != self.table().name()
                || wire::string(&row.body, 2)? != self.name(bank)
            {
                return Err(Error::Contract);
            }
            for (_, data) in wire::fields(wire::get(&row.body, 3)?)? {
                if result.len() >= self.capacity() {
                    return Err(Error::Capacity);
                }
                let read = |kind| -> Result<Option<Vec<u8>>> {
                    wire::optional(data, kind)?
                        .map(|v| wire::get(v, 1).map(<[u8]>::to_vec))
                        .transpose()
                };
                let mut element = Element {
                    key: read(1)?.ok_or(Error::Verification)?,
                    end: read(10)?,
                    value: read(2)?,
                    until: u64::from_be_bytes(
                        wire::get(data, 5)?
                            .try_into()
                            .map_err(|_| Error::Verification)?,
                    ),
                };
                if self.interval() && element.end.is_none() {
                    element.end = Some(element.key.clone())
                }
                element.validate(self)?;
                result.push(element)
            }
        }
        Ok(result)
    }
}

pub fn check_objects() -> Result<()> {
    let expected: BTreeMap<_, _> = [Bank::A, Bank::B]
        .into_iter()
        .flat_map(|bank| {
            ROLES.into_iter().map(move |role| {
                (
                    (
                        role.table() as u8,
                        role.table().name().to_owned(),
                        role.name(bank),
                    ),
                    role,
                )
            })
        })
        .collect();
    let mut seen = BTreeSet::new();
    for row in wire::read(Read::Sets, 0, Attributes::default())? {
        let data = &row.body;
        let name = (
            row.family,
            wire::string(data, 1)?.to_owned(),
            wire::string(data, 2)?.to_owned(),
        );
        let Some(role) = expected.get(&name) else {
            continue;
        };
        if wire::be32(data, 3)? != role.flags()
            || wire::be32(data, 5)? as usize != role.key_len()
            || wire::be32(wire::get(data, 9)?, 1)? as usize != role.capacity()
            || (role.is_map() && wire::be32(data, 7)? != 4)
            || !seen.insert(name)
        {
            return Err(Error::Contract);
        }
    }
    if seen.len() != expected.len() {
        return Err(Error::Contract);
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Element {
    pub key: Vec<u8>,
    pub end: Option<Vec<u8>>,
    pub value: Option<Vec<u8>>,
    /// Absolute CLOCK_BOOTTIME cutoff when writing. Kernel remaining
    /// lifetime in milliseconds when returned by a dump.
    pub until: u64,
}

impl Element {
    pub fn plain(key: Vec<u8>, until: u64) -> Self {
        Self {
            key,
            end: None,
            value: None,
            until,
        }
    }
    fn validate(&self, role: Role) -> Result<()> {
        if self.key.len() != role.key_len()
            || role.interval() != self.end.is_some()
            || self
                .end
                .as_ref()
                .is_some_and(|end| end.len() != self.key.len() || end < &self.key)
            || self.value.as_ref().map(Vec::len) != role.is_map().then_some(4)
            || self.until == 0
        {
            return Err(Error::Authority);
        }
        Ok(())
    }
    fn encode(&self, role: Role, margin: Option<u64>) -> Result<Attributes> {
        self.validate(role)?;
        let mut data = Attributes::default();
        for (kind, key) in [
            (1, Some(&self.key)),
            (10, self.end.as_ref()),
            (2, margin.and(self.value.as_ref())),
        ] {
            if let Some(bytes) = key {
                let mut container = Attributes::default();
                container.add(1, bytes)?;
                data.nested(kind, container)?;
            }
        }
        let Some(margin) = margin else {
            return Ok(data);
        };
        let timeout = self.until.saturating_sub(clock::boot_ms() + margin);
        if timeout == 0 {
            return Err(Error::ElementTimeout);
        }
        data.add(4, &timeout.to_be_bytes())?;
        // An equal nominal timeout is a no-op on a duplicate insert.
        // Set the actual remaining lifetime explicitly for lease renewals.
        data.add(5, &timeout.to_be_bytes())?;
        Ok(data)
    }
}

#[derive(Debug, Default, Clone, Eq, PartialEq)]
pub struct Manifest(pub BTreeMap<Role, Vec<Element>>);

impl Manifest {
    pub fn push(&mut self, role: Role, item: Element) -> Result<()> {
        item.validate(role)?;
        let set = self.0.entry(role).or_default();
        if set.len() >= role.capacity() {
            return Err(Error::Capacity);
        }
        set.push(item);
        Ok(())
    }
    /// Reuse only independently observed keys with the exact same value
    /// and a lifetime still inside the original conservative tolerance.
    /// Kernel timeouts continue running while the bank is inactive.
    pub fn changes(
        &mut self,
        bank: Bank,
        role: Role,
        margin: u64,
        reserve_until: u64,
    ) -> Result<(Vec<Element>, Vec<Element>)> {
        let start = clock::boot_ms();
        let live = role.dump(bank)?;
        let finish = clock::boot_ms();
        let mut old = BTreeMap::new();
        for item in &live {
            if old.insert((&item.key, &item.end), item).is_some() {
                return Err(Error::Verification);
            }
        }
        let mut additions = vec![];
        for item in self.0.get_mut(&role).into_iter().flatten() {
            let key = (&item.key, &item.end);
            if old.get(&key).is_some_and(|entry| entry.value == item.value) {
                let entry = old.remove(&key).ok_or(Error::Verification)?;
                if reusable_duration(item.until, entry.until, start, finish, margin) {
                    continue;
                }
                // Pace optional lease extensions across large generations.
                // A reused element must cover the next guard with room
                // to spare, and must still end before its own deadline.
                // Never pace additions, removals or shorter cutoffs.
                let upper = finish.saturating_add(entry.until);
                let lower = start.saturating_add(entry.until);
                if additions.len() >= 256
                    && lower > reserve_until
                    && upper.saturating_add(margin) <= item.until
                {
                    item.until = item.until.min(upper.saturating_add(margin));
                    continue;
                }
                // A nonexclusive NEWSETELEM renews an identical element's
                // timeout in place. The bank is unreachable, and a kernel
                // that did not update it cannot pass readback.
            }
            additions.push(item.clone());
        }
        Ok((old.into_values().cloned().collect(), additions))
    }
    pub fn verify(&self, bank: Bank, margin: u64) -> Result<()> {
        for role in ROLES {
            if matches!(role, Role::Gate(_) | Role::Window(_) | Role::Revision) {
                continue;
            }
            let start = clock::boot_ms();
            let mut found = role.dump(bank)?;
            let finish = clock::boot_ms();
            let mut expected: Vec<_> = self.0.get(&role).into_iter().flatten().collect();
            if expected.len() != found.len() {
                return Err(Error::ElementCount);
            }
            expected.sort_unstable();
            found.sort_unstable();
            for (entry, actual) in expected.iter().zip(found) {
                if entry.key != actual.key || entry.end != actual.end || entry.value != actual.value
                {
                    return Err(Error::Verification);
                }
                if !valid_duration(entry.until, actual.until, start, finish, margin) {
                    return Err(Error::ElementLifetime);
                }
            }
        }
        Ok(())
    }
}

pub fn valid_duration(until: u64, remaining: u64, start: u64, finish: u64, margin: u64) -> bool {
    remaining != 0
        && remaining.saturating_add(finish) <= until
        && remaining.saturating_add(start).saturating_add(margin * 3) >= until
}

// A second, independent dump can straddle a different timer tick. Do
// not reuse a timeout already touching either edge of the verified range.
// Neither the hard cutoff nor the final readback tolerance is relaxed.
fn reusable_duration(until: u64, remaining: u64, start: u64, finish: u64, margin: u64) -> bool {
    let slack = margin.div_ceil(2);
    remaining != 0
        && remaining.saturating_add(finish).saturating_add(slack) <= until
        && remaining
            .saturating_add(start)
            .saturating_add(3 * margin - slack)
            >= until
}

pub struct Transaction(wire::Batch);
impl Transaction {
    pub fn new(generation: u32) -> Result<Self> {
        Ok(Self(wire::Batch::new(generation)?))
    }
    pub fn clear(&mut self, bank: Bank, role: Role) -> Result<()> {
        self.0
            .elements(role.table() as u8, false, role.selector(bank)?)
    }
    pub fn insert(
        &mut self,
        bank: Bank,
        role: Role,
        entries: &[Element],
        margin: u64,
    ) -> Result<()> {
        self.edit(bank, role, entries, Some(margin))
    }
    pub fn remove(&mut self, bank: Bank, role: Role, entries: &[Element]) -> Result<()> {
        self.edit(bank, role, entries, None)
    }
    fn edit(
        &mut self,
        bank: Bank,
        role: Role,
        entries: &[Element],
        margin: Option<u64>,
    ) -> Result<()> {
        if entries.is_empty() || entries.len() > role.capacity() {
            return Err(Error::Capacity);
        }
        let mut items = Attributes::default();
        for entry in entries {
            items.nested(1, entry.encode(role, margin)?)?
        }
        let mut attrs = role.selector(bank)?;
        attrs.nested(3, items)?;
        self.0.elements(role.table() as u8, margin.is_some(), attrs)
    }
    pub fn commit(self) -> Result<u32> {
        self.0.commit()?;
        super::generation()
    }
}

#[cfg(test)]
mod tests {
    use super::{reusable_duration, valid_duration};

    #[test]
    fn differential_reuse_requires_room_for_an_independent_readback() {
        for remaining in 0..=1_100 {
            let verified = valid_duration(2_000, remaining, 1_000, 1_010, 50);
            assert_eq!(verified, (850..=990).contains(&remaining));
            let reusable = reusable_duration(2_000, remaining, 1_000, 1_010, 50);
            assert_eq!(reusable, (875..=965).contains(&remaining));
            if reusable {
                for later in [remaining - 25, remaining + 25] {
                    assert!(valid_duration(2_000, later, 1_000, 1_010, 50));
                }
            }
        }
    }
}
