//! The local Class value starts with its issuance cursor, followed by the
//! service's random nonce. Store the complement of live issuance positions.
//! A new frame either opens one position or closes it immediately. There can
//! never be more closed runs than concurrent admissions plus one.
use super::{MAX_EVENTS, capacity::MAX_TRACKED};
use crate::identifier;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(super) fn issuance(id: &str) -> Option<u64> {
    if id.len() != 48
        || !id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    u64::from_str_radix(&id[..16], 16).ok()
}

#[derive(Clone, Default, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Retirements {
    // Inclusive intervals. A vector also avoids JSON's integer map keys.
    closed: Vec<(u64, u64)>,
    // Only the normalized, in-memory evidence interface permits opaque IDs.
    // The authenticated journal always requires a bound issuance cursor.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    opaque: BTreeSet<String>,
}

impl Retirements {
    pub fn valid(&self, cursor: u64) -> bool {
        self.closed.len() <= MAX_TRACKED + 1
            && self.opaque.len() <= MAX_EVENTS
            && self
                .opaque
                .iter()
                .all(|id| identifier(id) && issuance(id).is_none())
            && self
                .closed
                .iter()
                .all(|&(start, end)| start != 0 && start <= end && end <= cursor)
            && self
                .closed
                .windows(2)
                .all(|pair| pair[0].1.saturating_add(1) < pair[1].0)
    }

    pub fn is_subset(&self, newer: &Self) -> bool {
        let mut remaining = newer.closed.as_slice();
        for &(start, end) in &self.closed {
            while remaining.first().is_some_and(|&(_, right)| right < start) {
                remaining = &remaining[1..];
            }
            if !remaining
                .first()
                .is_some_and(|&(left, right)| left <= start && end <= right)
            {
                return false;
            }
        }
        self.opaque.is_subset(&newer.opaque)
    }

    pub fn contains(&self, id: &str) -> bool {
        let Some(cursor) = issuance(id) else {
            return self.opaque.contains(id);
        };
        let next = self.closed.partition_point(|&(_, right)| right < cursor);
        self.closed
            .get(next)
            .is_some_and(|&(left, _)| left <= cursor)
    }

    pub fn permits(&self, id: &str, cursor: u64) -> bool {
        issuance(id).is_none_or(|ordinal| ordinal != 0 && ordinal <= cursor) && !self.contains(id)
    }

    pub(super) fn full(&self) -> bool {
        self.opaque.len() >= MAX_EVENTS
    }

    pub(super) fn insert(&mut self, id: &str) {
        if let Some(cursor) = issuance(id) {
            self.close(cursor);
        } else {
            self.opaque.insert(id.to_owned());
        }
    }

    pub(super) fn close(&mut self, cursor: u64) {
        let slot = self
            .closed
            .partition_point(|&(_, right)| right.saturating_add(1) < cursor);
        if let Some((left, right)) = self.closed.get_mut(slot)
            && *left <= cursor.saturating_add(1)
        {
            *left = (*left).min(cursor);
            *right = (*right).max(cursor);
            if self
                .closed
                .get(slot + 1)
                .is_some_and(|&(next, _)| next == cursor.saturating_add(1))
            {
                self.closed[slot].1 = self.closed.remove(slot + 1).1;
            }
        } else {
            self.closed.insert(slot, (cursor, cursor));
        }
    }

    pub(super) fn fence_through(&mut self, cursor: u64) {
        self.closed.clear();
        if cursor > 0 {
            self.closed.push((1, cursor));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t04_ranges_coalesce_out_of_order_and_never_reopen() {
        let mut history = Retirements::default();
        let mut expected = BTreeSet::new();
        for i in 0..4096_u64 {
            let position = (997 * i) % 4096 + 1;
            let previous = history.clone();
            history.close(position);
            history.close(position);
            expected.insert(position);
            assert!(history.valid(4096));
            assert!(previous.is_subset(&history));
            assert!(!history.is_subset(&previous));
            let probe = 1 + (13 * i) % 4096;
            assert_eq!(
                history.contains(&format!("{probe:016x}{:032x}", 1)),
                expected.contains(&probe)
            );
        }
        assert_eq!(history.closed, [(1, 4096)]);
        assert!(!history.permits(&format!("{:048x}", 1), 4096));
        assert!(!history.permits(&format!("{:016x}{:032x}", 4097, 1), 4096));
    }
}
