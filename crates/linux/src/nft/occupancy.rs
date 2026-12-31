//! Aggregate connection tracking headroom. The owner bounds concurrent
//! new fallback connections across both families and both banks. Never
//! remove an unrelated flow to make room for a grant.
use super::{Error, Result};
use serde::Serialize;
use std::fs;

// Matches the paired owner profile. A narrower limit in a qualification
// fixture is conservative. Physical qualification can require more reserve.
pub const DYNAMIC_CEILING: u32 = 8_192;
pub const ORDINARY_RESERVE: u32 = 8_192;

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Occupancy {
    pub total: u32,
    pub capacity: u32,
    pub free: u32,
    pub dynamic_ceiling: u32,
    pub ordinary_reserve: u32,
    pub supported: bool,
}

fn read(path: &str) -> Result<u32> {
    fs::read_to_string(path)
        .map_err(|_| Error::TrackingCapacity)?
        .trim()
        .parse()
        .map_err(|_| Error::TrackingCapacity)
}

fn capacity() -> Result<u32> {
    read("/proc/sys/net/netfilter/nf_conntrack_max")
}

fn supported(max: u32) -> bool {
    max >= DYNAMIC_CEILING + ORDINARY_RESERVE
}

/// Only the allocation ceiling is a platform prerequisite. Existing
/// independent usage never triggers a withdrawal or a cleanup attempt.
pub fn ensure_reserve() -> Result<()> {
    if supported(capacity()?) {
        Ok(())
    } else {
        Err(Error::Capacity)
    }
}

pub fn sample() -> Result<Occupancy> {
    let before = capacity()?;
    let total = read("/proc/sys/net/netfilter/nf_conntrack_count")?;
    if before != capacity()? {
        return Err(Error::Generation);
    }
    Ok(Occupancy {
        total,
        capacity: before,
        free: before.saturating_sub(total),
        dynamic_ceiling: DYNAMIC_CEILING,
        ordinary_reserve: ORDINARY_RESERVE,
        supported: supported(before),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t11_the_dynamic_limit_cannot_consume_the_ordinary_reserve() {
        assert!(!supported(0));
        assert!(!supported(DYNAMIC_CEILING));
        assert!(!supported(DYNAMIC_CEILING + ORDINARY_RESERVE - 1));
        assert!(supported(DYNAMIC_CEILING + ORDINARY_RESERVE));
        assert!(supported(u32::MAX));
    }
}
