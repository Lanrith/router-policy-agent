//! Bracket realtime with suspend-aware elapsed samples. Owner proof is
//! refreshed by Lanrith independently of LDAP and RADIUS.
use policy::{
    strict,
    timing::{Clock, Profile},
};
use rustix::time::{ClockId, Timespec, clock_gettime};
use serde::{Deserialize, Serialize};

pub const PROOF: &str = "/run/lanrith-policy/clock.json";

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("clock_untrusted")]
pub struct Untrusted;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub schema: u8,
    pub boot: String,
    pub sampled: Clock,
    pub uncertainty_ms: u64,
    pub synchronized: bool,
}

fn millis(ts: Timespec) -> u64 {
    u64::try_from(ts.tv_sec)
        .unwrap_or_default()
        .saturating_mul(1000)
        .saturating_add(u64::try_from(ts.tv_nsec).unwrap_or_default() / 1_000_000)
}

pub fn boot_ms() -> u64 {
    millis(clock_gettime(ClockId::Boottime))
}
pub fn sample() -> Clock {
    Clock {
        boot_ms: boot_ms(),
        utc_ms: millis(clock_gettime(ClockId::Realtime)),
    }
}

impl Proof {
    pub fn validate(&self, boot: &str, now: Clock, profile: Profile) -> Result<(), Untrusted> {
        if self.schema != 1
            || !self.synchronized
            || self.boot != boot
            || self.uncertainty_ms > profile.timing().clock_error_ms
            || now.boot_ms.saturating_sub(self.sampled.boot_ms) > 5_000
            || now.check(self.sampled, profile).is_err()
        {
            return Err(Untrusted);
        }
        Ok(())
    }
}

pub fn trusted(profile: Profile) -> Result<Clock, Untrusted> {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| Untrusted)?;
    let data = crate::files::root(PROOF, 4096).map_err(|_| Untrusted)?;
    let proof: Proof = strict::decode(&data, 4096).map_err(|_| Untrusted)?;
    let now = sample();
    proof.validate(boot.trim(), now, profile)?;
    if boot_ms().saturating_sub(now.boot_ms) > profile.timing().timer_error_ms {
        return Err(Untrusted);
    }
    Ok(now)
}
