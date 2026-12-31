//! UTC is used to interpret evidence. Kernel leases consume elapsed time,
//! including time asleep. No receipt, retry or callback restarts a lease.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Timing {
    pub directory_ms: u64,
    pub accounting_ms: u64,
    pub lifetime_ms: u64,
    pub withdrawal_ms: u64,
    pub read_ms: u64,
    pub source_lag_ms: u64,
    pub installation_ms: u64,
    pub clock_error_ms: u64,
    pub renewal_margin_ms: u64,
    pub timer_error_ms: u64,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            directory_ms: 30_000,
            accounting_ms: 60_000,
            lifetime_ms: 90_000,
            withdrawal_ms: 2_000,
            read_ms: 10_000,
            installation_ms: 5_000,
            source_lag_ms: 2_000,
            clock_error_ms: 100,
            renewal_margin_ms: 1_000,
            timer_error_ms: 50,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("unsafe_timing")]
    Timing,
    #[error("clock_untrusted")]
    Clock,
    #[error("stale_evidence")]
    Expired,
    #[error("future_observation")]
    Future,
    #[error("accounting_skew")]
    Skew,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile(Timing);

impl Timing {
    pub fn validate(self, nas_interval_ms: u64) -> Result<Profile, Error> {
        let t = self;
        if [
            t.directory_ms,
            t.accounting_ms,
            t.lifetime_ms,
            t.withdrawal_ms,
            t.read_ms,
            t.installation_ms,
            t.renewal_margin_ms,
            t.timer_error_ms,
            nas_interval_ms,
        ]
        .into_iter()
        .any(|n| !(1..=86_400_000).contains(&n))
            || t.clock_error_ms > t.lifetime_ms
            || t.source_lag_ms > t.lifetime_ms
            || t.read_ms > 10_000
            || t.installation_ms > 5_000
            || t.read_ms > t.directory_ms
            || nas_interval_ms > t.accounting_ms
            || t.withdrawal_ms >= t.lifetime_ms
            // The guard and the two conservative element timer margins
            // must leave a nonempty renewal interval.
            || 3 * t.timer_error_ms >= t.withdrawal_ms
        {
            return Err(Error::Timing);
        }
        let costs = t.source_lag_ms
            + t.installation_ms
            + t.clock_error_ms
            + t.renewal_margin_ms
            + 3 * t.timer_error_ms;
        if (t.directory_ms + t.read_ms).max(t.accounting_ms) + costs >= t.lifetime_ms {
            return Err(Error::Timing);
        }
        Ok(Profile(t))
    }
}

/// A sample pair brackets a trusted wall reading. The caller must invalidate
/// cached grants when synchronization or the boot identity changes.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Clock {
    pub utc_ms: u64,
    pub boot_ms: u64,
}

impl Clock {
    pub fn check(self, previous: Self, profile: Profile) -> Result<(), Error> {
        let wall = self
            .utc_ms
            .checked_sub(previous.utc_ms)
            .ok_or(Error::Clock)?;
        let elapsed = self
            .boot_ms
            .checked_sub(previous.boot_ms)
            .ok_or(Error::Clock)?;
        if elapsed.abs_diff(wall) > profile.0.clock_error_ms {
            return Err(Error::Clock);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub observed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until_ms: Option<u64>,
}

impl Observation {
    pub fn end(self, now: Clock, profile: Profile) -> Result<u64, Error> {
        if self.observed_ms > now.utc_ms {
            return Err(Error::Future);
        }
        let limit = self.observed_ms.saturating_add(profile.0.lifetime_ms);
        let end = self.valid_until_ms.unwrap_or(limit).min(limit);
        if end <= now.utc_ms {
            return Err(Error::Expired);
        }
        Ok(end)
    }
}

/// A deadline is never deserialized from an untrusted caller or restored on boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Deadline {
    utc_ms: u64,
    boot_ms: u64,
}

impl Deadline {
    pub fn utc_ms(self) -> u64 {
        self.utc_ms
    }
    pub fn boot_ms(self) -> u64 {
        self.boot_ms
    }
    pub fn remaining(self, now: Clock) -> u64 {
        self.utc_ms
            .saturating_sub(now.utc_ms)
            .min(self.boot_ms.saturating_sub(now.boot_ms))
    }
    pub fn earlier(self, other: Self) -> Self {
        Self {
            utc_ms: self.utc_ms.min(other.utc_ms),
            boot_ms: self.boot_ms.min(other.boot_ms),
        }
    }
}

impl Profile {
    pub fn timing(self) -> Timing {
        self.0
    }

    /// Guard must be armed before checking pending negative events. Advancing
    /// the installation time cannot move this absolute cutoff.
    pub fn guard(self, anchor: Clock) -> Deadline {
        let budget = self.0.withdrawal_ms - self.0.timer_error_ms;
        Deadline {
            utc_ms: anchor.utc_ms.saturating_add(budget),
            boot_ms: anchor.boot_ms.saturating_add(budget),
        }
    }

    /// The Linux writer shortens staged element lifetimes by two timer
    /// margins. A shorter interval cannot encode a positive timeout.
    pub fn stageable(self, deadline: Deadline, now: Clock) -> bool {
        deadline.remaining(now) > 2 * self.0.timer_error_ms
    }

    pub fn lease(
        self,
        now: Clock,
        observations: &[Observation],
        rule_expiry_ms: Option<i64>,
    ) -> Result<Deadline, Error> {
        if observations.is_empty() {
            return Err(Error::Expired);
        }
        let mut end = match rule_expiry_ms {
            None => u64::MAX,
            Some(ms) => u64::try_from(ms).map_err(|_| Error::Expired)?,
        };
        for observation in observations {
            end = end.min(observation.end(now, self)?);
        }
        let end = end.saturating_sub(self.0.clock_error_ms + self.0.timer_error_ms);
        if end <= now.utc_ms {
            return Err(Error::Expired);
        }
        Ok(Deadline {
            utc_ms: end,
            boot_ms: now.boot_ms.saturating_add(end - now.utc_ms),
        })
    }
}

/// Whole-second NAS event and delay, trusted local receipt and replay time.
pub fn accounting_time(
    event_s: u64,
    delay_s: u64,
    receipt_ms: u64,
    now: Clock,
) -> Result<u64, Error> {
    if receipt_ms > now.utc_ms {
        return Err(Error::Future);
    }
    let receipt_s = receipt_ms / 1000;
    let adjusted_s = receipt_s.checked_sub(delay_s).ok_or(Error::Skew)?;
    if event_s > receipt_s + 1 || event_s.abs_diff(adjusted_s) > 5 {
        return Err(Error::Skew);
    }
    Ok(event_s.min(adjusted_s) * 1000)
}
