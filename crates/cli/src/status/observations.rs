//! Local read-only measurements. No third-party status input is used to
//! issue, extend or revoke a grant.
use crate::helper;
use linux::{
    clock, files,
    nft::{observation, occupancy},
};
use policy::{strict, timing::Clock};
use reconcile::config::{Config, Mode};
use serde::Deserialize;
use serde_json::{Value, json};

const CANARIES: &str = "/run/lanrith-policy/canaries.json";
const MAX_AGE_MS: u64 = 5_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Canaries {
    schema: u8,
    boot: String,
    owner_revision: String,
    start_ms: u64,
    end_ms: u64,
    sent: u32,
    delivered: u32,
    replied: u32,
}

impl Canaries {
    fn report(self, owner: &str, boot: &str, now: Clock) -> Option<Value> {
        let age = now.boot_ms.checked_sub(self.end_ms)?;
        if self.schema != 1
            || self.boot != boot
            || self.owner_revision != owner
            || self.start_ms > self.end_ms
            || self.end_ms - self.start_ms > MAX_AGE_MS
            || age > MAX_AGE_MS
            || self.sent == 0
            || self.replied > self.delivered
            || self.delivered > self.sent
        {
            return None;
        }
        Some(json!({
            "basis":"independent_control", "age_ms":age,
            "window_ms":self.end_ms-self.start_ms, "sent":self.sent,
            "delivered":self.delivered, "replied":self.replied,
            "state":if self.sent == self.replied { "pass" } else { "loss" }
        }))
    }
}

fn controls(owner: &str) -> Option<Value> {
    let data = files::root(CANARIES, 4096).ok()?;
    let report: Canaries = strict::decode(&data, 4096).ok()?;
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    report.report(owner, boot.trim(), clock::sample())
}

pub(super) fn enrich(config: &Config, view: &mut Value) {
    let Some(site) = &config.installation else {
        return;
    };
    if view["owner_revision"] != site.owner_revision {
        return;
    }
    if let Some(canaries) = controls(&site.owner_revision) {
        view["canaries"] = canaries;
    }
    view["connection_tracking"] = match occupancy::sample() {
        Ok(usage) => json!(usage),
        Err(_) => json!("unknown"),
    };
    if config.mode != Mode::Enforce {
        return;
    }
    let revision = match view["installation"].as_str() {
        Some("verified") => {
            let Ok(rev) = serde_json::from_value(view["inspected"].clone()) else {
                return;
            };
            Some(rev)
        }
        Some("verified_empty") => None,
        _ => return,
    };
    let Ok(seal) = helper::contract(site) else {
        view["flow_ledger_error"] = json!("owner_contract");
        return;
    };
    let ledger = match observation::observe(&seal, revision) {
        Ok(sample) => sample,
        Err(error) => {
            // Expose only a bounded category. A raced inspection remains
            // unknown and must never be interpreted as an empty ledger.
            view["flow_ledger_error"] = json!(error.to_string());
            return;
        }
    };
    view["orphaned_flows"] = ledger.orphaned.into();
    view["flow_ledger"] = json!(ledger);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> Canaries {
        Canaries {
            schema: 1,
            boot: "boot".into(),
            owner_revision: "owner".into(),
            start_ms: 890,
            end_ms: 900,
            sent: 5,
            delivered: 5,
            replied: 4,
        }
    }

    #[test]
    fn control_reports_expire_and_cannot_transfer_between_owners_or_boots() {
        let now = Clock {
            boot_ms: 1_000,
            utc_ms: 1_000,
        };
        assert_eq!(
            example().report("owner", "boot", now).unwrap()["state"],
            "loss"
        );
        assert!(example().report("other", "boot", now).is_none());
        assert!(example().report("owner", "prior", now).is_none());
        for boot_ms in [899, 5_901] {
            assert!(
                example()
                    .report("owner", "boot", Clock { boot_ms, ..now })
                    .is_none()
            );
        }
        let mut bad = example();
        bad.delivered = 0;
        assert!(bad.report("owner", "boot", now).is_none());
    }
}
