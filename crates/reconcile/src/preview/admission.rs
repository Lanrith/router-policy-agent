//! Model the ordinary access of rejected devices from the owner compiler's
//! projection. The reviewer's observations describe the previous site only.
use super::{Incomplete, Scope};
use evidence::{
    binding::{Port, Topology},
    identifier,
    radius::{Placement, RejectAction},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionReview {
    scopes: BTreeMap<String, Policy>,
    services: BTreeMap<String, Services>,
    access: Access,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Access {
    default: String,
    rules: Vec<Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Services {
    dhcp4: bool,
    dns: bool,
    ntp: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Medium {
    WiredMab,
    WirelessMac,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Local {
    Network,
    Nas,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    nas: String,
    kind: Medium,
    placement: Placement,
    on_upstream_reject: RejectAction,
    outage_cache: bool,
    networks: BTreeMap<String, u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_placement: Option<Local>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allow_nas_default: Option<bool>,
}

impl Policy {
    fn valid(&self, topology: &Topology, port: &Port) -> bool {
        let selector = match self.kind {
            Medium::WiredMab => self.ssid.is_none() && self.port != Some(0),
            Medium::WirelessMac => {
                self.port.is_none()
                    && self
                        .ssid
                        .as_ref()
                        .is_none_or(|s| identifier(s) && s.len() <= 32)
            }
        };
        let placement = match self.placement {
            Placement::Fixed => {
                self.default_placement.is_none()
                    && self.default_network.is_none()
                    && self.allow_nas_default.is_none()
                    && self
                        .expected_network
                        .as_ref()
                        .is_none_or(|name| self.networks.contains_key(name))
            }
            Placement::Dynamic => {
                self.expected_network.is_none()
                    && match (self.on_upstream_reject, self.default_placement) {
                        (RejectAction::Reject, None)
                        | (RejectAction::AcceptLocal, Some(Local::Nas)) => {
                            self.default_network.is_none()
                        }
                        (RejectAction::AcceptLocal, Some(Local::Network)) => self
                            .default_network
                            .as_ref()
                            .and_then(|n| self.networks.get(n))
                            .is_some_and(|&vlan| vlan != 0),
                        _ => false,
                    }
            }
        };
        selector
            && placement
            && self.nas == port.nas_id
            && (!self.outage_cache || self.port.is_some())
            && port.networks.iter().eq(self.networks.keys())
            && self.networks.values().collect::<BTreeSet<_>>().len() == self.networks.len()
            && self.networks.iter().all(|(name, vlan)| {
                topology
                    .networks
                    .iter()
                    .any(|network| network.link.network == *name && network.link.vlan == *vlan)
            })
    }

    fn describe(&self, before: &Scope) -> Value {
        let local = self.on_upstream_reject == RejectAction::AcceptLocal;
        let networks = match (&self.default_network, local) {
            (_, false) => vec![],
            (Some(network), true) => vec![network],
            (None, true) => self.networks.keys().collect(),
        };
        let mut warnings = Vec::new();
        if local {
            warnings.push("disabled_account_can_join");
            if self.default_network.is_none() {
                warnings.push("verify_nas_network_and_ordinary_access");
            }
        }
        if !before.supplies_selector && (self.ssid.is_some() || self.port.is_some()) {
            warnings.push("unverified_attachment_selector");
        }
        if self.outage_cache && !before.has_cache_proof && self.placement == Placement::Fixed {
            warnings.push("missing_fixed_port_proof");
        }
        json!({
            "name":before.name,
            "configured":self,
            "on_verified_reject":{
                "unknown_account":self.on_upstream_reject,
                "disabled_account":self.on_upstream_reject,
                "uses_reply_text":false,
                "ordinary_networks_to_review":networks,
                "grant_eligible":false
            },
            "invalid_assignment":"reject",
            "outage":if self.outage_cache {"eligible_wired_only"} else {"reject"},
            "warnings":warnings
        })
    }
}

impl AdmissionReview {
    pub(super) fn describe(
        &self,
        topology: &Topology,
        previous: &[Scope],
    ) -> Result<Value, Incomplete> {
        let networks: BTreeSet<_> = topology.ports.iter().flat_map(|p| &p.networks).collect();
        if !networks.iter().copied().eq(self.services.keys())
            || previous.len() != topology.ports.len()
            || self.scopes.len() != previous.len()
            || !matches!(self.access.default.as_str(), "allow" | "deny")
            || !self.access.rules.iter().all(Value::is_object)
        {
            return Err(Incomplete);
        }
        let mut decisions = Vec::new();
        for port in &topology.ports {
            let policy = self.scopes.get(&port.attachment).ok_or(Incomplete)?;
            let before = previous
                .iter()
                .find(|b| b.name == port.attachment)
                .ok_or(Incomplete)?;
            if !policy.valid(topology, port) {
                return Err(Incomplete);
            }
            decisions.push(policy.describe(before));
        }
        Ok(json!({
            "scopes":decisions, "ordinary_access":self.access,
            "configured_services":self.services, "actual_service_reachability":"requires_packet_evidence"
        }))
    }
}
