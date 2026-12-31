//! Bind explicitly selected delegated /64s to the owner topology. The
//! current, independently corroborated lease is re-read for each sample.
//! The pool itself never establishes host ownership or a peer route.
use super::{Issue, Network, Topology};
use ipnet::{IpNet, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::Ipv6Addr};

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Delegation {
    pub network: String,
    pub pool: Ipv6Net,
}

impl Delegation {
    pub fn subnet(&self, id: u64) -> Result<IpNet, Issue> {
        let pool = self.pool;
        if pool.prefix_len() < 3
            || pool.prefix_len() > 64
            || pool.addr() != pool.network()
            || pool.addr().segments()[0] >> 13 != 1
            || id >= (1_u64 << (64 - pool.prefix_len()))
        {
            return Err(Issue::Topology);
        }
        let subnet = u128::from(pool.network()) | (u128::from(id) << 64);
        Ipv6Net::new(Ipv6Addr::from(subnet), 64)
            .map(IpNet::V6)
            .map_err(|_| Issue::Topology)
    }
}

impl Network {
    /// Structural admission only. The collector and the helper both need
    /// the full, live delegation and exact link before this becomes usable.
    pub fn admits(&self, prefix: &IpNet) -> bool {
        self.prefixes.contains(prefix)
            || (self.subnet_id.is_some()
                && matches!(prefix,IpNet::V6(net) if net.addr()==net.network()
                && net.prefix_len()==64 && net.addr().segments()[0] >> 13 == 1))
    }
}

impl Topology {
    pub fn resolve(&self, leases: &[Delegation]) -> Result<Self, Issue> {
        if leases.len() > 4096 {
            return Err(Issue::Capacity);
        }
        let mut resolved = self.clone();
        let mut pools = BTreeSet::<Ipv6Net>::new();
        for lease in leases {
            if !pools.contains(&lease.pool) {
                let allocation = IpNet::V6(lease.pool);
                if pools.len() >= 8
                    || pools
                        .iter()
                        .any(|old| old.contains(&lease.pool) || lease.pool.contains(old))
                    || self
                        .networks
                        .iter()
                        .flat_map(|n| &n.prefixes)
                        .any(|n| allocation.contains(n) || n.contains(&allocation))
                {
                    return Err(Issue::Topology);
                }
                pools.insert(lease.pool);
            }
            let network = resolved
                .networks
                .iter_mut()
                .find(|n| n.link.network == lease.network)
                .ok_or(Issue::Topology)?;
            let prefix = lease.subnet(network.subnet_id.ok_or(Issue::Topology)?)?;
            if network.prefixes.contains(&prefix) || network.prefixes.len() >= 128 {
                return Err(Issue::Topology);
            }
            network.prefixes.push(prefix);
        }
        Ok(resolved)
    }
}
