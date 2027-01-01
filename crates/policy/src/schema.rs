use crate::strict;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{collections::BTreeSet, net::IpAddr, num::NonZeroU16};
use time::{PrimitiveDateTime, macros::format_description};

pub const MAX_DOCUMENT: usize = 16 * 1024;
pub const MAX_RULES: usize = 64;
pub const MAX_PORTS: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Invalid {
    #[error(transparent)]
    Decode(#[from] strict::Error),
    #[error("schema_version")]
    Version,
    #[error("rules")]
    Rules,
    #[error("policy_cardinality")]
    Cardinality,
    #[error("rules[{index}].{field}")]
    Rule { index: usize, field: &'static str },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    FromDevice,
    ToDevice,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    All,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Peer {
    Host(IpAddr),
    Cidr(IpNet),
    Network(String),
    Internet,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Interval {
    pub from: NonZeroU16,
    pub to: NonZeroU16,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Service {
    Tcp(Vec<Interval>),
    Udp(Vec<Interval>),
    Icmp(BTreeSet<u8>),
    Icmpv6(BTreeSet<u8>),
    All,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Rule {
    id: String,
    direction: Direction,
    peer: Peer,
    service: Service,
    reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_ms: Option<i64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Group {
    rules: Vec<Rule>,
}

impl Group {
    /// No attribute is a valid withdrawal. Multiple values invalidate this group.
    pub fn from_values(values: &[impl AsRef<[u8]>]) -> Result<Self, Invalid> {
        match values {
            [] => Ok(Self { rules: Vec::new() }),
            [document] => Self::parse(document.as_ref()),
            _ => Err(Invalid::Cardinality),
        }
    }

    pub fn parse(document: &[u8]) -> Result<Self, Invalid> {
        let value = strict::object(document, MAX_DOCUMENT)?;
        if value.get("schema_version").and_then(Value::as_u64) != Some(3) {
            return Err(Invalid::Version);
        }
        let Some(rules) = value.get("rules").and_then(Value::as_array) else {
            return Err(Invalid::Rules);
        };
        if value.as_object().is_none_or(|object| object.len() != 2) || rules.len() > MAX_RULES {
            return Err(Invalid::Rules);
        }
        let mut ids = BTreeSet::new();
        let mut parsed = Vec::with_capacity(rules.len());
        for (index, raw) in rules.iter().enumerate() {
            let rule = Rule::parse(raw).map_err(|field| Invalid::Rule { index, field })?;
            if !ids.insert(rule.id.clone()) {
                return Err(Invalid::Rule { index, field: "id" });
            }
            parsed.push(rule);
        }
        Ok(Self { rules: parsed })
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }
}

type Fields = Map<String, Value>;

fn port(value: &Value) -> Option<NonZeroU16> {
    NonZeroU16::new(value.as_u64()?.try_into().ok()?)
}

fn ports(fields: &Fields) -> Option<Vec<Interval>> {
    let raw = fields.get("ports")?.as_array()?;
    if fields.contains_key("types") || !(1..=MAX_PORTS).contains(&raw.len()) {
        return None;
    }
    let mut intervals = Vec::with_capacity(raw.len());
    for entry in raw {
        let (from, to) = match entry {
            Value::Object(pair) if pair.len() == 2 => {
                (port(pair.get("from")?)?, port(pair.get("to")?)?)
            }
            _ => (port(entry)?, port(entry)?),
        };
        if from > to {
            return None;
        }
        intervals.push(Interval { from, to });
    }
    intervals.sort_unstable();
    let mut merged: Vec<Interval> = Vec::with_capacity(intervals.len());
    for item in intervals {
        if let Some(last) = merged.last_mut()
            && item.from.get() <= last.to.get().saturating_add(1)
        {
            last.to = last.to.max(item.to);
        } else {
            merged.push(item);
        }
    }
    Some(merged)
}

fn types(fields: &Fields) -> Option<BTreeSet<u8>> {
    let raw = fields.get("types")?.as_array()?;
    if fields.contains_key("ports") || !(1..=256).contains(&raw.len()) {
        return None;
    }
    raw.iter()
        .map(|value| u8::try_from(value.as_u64()?).ok())
        .collect()
}

/// Basic routed unicast checks. Owner-specific broadcast addresses, service
/// routes, router addresses and protected paths require the live path check.
pub fn unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => !matches!(ip.octets()[0], 0 | 127 | 224..=255) && !ip.is_link_local(),
        IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unicast_link_local()
                && ip.to_ipv4_mapped().is_none()
                && (ip.to_bits() >> 32 != 0)
        }
    }
}

fn printable(text: &str, max: usize) -> bool {
    use unicode_general_category::{GeneralCategory::*, get_general_category};
    !text.is_empty()
        && text.chars().count() <= max
        && text.chars().all(|c| {
            !matches!(
                get_general_category(c),
                Control
                    | Format
                    | LineSeparator
                    | ParagraphSeparator
                    | Unassigned
                    | Surrogate
                    | PrivateUse
            )
        })
}

fn peer(value: &Value) -> Option<Peer> {
    let selector = value.as_object()?;
    if selector.len() != 1 {
        return None;
    }
    let (key, target) = selector.iter().next()?;
    match key.as_str() {
        "host" => {
            let ip = target.as_str()?.parse().ok()?;
            unicast(ip).then_some(Peer::Host(ip))
        }
        "cidr" => {
            let raw = target.as_str()?;
            let prefix: IpNet = raw.parse().ok()?;
            if prefix.addr() != prefix.network()
                || raw != prefix.to_string()
                || matches!(prefix.addr(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
            {
                return None;
            }
            Some(Peer::Cidr(prefix))
        }
        "internet" if target.as_bool()? => Some(Peer::Internet),
        "network" => {
            let name = target.as_str()?;
            (printable(name, 256) && name.trim() == name).then(|| Peer::Network(name.to_owned()))
        }
        _ => None,
    }
}

pub fn utc_millis(text: &str) -> Option<i64> {
    if text.len() != 20 || text.starts_with("0000") {
        return None;
    }
    let format = format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");
    let date = PrimitiveDateTime::parse(text, format).ok()?;
    date.assume_utc().unix_timestamp().checked_mul(1000)
}

impl Rule {
    fn parse(value: &Value) -> Result<Self, &'static str> {
        let fields = value.as_object().ok_or("object")?;
        if fields.keys().any(|key| {
            !matches!(
                key.as_str(),
                "id" | "direction"
                    | "peer"
                    | "protocol"
                    | "ports"
                    | "types"
                    | "reason"
                    | "expires_at"
            )
        }) {
            return Err("unknown_field");
        }
        let text = |key: &'static str| fields.get(key).and_then(Value::as_str).ok_or(key);
        let id = text("id")?;
        if !(1..=64).contains(&id.len())
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        {
            return Err("id");
        }
        let reason = text("reason")?;
        if !printable(reason, 256) {
            return Err("reason");
        }
        let direction = match text("direction")? {
            "to_device" => Direction::ToDevice,
            "from_device" => Direction::FromDevice,
            _ => return Err("direction"),
        };
        let service = match text("protocol")? {
            "tcp" => Service::Tcp(ports(fields).ok_or("ports")?),
            "udp" => Service::Udp(ports(fields).ok_or("ports")?),
            "icmp" => Service::Icmp(types(fields).ok_or("types")?),
            "icmpv6" => Service::Icmpv6(types(fields).ok_or("types")?),
            "all" if !fields.contains_key("ports") && !fields.contains_key("types") => Service::All,
            _ => return Err("protocol"),
        };
        let peer = fields.get("peer").and_then(peer).ok_or("peer")?;
        let expires_ms = fields
            .get("expires_at")
            .map(|date| date.as_str().and_then(utc_millis).ok_or("expires_at"))
            .transpose()?;
        Ok(Self {
            id: id.to_owned(),
            direction,
            peer,
            service,
            reason: reason.to_owned(),
            expires_ms,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn direction(&self) -> Direction {
        self.direction
    }
    pub fn peer(&self) -> &Peer {
        &self.peer
    }
    pub fn service(&self) -> &Service {
        &self.service
    }
    pub fn expires_ms(&self) -> Option<i64> {
        self.expires_ms
    }

    pub fn warnings(&self) -> Vec<&'static str> {
        let mut risks = Vec::new();
        match self.peer {
            Peer::Internet if self.direction == Direction::ToDevice => {
                risks.push("internet_ingress")
            }
            Peer::Cidr(prefix) if prefix.prefix_len() == 0 => risks.push("zero_prefix"),
            _ => {}
        }
        if self.service == Service::All {
            risks.push("all_protocols");
        }
        risks
    }
}
