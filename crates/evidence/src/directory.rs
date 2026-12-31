use crate::{Mac, digest, identifier};
use policy::{
    Group,
    schema::{Invalid, MAX_DOCUMENT},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_DEVICES: usize = 4096;
pub const MAX_GROUPS: usize = 8192;
pub const MAX_SNAPSHOT: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    #[error("directory_schema")]
    Schema,
    #[error("directory_credentials")]
    Credentials,
    #[error("directory_tls")]
    Tls,
    #[error("directory_bind")]
    Bind,
    #[error("directory_incomplete")]
    Incomplete,
    #[error("directory_conflict")]
    Conflict,
    #[error("directory_revision")]
    Revision,
    #[error("directory_capacity")]
    Capacity,
    #[error("directory_timeout")]
    Timeout,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub id: String,
    pub key: String,
    pub mac: Mac,
    pub active: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Document {
    Absent,
    Policy(String),
    Multiple(String),
    BadEncoding(String),
    Oversize(String),
}

impl Document {
    pub fn from_attribute(values: &[Vec<u8>]) -> Self {
        match values {
            [] => Self::Absent,
            [bytes] if bytes.len() > MAX_DOCUMENT => Self::Oversize(digest(bytes)),
            [bytes] => match std::str::from_utf8(bytes) {
                Ok(text) => Self::Policy(text.to_owned()),
                Err(_) => Self::BadEncoding(digest(bytes)),
            },
            _ => {
                let mut hashes: Vec<_> = values.iter().map(|value| digest(value)).collect();
                hashes.sort_unstable();
                Self::Multiple(digest(hashes.concat().as_bytes()))
            }
        }
    }

    pub fn parse(&self) -> Result<Group, Invalid> {
        match self {
            Self::Absent => Group::from_values(&[] as &[&str]),
            Self::Policy(document) => Group::parse(document.as_bytes()),
            Self::Multiple(_) => Err(Invalid::Cardinality),
            Self::BadEncoding(_) => Err(Invalid::Decode(policy::strict::Error::Syntax)),
            Self::Oversize(_) => Err(Invalid::Decode(policy::strict::Error::Size)),
        }
    }

    pub fn revision(&self) -> String {
        match self {
            Self::Absent => digest(&[]),
            Self::Policy(document) => digest(document.as_bytes()),
            Self::Multiple(hash) | Self::BadEncoding(hash) | Self::Oversize(hash) => hash.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Membership {
    pub id: String,
    pub members: BTreeSet<String>,
    pub document: Document,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Records {
    pub devices: Vec<Device>,
    pub groups: Vec<Membership>,
}

impl Records {
    fn canonicalize(&mut self) -> Result<(), Error> {
        if self.devices.len() > MAX_DEVICES || self.groups.len() > MAX_GROUPS {
            return Err(Error::Capacity);
        }
        self.devices.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        self.groups.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        let mut identities = BTreeSet::new();
        for device in &self.devices {
            if !identifier(&device.id) || !identifier(&device.key) || !identities.insert(&device.id)
            {
                return Err(Error::Conflict);
            }
        }
        let mut group_ids = BTreeSet::new();
        for group in &self.groups {
            if !identifier(&group.id)
                || identities.contains(&group.id)
                || !group_ids.insert(&group.id)
                || group.members.iter().any(|id| !identities.contains(id))
            {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }

    /// A disabled duplicate is still a second record claiming the same key.
    pub fn unique_devices(&self) -> BTreeMap<&str, Option<&Device>> {
        let mut index = BTreeMap::new();
        for device in &self.devices {
            index
                .entry(device.key.as_str())
                .and_modify(|value| *value = None)
                .or_insert(device.active.then_some(device));
        }
        index
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Watermark {
    pub authority: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    pub content: String,
}

impl Watermark {
    pub fn follows(&self, previous: &Self) -> bool {
        self.authority == previous.authority
            && match (self.revision, previous.revision) {
                (Some(new), Some(old)) => {
                    new > old || (new == old && self.content == previous.content)
                }
                (None, None) => true,
                _ => false,
            }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: u8,
    issuer: String,
    started_ms: u64,
    watermark: Watermark,
    records: Records,
}

impl Snapshot {
    pub fn complete(
        issuer: String,
        started_ms: u64,
        authority: String,
        revision: Option<u64>,
        mut records: Records,
    ) -> Result<Self, Error> {
        records.canonicalize()?;
        if !identifier(&issuer) || !identifier(&authority) {
            return Err(Error::Schema);
        }
        let normalized = serde_json::to_vec(&records).map_err(|_| Error::Schema)?;
        let result = Self {
            schema: 1,
            issuer,
            started_ms,
            watermark: Watermark {
                authority,
                revision,
                content: digest(&normalized),
            },
            records,
        };
        if serde_json::to_vec(&result)
            .map_err(|_| Error::Schema)?
            .len()
            > MAX_SNAPSHOT
        {
            return Err(Error::Capacity);
        }
        Ok(result)
    }

    pub fn validate(self, issuer: &str, previous: Option<&Watermark>) -> Result<Self, Error> {
        if self.schema != 1
            || self.issuer != issuer
            || previous.is_some_and(|old| !self.watermark.follows(old))
        {
            return Err(Error::Revision);
        }
        let check = Self::complete(
            self.issuer,
            self.started_ms,
            self.watermark.authority.clone(),
            self.watermark.revision,
            self.records,
        )?;
        if check.watermark != self.watermark {
            return Err(Error::Revision);
        }
        Ok(check)
    }
    pub fn records(&self) -> &Records {
        &self.records
    }
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn watermark(&self) -> &Watermark {
        &self.watermark
    }
    /// Binds a publication to this exact complete observation, including
    /// its original read time. A newer read of identical content cannot
    /// accidentally approve an intervening, older proposal.
    pub fn receipt(&self) -> String {
        digest(
            &serde_json::to_vec(&(
                &self.issuer,
                self.started_ms,
                &self.watermark.authority,
                self.watermark.revision,
                &self.watermark.content,
            ))
            .expect("a tuple of strings and integers is serializable"),
        )
    }

    pub fn started_ms(&self) -> u64 {
        self.started_ms
    }
}
