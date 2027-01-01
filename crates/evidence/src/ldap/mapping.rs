use super::{
    Provider,
    search::{self, Query, Row},
};
use crate::{
    Mac,
    directory::{Device, Document, Error, MAX_DEVICES, MAX_GROUPS, Membership, Records},
    identifier,
};
use ldap3::{Ldap, Scope};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchScope {
    One,
    Subtree,
}

impl From<SearchScope> for Scope {
    fn from(scope: SearchScope) -> Self {
        match scope {
            SearchScope::One => Self::OneLevel,
            SearchScope::Subtree => Self::Subtree,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SearchBase {
    pub dn: String,
    pub scope: SearchScope,
    pub class: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Attribute {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub devices: SearchBase,
    pub groups: SearchBase,
    pub id: String,
    pub enrollment: Attribute,
    pub key: String,
    pub mac: String,
    pub active: String,
    pub members: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backlinks: Option<String>,
    pub policy: String,
}

fn attribute(value: &str) -> bool {
    (1..=100).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphabetic()
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

fn identity(row: &Row, provider: Provider, name: &str) -> Result<String, Error> {
    let [id] = row.get(name) else {
        return Err(Error::Schema);
    };
    match provider {
        Provider::Authentik => {
            let id = std::str::from_utf8(id).map_err(|_| Error::Schema)?;
            if !identifier(id) {
                return Err(Error::Schema);
            }
            Ok(id.to_owned())
        }
        Provider::MicrosoftAd | Provider::SambaAd => {
            let bytes: [u8; 16] = id.as_slice().try_into().map_err(|_| Error::Schema)?;
            if bytes == [0; 16] {
                return Err(Error::Schema);
            }
            let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = bytes;
            Ok(format!(
                "{d:02x}{c:02x}{b:02x}{a:02x}-{f:02x}{e:02x}-{h:02x}{g:02x}-{i:02x}{j:02x}-{k:02x}{l:02x}{m:02x}{n:02x}{o:02x}{p:02x}"
            ))
        }
    }
}

fn active(provider: Provider, value: &str) -> Result<bool, Error> {
    match provider {
        Provider::Authentik if value.eq_ignore_ascii_case("true") => Ok(true),
        Provider::Authentik if value.eq_ignore_ascii_case("false") => Ok(false),
        Provider::Authentik => Err(Error::Schema),
        Provider::SambaAd | Provider::MicrosoftAd => {
            let flags = value.parse::<u32>().map_err(|_| Error::Schema)?;
            Ok(flags & 2 == 0 && flags & (512 | 4096) != 0)
        }
    }
}

fn links<'a>(row: &'a Row, name: &str) -> Result<BTreeSet<&'a str>, Error> {
    let mut names = BTreeSet::new();
    for value in row.get(name) {
        let dn = std::str::from_utf8(value).map_err(|_| Error::Schema)?;
        if dn.is_empty() || !names.insert(dn) {
            return Err(Error::Conflict);
        }
    }
    Ok(names)
}

impl Mapping {
    pub(super) fn validate(&self, provider: Provider) -> Result<(), Error> {
        let attributes = [
            &self.devices.class,
            &self.groups.class,
            &self.id,
            &self.enrollment.name,
            &self.key,
            &self.mac,
            &self.active,
            &self.members,
            &self.policy,
        ];
        if !attributes.iter().all(|name| attribute(name))
            || !identifier(&self.devices.dn)
            || !identifier(&self.groups.dn)
            || !identifier(&self.enrollment.value)
            || self
                .backlinks
                .as_deref()
                .is_some_and(|name| !attribute(name))
            || self.members.eq_ignore_ascii_case(&self.policy)
            || self.id.eq_ignore_ascii_case("dn")
            || self.id.eq_ignore_ascii_case("cn")
            || (provider != Provider::Authentik
                && (!self.id.eq_ignore_ascii_case("objectGUID")
                    || !self.active.eq_ignore_ascii_case("userAccountControl")
                    || self.backlinks.is_none()))
        {
            return Err(Error::Schema);
        }
        Ok(())
    }

    pub(super) async fn devices(&self, ldap: &mut Ldap, page_size: u16) -> Result<Vec<Row>, Error> {
        let base = &self.devices;
        let filter = format!(
            "(&(objectClass={})({}={}))",
            base.class,
            self.enrollment.name,
            ldap3::ldap_escape(&self.enrollment.value)
        );
        let mut attrs = vec![
            self.id.clone(),
            self.enrollment.name.clone(),
            self.key.clone(),
            self.mac.clone(),
            self.active.clone(),
        ];
        attrs.extend(self.backlinks.clone());
        attrs.sort_unstable();
        attrs.dedup();
        let query = Query {
            dn: &base.dn,
            scope: base.scope.into(),
            filter: &filter,
            attrs,
            page_size,
            limit: MAX_DEVICES,
        };
        search::entries(ldap, query, self.backlinks.as_deref()).await
    }

    pub(super) async fn groups(&self, ldap: &mut Ldap, page_size: u16) -> Result<Vec<Row>, Error> {
        let base = &self.groups;
        let filter = format!("(objectClass={})", base.class);
        let attrs = vec![self.id.clone(), self.members.clone(), self.policy.clone()];
        let query = Query {
            dn: &base.dn,
            scope: base.scope.into(),
            filter: &filter,
            attrs,
            page_size,
            limit: MAX_GROUPS,
        };
        search::entries(ldap, query, Some(&self.members)).await
    }

    pub(super) fn normalize(
        &self,
        provider: Provider,
        devices: Vec<Row>,
        groups: Vec<Row>,
    ) -> Result<Records, Error> {
        let mut accounts = BTreeMap::new();
        let mut direct = BTreeMap::<&str, BTreeSet<&str>>::new();
        let mut records = Records {
            devices: Vec::new(),
            groups: Vec::new(),
        };
        for row in &devices {
            if row.dn.is_empty() || row.text(&self.enrollment.name)? != self.enrollment.value {
                return Err(Error::Schema);
            }
            let id = identity(row, provider, &self.id)?;
            let mac: Mac = row.text(&self.mac)?.parse().map_err(|_| Error::Schema)?;
            let key = if self.mac.eq_ignore_ascii_case(&self.key) {
                mac.to_string()
            } else {
                row.text(&self.key)?.to_owned()
            };
            let device = Device {
                id: id.clone(),
                key,
                mac,
                active: active(provider, row.text(&self.active)?)?,
            };
            if accounts.insert(row.dn.as_str(), id).is_some() {
                return Err(Error::Conflict);
            }
            records.devices.push(device);
        }
        let mut group_dns = BTreeSet::new();
        for row in &groups {
            if row.dn.is_empty()
                || accounts.contains_key(row.dn.as_str())
                || !group_dns.insert(row.dn.as_str())
            {
                return Err(Error::Conflict);
            }
            let mut members = BTreeSet::new();
            for dn in links(row, &self.members)? {
                // DNs are only links within this particular complete read.
                // Never follow a group link or infer authority from its name.
                if let Some(id) = accounts.get(dn) {
                    members.insert(id.clone());
                    direct.entry(dn).or_default().insert(&row.dn);
                }
            }
            records.groups.push(Membership {
                id: identity(row, provider, &self.id)?,
                members,
                document: Document::from_attribute(row.get(&self.policy)),
            });
        }
        if let Some(backlinks) = &self.backlinks {
            for row in &devices {
                let actual = links(row, backlinks)?
                    .intersection(&group_dns)
                    .copied()
                    .collect::<BTreeSet<_>>();
                if direct.remove(row.dn.as_str()).unwrap_or_default() != actual {
                    return Err(Error::Conflict);
                }
            }
        }
        records.devices.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        records.groups.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{directory::Snapshot, ldap::Config};
    use policy::strict;

    fn row(dn: &str, fields: &[(&str, &[u8])]) -> Row {
        Row {
            dn: dn.to_owned(),
            attributes: fields
                .iter()
                .map(|(key, value)| (key.to_ascii_lowercase(), vec![value.to_vec()]))
                .collect(),
        }
    }

    #[test]
    fn t03_real_mappings_direct_edges_and_renames() {
        for profile in [
            include_bytes!("../../../../examples/ldap/authentik.json").as_slice(),
            include_bytes!("../../../../examples/ldap/microsoft_ad.json"),
            include_bytes!("../../../../examples/ldap/samba_ad.json"),
        ] {
            let cfg: Config = strict::decode(profile, 65536).unwrap();
            cfg.validate().unwrap();
            let m = &cfg.mapping;
            let ad = cfg.provider != Provider::Authentik;
            let on: &[u8] = if ad { b"512" } else { b"TRUE" };
            let off: &[u8] = if ad { b"514" } else { b"false" };
            let make_device = |dn: &str, active: &[u8]| {
                row(
                    dn,
                    &[
                        (&m.id, b"1234567890123456"),
                        (&m.enrollment.name, b"mab"),
                        (&m.mac, b"02-00-00-00-00-AB"),
                        (&m.active, active),
                        ("memberOf", b"cn=camera"),
                        (&m.policy, b"device attribute is never a policy"),
                    ],
                )
            };
            let groups = |dn: &str| {
                vec![
                    row(
                        "cn=camera",
                        &[
                            (&m.id, b"0000000000000001"),
                            (&m.members, dn.as_bytes()),
                            (&m.policy, br#"{"schema_version":3,"rules":[]}"#),
                        ],
                    ),
                    row(
                        "cn=nested",
                        &[(&m.id, b"0000000000000002"), (&m.members, b"cn=camera")],
                    ),
                ]
            };
            let read = |dn: &str, active: &[u8]| {
                m.normalize(cfg.provider, vec![make_device(dn, active)], groups(dn))
                    .unwrap()
            };
            let records = read("cn=old", on);
            assert_eq!(records, read("cn=new", on));
            let device = &records.devices[0];
            assert!(device.active);
            assert_eq!(device.key, "02:00:00:00:00:ab");
            if ad {
                assert_eq!(device.id, "34333231-3635-3837-3930-313233343536");
            }
            let group = records
                .groups
                .iter()
                .find(|group| group.document != Document::Absent)
                .unwrap();
            assert_eq!(group.members, BTreeSet::from([device.id.clone()]));
            assert!(
                records
                    .groups
                    .iter()
                    .find(|group| group.document == Document::Absent)
                    .unwrap()
                    .members
                    .is_empty()
            );
            assert!(!read("cn=old", off).devices[0].active);
            let mut hidden = make_device("cn=old", on);
            hidden.attributes.remove("memberof");
            assert!(
                m.normalize(cfg.provider, vec![hidden], groups("cn=old"))
                    .is_err()
            );
            let snapshot = Snapshot::complete(
                cfg.issuer.clone(),
                1000,
                cfg.authority().unwrap(),
                Some(2),
                records.clone(),
            )
            .unwrap();
            let empty = Records {
                devices: vec![],
                groups: vec![],
            };
            for revision in [1, 2, 3] {
                let removed = Snapshot::complete(
                    cfg.issuer.clone(),
                    5000,
                    cfg.authority().unwrap(),
                    Some(revision),
                    empty.clone(),
                )
                .unwrap();
                assert_eq!(
                    removed
                        .validate(&cfg.issuer, Some(snapshot.watermark()))
                        .is_ok(),
                    revision == 3
                );
            }
            let mut conflicts = records;
            let mut duplicate = device_for_duplicate(&conflicts.devices[0]);
            conflicts.devices.push(duplicate.clone());
            duplicate.key = "unrelated".to_owned();
            duplicate.id = "ok".to_owned();
            conflicts.devices.push(duplicate);
            let index = conflicts.unique_devices();
            assert!(index["02:00:00:00:00:ab"].is_none());
            assert!(index["unrelated"].is_some());
        }
    }
    fn device_for_duplicate(device: &Device) -> Device {
        Device {
            id: "second".to_owned(),
            ..device.clone()
        }
    }
}
