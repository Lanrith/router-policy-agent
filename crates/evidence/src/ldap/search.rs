use crate::directory::{Error, MAX_SNAPSHOT};
use ldap3::{
    Ldap, ResultEntry, Scope, SearchOptions,
    asn1::{StructureTag, TagClass, Types, parse_tag},
    controls::{Control, MakeCritical, PagedResults},
};
use std::collections::{BTreeMap, BTreeSet};

const PAGE_OID: &str = "1.2.840.113556.1.4.319";
const MAX_COOKIE: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Row {
    pub dn: String,
    pub attributes: BTreeMap<String, Vec<Vec<u8>>>,
}

fn item(tag: StructureTag, kind: Types) -> Option<StructureTag> {
    tag.match_class(TagClass::Universal)?.match_id(kind as u64)
}

fn octets(tag: StructureTag) -> Option<Vec<u8>> {
    item(tag, Types::OctetString)?.expect_primitive()
}

fn pair(tags: Vec<StructureTag>) -> Option<[StructureTag; 2]> {
    tags.try_into().ok()
}

impl Row {
    pub fn get(&self, attribute: &str) -> &[Vec<u8>] {
        self.attributes
            .get(&attribute.to_ascii_lowercase())
            .map_or(&[], Vec::as_slice)
    }

    pub fn text(&self, attribute: &str) -> Result<&str, Error> {
        let [value] = self.get(attribute) else {
            return Err(Error::Schema);
        };
        std::str::from_utf8(value).map_err(|_| Error::Schema)
    }

    fn decode(entry: ResultEntry, budget: &mut usize) -> Option<Self> {
        // ldap3's convenience conversion overwrites duplicate attributes.
        if entry.1.iter().any(|control| control.1.crit) {
            return None;
        }
        let [dn, attributes] = pair(
            entry
                .0
                .match_class(TagClass::Application)?
                .match_id(4)?
                .expect_constructed()?,
        )?;
        let dn = String::from_utf8(octets(dn)?).ok()?;
        *budget = budget.checked_sub(dn.len() + 32)?;
        let mut row = Self {
            dn,
            attributes: BTreeMap::new(),
        };
        for tag in item(attributes, Types::Sequence)?.expect_constructed()? {
            let [name, values] = pair(item(tag, Types::Sequence)?.expect_constructed()?)?;
            let name = String::from_utf8(octets(name)?).ok()?.to_ascii_lowercase();
            *budget = budget.checked_sub(name.len() + 32)?;
            let mut list = Vec::new();
            for value in item(values, Types::Set)?.expect_constructed()? {
                let bytes = octets(value)?;
                *budget = budget.checked_sub(bytes.len() + 16)?;
                list.push(bytes);
            }
            if row.attributes.insert(name, list).is_some() {
                return None;
            }
        }
        Some(row)
    }
}

fn page_cookie(value: &[u8]) -> Option<Vec<u8>> {
    if value.len() > MAX_COOKIE + 32 {
        return None;
    }
    let (tail, tag) = parse_tag(value).ok()?;
    if !tail.is_empty() {
        return None;
    }
    let [size, cookie] = pair(item(tag, Types::Sequence)?.expect_constructed()?)?;
    let estimate = item(size, Types::Integer)?.expect_primitive()?;
    if !(1..=4).contains(&estimate.len()) || estimate[0] & 0x80 != 0 {
        return None;
    }
    let bytes = octets(cookie)?;
    (bytes.len() <= MAX_COOKIE).then_some(bytes)
}

#[derive(Default)]
struct Pages {
    seen: BTreeSet<Vec<u8>>,
}

impl Pages {
    fn next(&mut self, controls: Vec<Control>, paged: bool) -> Result<Option<Vec<u8>>, Error> {
        let mut cookie = None;
        for Control(_, control) in controls {
            if control.ctype == PAGE_OID {
                if !paged || cookie.is_some() {
                    return Err(Error::Incomplete);
                }
                cookie = Some(
                    control
                        .val
                        .as_deref()
                        .and_then(page_cookie)
                        .ok_or(Error::Incomplete)?,
                );
            } else if control.crit {
                return Err(Error::Incomplete);
            }
        }
        match cookie {
            None if paged => Err(Error::Incomplete),
            Some(key) if !key.is_empty() => {
                if !self.seen.insert(key.clone()) {
                    return Err(Error::Incomplete);
                }
                Ok(Some(key))
            }
            _ => Ok(None),
        }
    }
}

pub(super) struct Query<'a> {
    pub dn: &'a str,
    pub scope: Scope,
    pub filter: &'a str,
    pub attrs: Vec<String>,
    pub page_size: u16,
    pub limit: usize,
}

async fn read(ldap: &mut Ldap, query: Query<'_>, budget: &mut usize) -> Result<Vec<Row>, Error> {
    let mut pages = Pages::default();
    let mut cookie = Vec::new();
    let mut rows = Vec::new();
    loop {
        if query.page_size != 0 {
            ldap.with_controls(
                PagedResults {
                    size: i32::from(query.page_size),
                    cookie,
                }
                .critical(),
            );
        }
        let max = i32::try_from(query.limit + 1).map_err(|_| Error::Capacity)?;
        ldap.with_search_options(SearchOptions::new().timelimit(10).sizelimit(max));
        let mut stream = ldap
            .streaming_search(query.dn, query.scope, query.filter, query.attrs.clone())
            .await
            .map_err(|_| Error::Incomplete)?;
        let mut count = 0;
        while let Some(entry) = stream.next().await.map_err(|_| Error::Incomplete)? {
            if entry.is_ref() || entry.is_intermediate() {
                return Err(Error::Incomplete);
            }
            count += 1;
            if rows.len() >= query.limit
                || (query.page_size != 0 && count > usize::from(query.page_size))
            {
                return Err(Error::Capacity);
            }
            rows.push(Row::decode(entry, budget).ok_or(Error::Incomplete)?);
        }
        let result = stream.finish().await;
        if result.rc != 0 || !result.refs.is_empty() {
            return Err(Error::Incomplete);
        }
        match pages.next(result.ctrls, query.page_size != 0)? {
            Some(_) if count == 0 => return Err(Error::Incomplete),
            Some(key) => cookie = key,
            None => return Ok(rows),
        }
    }
}

async fn single(
    ldap: &mut Ldap,
    dn: &str,
    attrs: Vec<String>,
    budget: &mut usize,
) -> Result<Row, Error> {
    let query = Query {
        dn,
        scope: Scope::Base,
        filter: "(objectClass=*)",
        attrs,
        page_size: 0,
        limit: 1,
    };
    let row = read(ldap, query, budget)
        .await?
        .pop()
        .ok_or(Error::Incomplete)?;
    if row.dn != dn {
        return Err(Error::Conflict);
    }
    Ok(row)
}

pub(super) async fn base(ldap: &mut Ldap, dn: &str, attrs: Vec<String>) -> Result<Row, Error> {
    let mut budget = 1024 * 1024;
    single(ldap, dn, attrs, &mut budget).await
}

/// AD may split a single multi-valued attribute even on a complete page.
type RangeChunk = (Vec<Vec<u8>>, bool);

fn chunk(row: &mut Row, key: &str, offset: usize) -> Result<Option<RangeChunk>, Error> {
    let variants: Vec<_> = row
        .attributes
        .keys()
        .filter(|name| name.starts_with(&format!("{key};")))
        .cloned()
        .collect();
    if variants.is_empty() && offset == 0 {
        return Ok(None);
    }
    let [name] = variants.as_slice() else {
        return Err(Error::Incomplete);
    };
    if row.attributes.contains_key(key) {
        return Err(Error::Conflict);
    }
    let suffix = name
        .strip_prefix(&format!("{key};range={offset}-"))
        .ok_or(Error::Incomplete)?;
    let values = row.attributes.remove(name).ok_or(Error::Incomplete)?;
    if values.is_empty()
        || (suffix != "*" && suffix.parse::<usize>().ok() != Some(offset + values.len() - 1))
    {
        return Err(Error::Incomplete);
    }
    Ok(Some((values, suffix == "*")))
}

pub(super) async fn entries(
    ldap: &mut Ldap,
    query: Query<'_>,
    ranged: Option<&str>,
) -> Result<Vec<Row>, Error> {
    // Confirm scope visibility even on an empty result.
    let marker = base(ldap, query.dn, vec!["objectClass".into()]).await?;
    if marker.get("objectClass").is_empty() {
        return Err(Error::Incomplete);
    }
    let mut budget = MAX_SNAPSHOT * 2;
    let mut rows = read(ldap, query, &mut budget).await?;
    if let Some(attribute) = ranged {
        let key = attribute.to_ascii_lowercase();
        for row in &mut rows {
            if let Some((mut values, mut complete)) = chunk(row, &key, 0)? {
                while !complete {
                    let request = format!("{key};range={}-*", values.len());
                    let mut next = single(ldap, &row.dn, vec![request], &mut budget).await?;
                    let (more, done) =
                        chunk(&mut next, &key, values.len())?.ok_or(Error::Incomplete)?;
                    values.extend(more);
                    complete = done;
                }
                row.attributes.insert(key.clone(), values);
            }
        }
    }
    if rows
        .iter()
        .any(|row| row.attributes.keys().any(|key| key.contains(';')))
    {
        return Err(Error::Incomplete);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3::controls::RawControl;

    fn page(key: &[u8]) -> Control {
        Control(
            None,
            RawControl::from(PagedResults {
                size: 10,
                cookie: key.to_vec(),
            }),
        )
    }

    #[test]
    fn t03_continuations_are_mandatory_unique_and_terminal() {
        let mut pages = Pages::default();
        assert!(pages.next(vec![], true).is_err());
        assert!(pages.next(vec![page(b"x")], false).is_err());
        assert!(pages.next(vec![page(b"x"), page(b"y")], true).is_err());
        assert_eq!(
            pages.next(vec![page(b"x")], true).unwrap(),
            Some(vec![b'x'])
        );
        assert!(pages.next(vec![page(b"x")], true).is_err());
        assert_eq!(pages.next(vec![page(b"")], true), Ok(None));
        assert_eq!(pages.next(vec![], false), Ok(None));
        let mut broken = page(b"key");
        broken.1.val.as_mut().unwrap().pop();
        assert!(pages.next(vec![broken], true).is_err());
    }

    #[test]
    fn t03_member_ranges_must_start_at_next_value() {
        fn row(name: &str) -> Row {
            Row {
                dn: "cn=g".into(),
                attributes: BTreeMap::from([(
                    name.into(),
                    vec![b"cn=a".to_vec(), b"cn=b".to_vec()],
                )]),
            }
        }
        assert!(
            !chunk(&mut row("member;range=0-1"), "member", 0)
                .unwrap()
                .unwrap()
                .1
        );
        assert!(
            chunk(&mut row("member;range=2-*"), "member", 2)
                .unwrap()
                .unwrap()
                .1
        );
        for invalid in [
            "member",
            "member;range=1-2",
            "member;range=0-*",
            "member;range=2-6",
        ] {
            assert!(chunk(&mut row(invalid), "member", 2).is_err());
        }
        let mut mixed = row("member;range=0-1");
        mixed.attributes.insert("member".into(), Vec::new());
        assert!(chunk(&mut mixed, "member", 0).is_err());
    }
}
