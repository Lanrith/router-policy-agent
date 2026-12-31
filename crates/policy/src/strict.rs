//! Check the JSON grammar before decoding directly into a typed value.
//! Keep only keys from open maps in memory. No intermediate tree is
//! needed for a full directory snapshot or a writer transaction.
use serde::de::{self, Deserialize, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::fmt;
use std::{borrow::Cow, collections::BTreeSet};

#[derive(serde::Deserialize)]
struct Key<'a>(#[serde(borrow)] Cow<'a, str>);

struct Unique {
    object: bool,
}

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        decoder.deserialize_any(Json)
    }
}

struct Json;

impl<'de> Visitor<'de> for Json {
    type Value = Unique;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON with unique object keys, no nulls and only integer numbers")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Unique, E> {
        Ok(Unique { object: false })
    }
    fn visit_i64<E>(self, _: i64) -> Result<Unique, E> {
        Ok(Unique { object: false })
    }
    fn visit_u64<E>(self, _: u64) -> Result<Unique, E> {
        Ok(Unique { object: false })
    }
    fn visit_str<E>(self, _: &str) -> Result<Unique, E> {
        Ok(Unique { object: false })
    }
    fn visit_string<E>(self, _: String) -> Result<Unique, E> {
        Ok(Unique { object: false })
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Unique, A::Error> {
        while input.next_element::<Unique>()?.is_some() {}
        Ok(Unique { object: false })
    }
    fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Unique, A::Error> {
        let mut fields = BTreeSet::new();
        while let Some(Key(key)) = input.next_key::<Key<'de>>()? {
            if !fields.insert(key) {
                return Err(de::Error::custom("duplicate field"));
            }
            input.next_value::<Unique>()?;
        }
        Ok(Unique { object: true })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("size_limit")]
    Size,
    #[error("invalid_json")]
    Syntax,
    #[error("invalid_shape")]
    Shape,
}

/// Wire formats exclude null. Omit absent optionals when serializing.
pub fn object(bytes: &[u8], limit: usize) -> Result<Value, Error> {
    decode(bytes, limit)
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8], limit: usize) -> Result<T, Error> {
    if bytes.len() > limit {
        return Err(Error::Size);
    }
    let checked: Unique = serde_json::from_slice(bytes).map_err(|_| Error::Syntax)?;
    if !checked.object {
        return Err(Error::Shape);
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Shape)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t02_borrowed_and_escaped_keys_have_identical_identity() {
        for bad in [
            br#"{"x":1,"\u0078":2}"#.as_slice(),
            br#"{"top":[{"\u0061":true,"a":false}]}"#,
            br#"{"a":[null]}"#,
            br#"{"a":{"n":1e3}}"#,
            br#"{"a":0}{}"#,
        ] {
            assert_eq!(object(bad, bad.len()), Err(Error::Syntax));
        }
        let data = br#"{"a":[{"x":1},{"\u0078":2}]}"#;
        assert_eq!(object(data, data.len()).unwrap()["a"][1]["x"], 2);
        assert_eq!(object(data, data.len() - 1), Err(Error::Size));
        assert_eq!(object(b"[]", 2), Err(Error::Shape));
    }
}
