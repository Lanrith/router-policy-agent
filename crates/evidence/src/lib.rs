//! Inputs from authenticated authorities. Each adapter fails closed on
//! uncertain provenance or continuity and retains independently valid scopes.
pub mod binding;
pub mod directory;
pub mod ldap;
pub mod radius;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fmt, str::FromStr};

pub fn digest(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(hex, "{byte:02x}").expect("writing to String is infallible");
    }
    hex
}

pub fn identifier(value: &str) -> bool {
    (1..=256).contains(&value.len())
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

/// Canonical unicast link identity. Both common station separators and
/// the twelve-hex-digit username format normalize to the same value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct Mac([u8; 6]);

#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("invalid_mac")]
pub struct InvalidMac;

impl TryFrom<String> for Mac {
    type Error = InvalidMac;
    fn try_from(value: String) -> Result<Self, InvalidMac> {
        value.parse()
    }
}

impl From<Mac> for String {
    fn from(value: Mac) -> Self {
        value.to_string()
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl FromStr for Mac {
    type Err = InvalidMac;
    fn from_str(input: &str) -> Result<Self, InvalidMac> {
        if !input.is_ascii() || !matches!(input.len(), 12 | 17) {
            return Err(InvalidMac);
        }
        let step = if input.len() == 17 { 3 } else { 2 };
        let mut bytes = [0u8; 6];
        for (index, octet) in bytes.iter_mut().enumerate() {
            let start = step * index;
            if step == 3
                && index != 0
                && (!matches!(input.as_bytes()[2], b':' | b'-')
                    || input.as_bytes()[start - 1] != input.as_bytes()[2])
            {
                return Err(InvalidMac);
            }
            let digits = &input[start..start + 2];
            if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(InvalidMac);
            }
            *octet = u8::from_str_radix(digits, 16).map_err(|_| InvalidMac)?;
        }
        if bytes[0] & 1 != 0 || bytes == [0; 6] {
            return Err(InvalidMac);
        }
        Ok(Self(bytes))
    }
}

impl Mac {
    pub fn octets(self) -> [u8; 6] {
        self.0
    }
}
