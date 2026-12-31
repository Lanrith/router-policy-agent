//! Read-only attestation against a separately provisioned, offline reference.
//! Handles, refcounts and packet counters can change without a policy change.
use super::{
    Error, Result, generation,
    objects::check_objects,
    wire::{self, Attributes, Read},
};
use evidence::digest;
use reconcile::config::{Installation, is_digest};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Seal {
    pub schema: u8,
    pub owner_revision: String,
    pub topology_generation: u64,
    pub kernel_sha256: String,
    pub ruleset_sha256: String,
    pub extension_sha256: String,
    pub interfaces: BTreeSet<String>,
}

fn append(output: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    if output.len() + data.len() > 32 * 1024 * 1024 {
        return Err(Error::Capacity);
    }
    output.extend((data.len() as u32).to_be_bytes());
    output.extend(data);
    Ok(())
}

fn rule(output: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    for (_, item) in wire::fields(data)? {
        let expression = wire::string(item, 1)?;
        if expression == "counter" {
            append(output, b"counter")?;
        } else {
            append(output, item)?;
        }
    }
    Ok(())
}

/// Include all base chains, ordered rules and set layouts, including
/// foreign hooks that can alter an earlier or later ordering assumption.
pub fn fingerprint() -> Result<(u32, String)> {
    let before = generation()?;
    let mut out = Vec::new();
    for kind in [Read::Tables, Read::Chains, Read::Sets, Read::Rules] {
        let rows = wire::read(kind, 0, Attributes::default())?;
        // Validate exactly the layout being sealed. Avoid another full
        // set dump and its independent allocation and race window.
        if matches!(kind, Read::Sets) {
            check_objects(&rows)?;
        }
        for answer in rows {
            let body = &answer.body;
            out.extend([kind as u8, answer.family]);
            for (field, data) in wire::fields(body)? {
                match (kind, field) {
                    (Read::Tables, 3..=5)
                    | (Read::Chains, 2 | 6 | 8 | 9 | 11)
                    | (Read::Sets, 10 | 14 | 16 | 20)
                    | (Read::Rules, 3 | 6 | 8..=11) => continue,
                    (Read::Rules, 4) => rule(&mut out, data)?,
                    _ => {
                        out.extend(field.to_be_bytes());
                        append(&mut out, data)?
                    }
                }
            }
            if matches!(kind, Read::Sets) && wire::be32(body, 3)? & 0x2 != 0 {
                // Constants, including anonymous policy sets, are part of
                // the program. Never hash current writer or owner leases.
                let mut query = Attributes::default();
                query.string(1, wire::string(body, 1)?)?;
                query.string(2, wire::string(body, 2)?)?;
                let mut entries = Vec::new();
                for response in wire::read(Read::Elements, answer.family, query)? {
                    for (_, item) in wire::fields(wire::get(&response.body, 3)?)? {
                        entries.push(item.to_owned());
                    }
                }
                entries.sort();
                for item in entries {
                    append(&mut out, &item)?
                }
            }
        }
    }
    if before != generation()? {
        return Err(Error::Generation);
    }
    Ok((before, digest(&out)))
}

impl Seal {
    pub fn validate(&self, site: &Installation, ruleset: &[u8], extension: &[u8]) -> Result<()> {
        if self.schema != 1
            || self.owner_revision != site.owner_revision
            || self.topology_generation != site.topology.generation
            || !is_digest(&self.kernel_sha256)
            || self.ruleset_sha256 != digest(ruleset)
            || self.extension_sha256 != digest(extension)
            || self.interfaces.is_empty()
            || self.interfaces.len() > 512
            || !site
                .topology
                .networks
                .iter()
                .all(|n| self.interfaces.contains(&n.link.interface))
            || self.interfaces.iter().any(|name| {
                name.is_empty()
                    || name.len() > 15
                    || name == "."
                    || name == ".."
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            })
        {
            return Err(Error::Contract);
        }
        let rules = std::str::from_utf8(ruleset).map_err(|_| Error::Contract)?;
        let program = std::str::from_utf8(extension).map_err(|_| Error::Contract)?;
        if rules.matches("jump r3_fallback").count() != 1
            || !rules.contains("  jump r3_fallback\n  drop\n }")
            || !program.contains("table netdev lanrith_policy {")
            || !self
                .interfaces
                .iter()
                .all(|name| program.contains(&format!("hook egress device \"{name}\" ")))
        {
            return Err(Error::Contract);
        }
        Ok(())
    }

    pub fn inspect(&self) -> Result<u32> {
        let (generation, hash) = fingerprint()?;
        if hash != self.kernel_sha256 {
            return Err(Error::Contract);
        }
        Ok(generation)
    }
}
