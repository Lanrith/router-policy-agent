use evidence::{binding::Topology, identifier};
use policy::timing::{Profile, Timing};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Disabled,
    Shadow,
    Enforce,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Migration {
    pub previous_image: String,
    pub preview_sha256: String,
    pub approved_owner_revision: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Installation {
    pub owner_revision: String,
    pub issuer: String,
    pub directory_authority: String,
    pub nas_interval_ms: u64,
    pub topology: Topology,
    #[serde(default)]
    pub timing: Timing,
    pub capacity: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration: Option<Migration>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema: u8,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installation: Option<Installation>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema: 1,
            mode: Mode::Disabled,
            installation: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Invalid {
    #[error("config_version")]
    Version,
    #[error("config_installation")]
    Installation,
    #[error("config_timing")]
    Timing,
    #[error("config_migration_required")]
    Migration,
}

pub fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

impl Config {
    pub fn validate(&self) -> Result<Option<Profile>, Invalid> {
        if self.schema != 1 {
            return Err(Invalid::Version);
        }
        if self.mode == Mode::Disabled {
            return Ok(None);
        }
        let site = self.installation.as_ref().ok_or(Invalid::Installation)?;
        if !identifier(&site.issuer)
            || !is_digest(&site.directory_authority)
            || !is_digest(&site.owner_revision)
            || !(1..=16_384).contains(&site.capacity)
            || site.topology.index().is_err()
        {
            return Err(Invalid::Installation);
        }
        if self.mode == Mode::Enforce {
            let migration = site.migration.as_ref().ok_or(Invalid::Migration)?;
            if !is_digest(&migration.preview_sha256)
                || !is_digest(&migration.previous_image)
                || migration.approved_owner_revision != site.owner_revision
            {
                return Err(Invalid::Migration);
            }
        }
        site.timing
            .validate(site.nas_interval_ms)
            .map(Some)
            .map_err(|_| Invalid::Timing)
    }
}
