//! Negative evidence and cursors only. No serialized rule, lease, binding
//! or permission can be returned by this API. Updates are single-file
//! transactions. An interrupted write or a mismatched floor requires recovery.
use evidence::{digest, directory::Watermark, radius::Checkpoint};
use policy::strict;
use rustix::fs::{AtFlags, Mode, OFlags, open, openat, renameat, unlinkat};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

const MAX_STATE: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipFloor {
    pub generation: u64,
    /// Only a one-way comparison token. None means retired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuous: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct History {
    pub schema: u8,
    pub writer_epoch: u64,
    pub generation: u64,
    pub topology_generation: u64,
    pub facts_sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<Watermark>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal: Option<Checkpoint>,
    #[serde(default)]
    pub retired_journals: std::collections::BTreeSet<String>,
    pub ownership: BTreeMap<String, OwnershipFloor>,
}

impl History {
    pub fn empty(writer_epoch: u64) -> Self {
        Self {
            schema: 1,
            writer_epoch,
            generation: 0,
            topology_generation: 0,
            facts_sequence: 0,
            directory: None,
            journal: None,
            ownership: BTreeMap::new(),
            retired_journals: Default::default(),
        }
    }

    fn validate(&self) -> Result<(), Error> {
        if self.schema != 1
            || self.writer_epoch == 0
            || self.ownership.len() > 65_536
            || self.retired_journals.len() > 4096
            || self.journal.as_ref().is_some_and(|j| {
                !j.retired.valid(j.cursor) || self.retired_journals.contains(&j.epoch)
            })
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("state_unsafe")]
    Unsafe,
    #[error("state_locked")]
    Locked,
    #[error("state_io")]
    Io,
    #[error("state_corrupt")]
    Corrupt,
    #[error("state_rollback")]
    Rollback,
    #[error("state_limit")]
    Capacity,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    state: History,
    hash: String,
}

pub struct Store {
    dir: File,
    _lock: File,
    generation: u64,
    epoch: u64,
    failed: bool,
}

fn private(file: &File) -> Result<(), Error> {
    let meta = file.metadata().map_err(|_| Error::Io)?;
    if meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
        || (!meta.is_dir() && (!meta.is_file() || meta.nlink() != 1))
    {
        return Err(Error::Unsafe);
    }
    Ok(())
}

impl Store {
    fn lock(path: &Path) -> Result<Self, Error> {
        let dir = File::from(
            open(
                path,
                OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| Error::Unsafe)?,
        );
        private(&dir)?;
        let lock = File::from(
            openat(
                &dir,
                "lock",
                OFlags::CREATE
                    | OFlags::RDWR
                    | OFlags::CLOEXEC
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|_| Error::Unsafe)?,
        );
        private(&lock)?;
        lock.try_lock().map_err(|_| Error::Locked)?;
        Ok(Self {
            dir,
            _lock: lock,
            epoch: 0,
            generation: 0,
            failed: false,
        })
    }

    fn open_file(&self, name: &str) -> Result<Option<File>, Error> {
        let data = match openat(
            &self.dir,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(_) => return Err(Error::Unsafe),
        };
        private(&data)?;
        if !data.metadata().map_err(|_| Error::Io)?.is_file() {
            return Err(Error::Unsafe);
        }
        Ok(Some(data))
    }

    fn load(&self, name: &str) -> Result<Vec<u8>, Error> {
        let data = self.open_file(name)?.ok_or(Error::Io)?;
        let mut bytes = Vec::new();
        data.take(MAX_STATE as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Io)?;
        if bytes.len() > MAX_STATE {
            return Err(Error::Capacity);
        }
        Ok(bytes)
    }

    /// Bootstrap is deliberately separate from service startup. It cannot
    /// replace an existing checkpoint or recover a failed transaction.
    pub fn initialize(path: &Path, epoch: u64) -> Result<(), Error> {
        let mut store = Self::lock(path)?;
        let state = History::empty(epoch);
        state.validate()?;
        let bytes = Self::serialize(&state)?;
        store.create("state", &bytes)?;
        store.create("floor", digest(&bytes).as_bytes())?;
        store.dir.sync_all().map_err(|_| Error::Io)
    }

    fn decode(bytes: &[u8]) -> Result<History, Error> {
        let envelope: Envelope = strict::decode(bytes, MAX_STATE).map_err(|_| Error::Corrupt)?;
        let state = envelope.state;
        state.validate()?;
        if Self::serialize(&state)? != bytes {
            return Err(Error::Corrupt);
        }
        Ok(state)
    }

    pub fn resume(path: &Path) -> Result<(Self, History), Error> {
        let mut store = Self::lock(path)?;
        let bytes = store.load("state")?;
        let floor = store.load("floor")?;
        let mut state = Self::decode(&bytes)?;
        if floor != digest(&bytes).as_bytes() {
            // The floor rename is the commit point. Only the complete
            // pre-synced successor with that exact digest may be installed.
            let staged = store.load("staged").map_err(|_| Error::Rollback)?;
            if floor != digest(&staged).as_bytes() {
                return Err(Error::Rollback);
            }
            let next = Self::decode(&staged)?;
            if next.writer_epoch != state.writer_epoch || next.generation <= state.generation {
                return Err(Error::Rollback);
            }
            store.commit("staged", "state")?;
            state = next;
        }
        // No staged data is authority before the floor commits. A partial
        // write cannot obstruct the next withdrawal after a process crash.
        for name in ["next-floor", "staged"] {
            if store.open_file(name)?.is_some() {
                unlinkat(&store.dir, name, AtFlags::empty()).map_err(|_| Error::Io)?;
                store.dir.sync_all().map_err(|_| Error::Io)?;
            }
        }
        store.epoch = state.writer_epoch;
        store.generation = state.generation;
        Ok((store, state))
    }

    fn serialize(state: &History) -> Result<Vec<u8>, Error> {
        let hash = digest(&serde_json::to_vec(state).map_err(|_| Error::Corrupt)?);
        let bytes = serde_json::to_vec(&Envelope {
            state: state.clone(),
            hash,
        })
        .map_err(|_| Error::Corrupt)?;
        if bytes.len() > MAX_STATE {
            return Err(Error::Capacity);
        }
        Ok(bytes)
    }

    fn create(&mut self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        let mut file = File::from(
            openat(
                &self.dir,
                name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|_| Error::Io)?,
        );
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| Error::Io)
    }

    fn commit(&self, staged: &str, name: &str) -> Result<(), Error> {
        renameat(&self.dir, staged, &self.dir, name).map_err(|_| Error::Io)?;
        self.dir.sync_all().map_err(|_| Error::Io)
    }

    /// Durably prepare both files before committing the new negative floor.
    /// A crash leaves either the old complete pair or a verifiable successor.
    pub fn persist(&mut self, state: &History) -> Result<(), Error> {
        if self.failed || state.writer_epoch != self.epoch || state.generation <= self.generation {
            return Err(Error::Rollback);
        }
        self.failed = true;
        state.validate()?;
        let bytes = Self::serialize(state)?;
        self.create("staged", &bytes)?;
        self.create("next-floor", digest(&bytes).as_bytes())?;
        self.dir.sync_all().map_err(|_| Error::Io)?;
        self.commit("next-floor", "floor")?;
        self.commit("staged", "state")?;
        self.generation = state.generation;
        self.failed = false;
        Ok(())
    }
}
