//! Persistent local interlock independent of the agent, directory and helper.
//! Absence of a valid owner-specific arm record always means disabled.
use crate::{files, nft::plane::DYNAMIC, writer::Error};
use reconcile::config::is_digest;
use rustix::fs::{Mode, OFlags, open, openat, renameat};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

pub const CONTROL: &str = "/var/lib/router-policy-v3";
pub const WRITER: &str = "/var/lib/router-policy-v3/writer";
pub const HISTORY: &str = "/var/lib/router-policy-v3/history";

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Arm {
    schema: u8,
    owner_revision: String,
    nonce: String,
}

fn directory(path: &Path, uid: u32, deny: u32) -> Result<File> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| Error::Authority)?;
    let file = File::from(fd);
    let metadata = file.metadata().map_err(|_| Error::Authority)?;
    if metadata.uid() != uid || metadata.mode() & deny != 0 {
        return Err(Error::Authority);
    }
    Ok(file)
}

fn write(dir: &File, name: &str, body: &[u8], permissions: u32) -> Result<()> {
    let mut file = File::from(
        openat(
            dir,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(permissions),
        )
        .map_err(|_| Error::Authority)?,
    );
    rustix::fs::fchmod(&file, Mode::from_raw_mode(permissions)).map_err(|_| Error::Authority)?;
    file.write_all(body)
        .and_then(|()| file.sync_all())
        .map_err(|_| Error::Authority)
}

fn lock(dir: &File) -> Result<()> {
    dir.try_lock().map_err(|_| Error::Authority)
}

pub fn disabled() -> Result<()> {
    let dir = directory(Path::new(CONTROL), 0, 0o022)?;
    lock(&dir)?;
    match renameat(&dir, "armed", &dir, "disabled") {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(_) => return Err(Error::Authority),
    }
    dir.sync_all().map_err(|_| Error::Authority)?;
    if !matches!(Path::new(CONTROL).join("armed").try_exists(), Ok(false)) {
        return Err(Error::Disabled);
    }
    Ok(())
}

pub fn arm(revision: &str) -> Result<()> {
    if !is_digest(revision) {
        return Err(Error::Contract);
    }
    let dir = directory(Path::new(CONTROL), 0, 0o022)?;
    lock(&dir)?;
    let nonce =
        std::fs::read_to_string("/proc/sys/kernel/random/uuid").map_err(|_| Error::Authority)?;
    let item = Arm {
        schema: 1,
        owner_revision: revision.into(),
        nonce: nonce.trim().into(),
    };
    write(
        &dir,
        "armed",
        &serde_json::to_vec(&item).map_err(|_| Error::Authority)?,
        0o644,
    )?;
    dir.sync_all().map_err(|_| Error::Authority)?;
    if require_arm(revision)? != item {
        return Err(Error::Disabled);
    }
    Ok(())
}

pub fn require_arm(revision: &str) -> Result<Arm> {
    directory(Path::new(CONTROL), 0, 0o022)?;
    let data = files::read(&Path::new(CONTROL).join("armed"), 512, Some(0), false)
        .map_err(|_| Error::Disabled)?;
    let item: Arm = policy::strict::decode(&data, 512).map_err(|_| Error::Disabled)?;
    if item.schema != 1 || item.owner_revision != revision || item.nonce.len() != 36 {
        return Err(Error::Disabled);
    }
    Ok(item)
}

/// Reserve identifiers ahead of use. A crash may skip identifiers and
/// cannot recycle a conntrack token within the lifetime of the boot.
pub struct Serial {
    dir: File,
    next: u32,
    limit: u32,
}

impl Serial {
    fn directory(path: &Path) -> Result<File> {
        let dir = directory(path, rustix::process::geteuid().as_raw(), 0o077)?;
        lock(&dir)?;
        Ok(dir)
    }
    pub fn initialize(path: &Path) -> Result<()> {
        let dir = Self::directory(path)?;
        write(&dir, "ceiling", &1_u32.to_be_bytes(), 0o600)?;
        dir.sync_all().map_err(|_| Error::Authority)
    }
    pub fn resume(path: &Path) -> Result<Self> {
        let dir = Self::directory(path)?;
        let mut file = File::from(
            openat(
                &dir,
                "ceiling",
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| Error::Authority)?,
        );
        let info = file.metadata().map_err(|_| Error::Authority)?;
        if info.uid() != rustix::process::geteuid().as_raw()
            || !info.is_file()
            || info.nlink() != 1
            || info.len() != 4
            || info.mode() & 0o077 != 0
        {
            return Err(Error::Authority);
        }
        let mut bytes = [0; 4];
        file.read_exact(&mut bytes).map_err(|_| Error::Authority)?;
        let next = u32::from_be_bytes(bytes);
        if next == 0 || next > 0x0fffffff {
            return Err(Error::Capacity);
        }
        Ok(Self {
            dir,
            next,
            limit: next,
        })
    }
    pub fn issue(&mut self) -> Result<u32> {
        if self.next == self.limit {
            let limit = self
                .limit
                .checked_add(16384)
                .filter(|v| *v <= 0x0fffffff)
                .ok_or(Error::Capacity)?;
            write(&self.dir, "reservation", &limit.to_be_bytes(), 0o600)?;
            renameat(&self.dir, "reservation", &self.dir, "ceiling")
                .map_err(|_| Error::Authority)?;
            self.dir.sync_all().map_err(|_| Error::Authority)?;
            self.limit = limit;
        }
        let token = DYNAMIC | self.next;
        self.next += 1;
        Ok(token)
    }
}
