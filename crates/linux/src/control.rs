//! Persistent local interlock independent of the agent, directory and helper.
//! Absence of a valid owner-specific arm record always means disabled.
use crate::{
    files,
    nft::plane::DYNAMIC,
    writer::{Error, Outcome, Readback},
};
use reconcile::config::is_digest;
use rustix::fs::{AtFlags, Mode, OFlags, open, openat, renameat, unlinkat};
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

/// Only negative observations can cross this boundary. A root operator
/// may verify an empty installation without a running writer. The receipt
/// expires on reboot, re-arming or a change of owner revision.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Withdrawal {
    schema: u8,
    boot: String,
    owner_revision: String,
    observation: Readback,
}

const RECEIPT: &str = "withdrawn";

fn boot() -> Result<String> {
    let id =
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| Error::Authority)?;
    if id.trim().len() != 36 {
        return Err(Error::Authority);
    }
    Ok(id.trim().to_owned())
}

fn absent() -> bool {
    matches!(std::fs::symlink_metadata(Path::new(CONTROL).join("armed")),
         Err(e) if e.kind()==std::io::ErrorKind::NotFound)
}

fn forget(dir: &File) -> Result<()> {
    match unlinkat(dir, RECEIPT, AtFlags::empty()) {
        Ok(()) => dir.sync_all().map_err(|_| Error::Authority),
        Err(rustix::io::Errno::NOENT) => Ok(()),
        _ => Err(Error::Authority),
    }
}

fn empty(value: &Readback) -> bool {
    value.outcome == Outcome::Empty
        && value.entries == 0
        && value.revision.is_none()
        && value.remaining_ms == 0
        && value.unsupported == 0
        && value.inspected_ms != 0
}

pub fn withdrawal(revision: &str) -> Result<Readback> {
    let dir = directory(Path::new(CONTROL), 0, 0o022)?;
    dir.try_lock_shared().map_err(|_| Error::Authority)?;
    if !absent() {
        return Err(Error::Verification);
    }
    let data = files::read(&Path::new(CONTROL).join(RECEIPT), 1024, Some(0), false)
        .map_err(|_| Error::Verification)?;
    let record: Withdrawal =
        policy::strict::decode(&data, 1024).map_err(|_| Error::Verification)?;
    if record.schema != 1
        || record.boot != boot()?
        || record.owner_revision != revision
        || !empty(&record.observation)
    {
        return Err(Error::Verification);
    }
    Ok(record.observation)
}

/// Keep the arm lock through kernel inspection. An overlapping recovery
/// may not reuse an observation from before a new writer was authorized.
pub struct Disarmed(File);

impl Disarmed {
    pub fn confirm(self, revision: &str, observation: &Readback) -> Result<()> {
        if !absent() || !is_digest(revision) || !empty(observation) {
            return Err(Error::Verification);
        }
        let value = Withdrawal {
            schema: 1,
            boot: boot()?,
            owner_revision: revision.to_owned(),
            observation: observation.clone(),
        };
        forget(&self.0)?;
        write(
            &self.0,
            RECEIPT,
            &serde_json::to_vec(&value).map_err(|_| Error::Authority)?,
            0o644,
        )?;
        self.0.sync_all().map_err(|_| Error::Authority)
    }
}

pub fn disabled() -> Result<Disarmed> {
    let dir = directory(Path::new(CONTROL), 0, 0o022)?;
    lock(&dir)?;
    match renameat(&dir, "armed", &dir, "disabled") {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        // The untrusted destination may be obstructed. Absence of the
        // specific arm file is the persistent interlock.
        Err(_) => unlinkat(&dir, "armed", AtFlags::empty()).map_err(|_| Error::Authority)?,
    }
    dir.sync_all().map_err(|_| Error::Authority)?;
    if !absent() {
        return Err(Error::Disabled);
    }
    forget(&dir)?;
    Ok(Disarmed(dir))
}

pub fn arm(revision: &str) -> Result<()> {
    if !is_digest(revision) {
        return Err(Error::Contract);
    }
    let dir = directory(Path::new(CONTROL), 0, 0o022)?;
    lock(&dir)?;
    forget(&dir)?;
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
        // A crash before the reservation rename cannot have issued
        // any token from that block. The synced ceiling remains decisive.
        match openat(
            &dir,
            "reservation",
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let info = File::from(fd).metadata().map_err(|_| Error::Authority)?;
                if info.uid() != rustix::process::geteuid().as_raw()
                    || !info.is_file()
                    || info.nlink() != 1
                    || info.len() > 4
                    || info.mode() & 0o077 != 0
                {
                    return Err(Error::Authority);
                }
                unlinkat(&dir, "reservation", AtFlags::empty()).map_err(|_| Error::Authority)?;
                dir.sync_all().map_err(|_| Error::Authority)?;
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(_) => return Err(Error::Authority),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    #[test]
    fn t08_serial_crash_consumes_committed_blocks_and_rejects_unsafe_debris() {
        let root = std::env::temp_dir().join(format!("writer-cut-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        Serial::initialize(&root).unwrap();
        let first = Serial::resume(&root).unwrap().issue().unwrap();
        let ceiling = fs::read(root.join("ceiling")).unwrap();
        fs::write(root.join("reservation"), b"x").unwrap();
        fs::set_permissions(root.join("reservation"), fs::Permissions::from_mode(0o600)).unwrap();
        let mut restored = Serial::resume(&root).unwrap();
        assert_eq!(fs::read(root.join("ceiling")).unwrap(), ceiling);
        assert_eq!(restored.issue().unwrap(), first + 16384);
        assert!(Serial::resume(&root).is_err());
        drop(restored);
        symlink("ceiling", root.join("reservation")).unwrap();
        assert!(Serial::resume(&root).is_err());
        assert!(root.join("reservation").is_symlink());
        fs::remove_dir_all(root).unwrap();
    }
}
