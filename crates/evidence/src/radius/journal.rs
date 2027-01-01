//! The service manager creates an immutable origin and pins the inodes
//! before starting FreeRADIUS. Only the service UID writes events and its
//! receipt high-water mark. An interrupted append cannot look like silence.
use super::{Checkpoint, Error, Frame, Replay};
use crate::identifier;
use policy::{strict, timing::Clock};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open, openat};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::File,
    io::Read,
    os::unix::fs::{FileExt, MetadataExt},
    path::Path,
};

pub const MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_LINE: usize = 8192;
const SEGMENT: u64 = 8192;

#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error("journal_io")]
    Io,
    #[error("journal_origin")]
    Origin,
    #[error("journal_busy")]
    Busy,
    #[error("journal_progress")]
    Progress,
    #[error("journal_rotation")]
    Rotation,
    #[error("journal_record")]
    Record,
    #[error(transparent)]
    Replay(#[from] Error),
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub schema: u8,
    pub boot: String,
    pub epoch: String,
    pub unit: String,
    pub service_uid: u32,
    pub evidence_gid: u32,
    pub records_gid: u32,
    pub device: u64,
    pub events_inode: u64,
    pub alternate_inode: u64,
    pub progress_inode: u64,
    pub ready_inode: u64,
    pub clients: BTreeSet<String>,
}

impl Authority {
    fn read(dir: &File, boot: &str, owner: u32) -> Result<Self, JournalError> {
        let file = regular(dir, "origin.json", owner, None)?;
        let mut data = Vec::new();
        file.take(16_385)
            .read_to_end(&mut data)
            .map_err(|_| JournalError::Io)?;
        let origin: Self = strict::decode(&data, 16_384).map_err(|_| JournalError::Origin)?;
        if origin.schema != 4
            || origin.boot != boot
            || origin.unit != "freeradius.service"
            || !identifier(&origin.epoch)
            || origin.service_uid == 0
            || origin.evidence_gid == 0
            || origin.records_gid == 0
            || BTreeSet::from([
                origin.events_inode,
                origin.progress_inode,
                origin.alternate_inode,
                origin.ready_inode,
            ])
            .len()
                != 4
        {
            return Err(JournalError::Origin);
        }
        // A failed writer must be able to signal loss even if progress
        // itself could not be locked. Only bootstrap restores this latch.
        let mut ready = regular(
            dir,
            "ready",
            origin.service_uid,
            Some((origin.evidence_gid, origin.device, origin.ready_inode)),
        )?;
        let mut flag = [0; 3];
        if ready.metadata().map_err(|_| JournalError::Io)?.len() != 3
            || ready.read_exact(&mut flag).is_err()
            || flag != *b"OK\n"
        {
            return Err(JournalError::Progress);
        }
        Ok(origin)
    }
}

fn regular(
    dir: &File,
    name: &str,
    uid: u32,
    identity: Option<(u32, u64, u64)>,
) -> Result<File, JournalError> {
    let fd = openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| JournalError::Io)?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(|_| JournalError::Io)?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != uid || meta.mode() & 0o037 != 0 {
        return Err(JournalError::Origin);
    }
    if identity.is_some_and(|expected| expected != (meta.gid(), meta.dev(), meta.ino())) {
        return Err(JournalError::Rotation);
    }
    Ok(file)
}

fn directory(path: &Path, owner: u32) -> Result<File, JournalError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| JournalError::Io)?;
    let dir = File::from(fd);
    let meta = dir.metadata().map_err(|_| JournalError::Io)?;
    if meta.uid() != owner || meta.mode() & 0o027 != 0 {
        return Err(JournalError::Origin);
    }
    Ok(dir)
}

fn high_water(mut file: &File) -> Result<(u64, u64), JournalError> {
    // The caller owns the descriptor. Keep its lock until the caller has
    // finished validating this exact generation of the journal.
    flock(file, FlockOperation::NonBlockingLockShared).map_err(|err| match err {
        rustix::io::Errno::AGAIN => JournalError::Busy,
        _ => JournalError::Io,
    })?;
    if file.metadata().map_err(|_| JournalError::Io)?.len() > 128 {
        return Err(JournalError::Progress);
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|_| JournalError::Io)?;
    let (cursor, length) = text
        .strip_suffix('\n')
        .and_then(|line| line.split_once(' '))
        .ok_or(JournalError::Progress)?;
    let cursor = cursor.parse().map_err(|_| JournalError::Progress)?;
    let length = length.parse().map_err(|_| JournalError::Progress)?;
    if length > MAX_BYTES || (cursor == 0) != (length == 0) {
        return Err(JournalError::Progress);
    }
    Ok((cursor, length))
}

fn account(path: &str, name: &str, id: u32) -> Result<bool, JournalError> {
    let raw = std::fs::read_to_string(path).map_err(|_| JournalError::Origin)?;
    let mut found = false;
    for line in raw.lines() {
        let mut fields = line.split(':');
        let label = fields.next().ok_or(JournalError::Origin)?;
        let number = fields
            .nth(1)
            .ok_or(JournalError::Origin)?
            .parse::<u32>()
            .map_err(|_| JournalError::Origin)?;
        if label == name || number == id {
            if found || label != name || number != id {
                return Ok(false);
            }
            found = true;
        }
    }
    Ok(found)
}

/// A read-only commit fence. The writer can compare the current receipt
/// number without being allowed to open either accounting segment.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub epoch: String,
    pub cursor: u64,
}

impl From<&Checkpoint> for Position {
    fn from(value: &Checkpoint) -> Self {
        Self {
            epoch: value.epoch.clone(),
            cursor: value.cursor,
        }
    }
}

impl Position {
    /// Read the independently authenticated receipt counter. Only the
    /// collector can establish what happened since a submitted position.
    pub fn high_water(&self, path: &Path) -> Result<u64, JournalError> {
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|_| JournalError::Origin)?;
        let dir = directory(path, 0)?;
        let auth = Authority::read(&dir, boot.trim(), 0)?;
        if auth.epoch != self.epoch
            || auth.records_gid == auth.evidence_gid
            || !account("/etc/passwd", "freerad", auth.service_uid)?
            || !account("/etc/group", "lanrith-evidence", auth.evidence_gid)?
        {
            return Err(JournalError::Origin);
        }
        let progress = regular(
            &dir,
            "progress",
            auth.service_uid,
            Some((auth.evidence_gid, auth.device, auth.progress_inode)),
        )?;
        let head = high_water(&progress)?.0;
        if head < self.cursor {
            return Err(JournalError::Progress);
        }
        Ok(head)
    }
}

pub struct Journal {
    origin: Authority,
    offset: u64,
    segment: u64,
    prefix: Sha256,
    prefix_start: u64,
    replay: Replay,
    previous: Option<Checkpoint>,
    validated: bool,
}

impl Journal {
    pub fn open(
        path: &Path,
        restart_ms: u64,
        previous: Option<Checkpoint>,
        profile: policy::timing::Profile,
    ) -> Result<Self, JournalError> {
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|_| JournalError::Origin)?;
        let mut journal = Self::at(path, boot.trim(), 0, restart_ms, previous)?;
        journal.replay.occupancy.lifetime_ms = profile.timing().lifetime_ms;
        // Independent service-account registry check. The numeric UID alone
        // in an otherwise well-formed origin is not a service credential.
        if journal.origin.records_gid == journal.origin.evidence_gid
            || !account("/etc/group", "lanrith-records", journal.origin.records_gid)?
            || !account("/etc/passwd", "freerad", journal.origin.service_uid)?
            || !account(
                "/etc/group",
                "lanrith-evidence",
                journal.origin.evidence_gid,
            )?
        {
            return Err(JournalError::Origin);
        }
        Ok(journal)
    }

    fn at(
        path: &Path,
        boot: &str,
        owner: u32,
        restart_ms: u64,
        previous: Option<Checkpoint>,
    ) -> Result<Self, JournalError> {
        let origin = Authority::read(&directory(path, owner)?, boot, owner)?;
        let previous = previous.filter(|checkpoint| checkpoint.epoch == origin.epoch);
        let replay = Replay::new(origin.epoch.clone(), origin.clients.clone(), restart_ms)?;
        Ok(Self {
            origin,
            replay,
            offset: 0,
            segment: 0,
            prefix: Sha256::new(),
            prefix_start: 0,
            previous,
            validated: false,
        })
    }

    pub fn poll(&mut self, path: &Path, now: Clock) -> Result<&Replay, JournalError> {
        self.read(path, 0, now)
    }

    fn read(&mut self, path: &Path, owner: u32, now: Clock) -> Result<&Replay, JournalError> {
        self.validated = false;
        let dir = directory(path, owner)?;
        let auth = &self.origin;
        if Authority::read(&dir, &auth.boot, owner)? != *auth {
            return Err(JournalError::Rotation);
        }
        let owned =
            |key, inode, gid| regular(&dir, key, auth.service_uid, Some((gid, auth.device, inode)));
        let progress = owned("progress", auth.progress_inode, auth.evidence_gid)?;
        let (cursor, end) = high_water(&progress)?;
        let slot = |segment: u64| {
            if segment.is_multiple_of(2) {
                owned("events", auth.events_inode, auth.records_gid)
            } else {
                owned("alternate", auth.alternate_inode, auth.records_gid)
            }
        };
        let target = cursor.saturating_sub(1) / SEGMENT;
        let events = slot(target)?;
        if events.metadata().map_err(|_| JournalError::Io)?.len() != end
            || self.replay.checkpoint()?.cursor > cursor
            || self.previous.as_ref().is_some_and(|p| p.cursor > cursor)
            || target < self.segment
        {
            return Err(JournalError::Progress);
        }
        if target > self.segment + 1 {
            if self.replay.checkpoint()?.cursor != 0 {
                return Err(JournalError::Rotation);
            }
            // More than the two complete pinned segments have passed. We
            // cannot prove a new Start from the tail. Fence the whole epoch
            // at its authenticated head, preserve prior retirement history
            // and accept only future decisions and reports.
            if let Some(previous) = self.previous.take() {
                self.replay.checkpoint = previous;
            }
            if self.replay.checkpoint.cursor < cursor {
                self.replay.checkpoint.chain = crate::digest(
                    format!("{}:loss:{cursor}", self.replay.checkpoint.chain).as_bytes(),
                );
                self.replay.checkpoint.retired.fence_through(cursor);
                self.replay.checkpoint.cursor = cursor;
            }
            self.replay.changed = cursor;
            self.segment = target;
            self.offset = end;
            // No positive evidence refers to the skipped portion.
            self.prefix_start = end;
            self.validated = true;
            return Ok(&self.replay);
        }
        let previous = if self.segment != target {
            Some(slot(self.segment)?)
        } else {
            None
        };
        drop(progress);
        if let Some(prior) = previous {
            let length = prior.metadata().map_err(|_| JournalError::Io)?.len();
            self.consume(&prior, length, now)?;
            if self.replay.checkpoint()?.cursor != target * SEGMENT {
                return Err(JournalError::Progress);
            }
            self.segment = target;
            self.offset = 0;
            self.prefix = Sha256::new();
            self.prefix_start = 0;
        }
        self.consume(&events, end, now)?;
        if self.replay.checkpoint()?.cursor != cursor || self.previous.is_some() {
            return Err(JournalError::Progress);
        }
        self.validated = true;
        Ok(&self.replay)
    }

    fn consume(&mut self, events: &File, end: u64, now: Clock) -> Result<(), JournalError> {
        if self.offset > end || end > MAX_BYTES {
            return Err(JournalError::Progress);
        }
        // The producer may append while we read, but may not replace a
        // previously committed byte, even at the same cursor and length.
        // Never hold the receipt lock while hashing or decoding records.
        if self.offset > self.prefix_start {
            let mut observed = Sha256::new();
            let mut block = [0_u8; 16 * 1024];
            let mut at = self.prefix_start;
            while at < self.offset {
                let count = block.len().min((self.offset - at) as usize);
                events
                    .read_exact_at(&mut block[..count], at)
                    .map_err(|_| JournalError::Io)?;
                observed.update(&block[..count]);
                at += count as u64;
            }
            if observed.finalize() != self.prefix.clone().finalize() {
                return Err(JournalError::Progress);
            }
        }
        let mut data = vec![0u8; (end - self.offset) as usize];
        events
            .read_exact_at(&mut data, self.offset)
            .map_err(|_| JournalError::Io)?;
        self.compare_previous()?;
        for line in data.split_inclusive(|b| *b == b'\n') {
            let payload = line.strip_suffix(b"\n").ok_or(JournalError::Record)?;
            let entry: Frame =
                strict::decode(payload, MAX_LINE).map_err(|_| JournalError::Record)?;
            if entry.cursor != self.replay.checkpoint()?.cursor + 1 {
                return Err(JournalError::Progress);
            }
            if let super::Event::Admission(login) = &entry.event
                && super::retirement::issuance(&login.id) != Some(entry.cursor)
            {
                return Err(JournalError::Record);
            }
            self.replay.apply(&entry, now)?;
            self.prefix.update(line);
            self.offset += line.len() as u64;
            self.compare_previous()?;
        }
        Ok(())
    }

    fn compare_previous(&mut self) -> Result<(), JournalError> {
        let check = self.replay.checkpoint()?;
        if let Some(previous) = &self.previous
            && previous.cursor == check.cursor
        {
            if previous != check {
                return Err(JournalError::Progress);
            }
            self.previous = None;
        }
        Ok(())
    }

    pub fn checkpoint(&self) -> Result<&Checkpoint, JournalError> {
        if !self.validated {
            return Err(JournalError::Progress);
        }
        Ok(self.replay.checkpoint()?)
    }
}

#[cfg(test)]
mod tests {
    use super::super::Event;
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn t04_progress_rotation_and_unsafe_files() {
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();
        let fixture = Fixture(
            std::env::temp_dir().join(format!("radius-replay-test-{}", std::process::id())),
        );
        let path = &fixture.0;
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        let put = |file: &str, bytes: &[u8]| {
            fs::write(path.join(file), bytes).unwrap();
            fs::set_permissions(path.join(file), fs::Permissions::from_mode(0o600)).unwrap();
            fs::metadata(path.join(file)).unwrap()
        };
        let frame = Frame {
            schema: 1,
            cursor: 1,
            received_ms: 1000,
            nas_id: "ap".into(),
            event: Event::NasOn,
        };
        let payload = format!("{}\n", serde_json::to_string(&frame).unwrap());
        let events = put("events", payload.as_bytes());
        let progress = put("progress", format!("1 {}\n", payload.len()).as_bytes());
        let origin = Authority {
            schema: 4,
            ready_inode: put("ready", b"OK\n").ino(),
            alternate_inode: put("alternate", b"").ino(),
            boot: "boot".into(),
            epoch: "instance-1".into(),
            unit: "freeradius.service".into(),
            service_uid: uid.max(1),
            evidence_gid: gid.max(1),
            records_gid: gid.max(1),
            device: events.dev(),
            events_inode: events.ino(),
            progress_inode: progress.ino(),
            clients: BTreeSet::from(["ap".into()]),
        };
        if uid == 0 {
            for file in ["events", "alternate", "progress", "ready"] {
                rustix::fs::chown(
                    path.join(file),
                    Some(rustix::process::Uid::from_raw(1)),
                    Some(rustix::process::Gid::from_raw(origin.evidence_gid)),
                )
                .unwrap();
            }
        }
        put("origin.json", &serde_json::to_vec(&origin).unwrap());
        let now = Clock {
            utc_ms: 1001,
            boot_ms: 1001,
        };
        assert!(Journal::at(path, "other", uid, 0, None).is_err());
        let mut journal = Journal::at(path, "boot", uid, 0, None).unwrap();
        assert!(journal.checkpoint().is_err());
        journal.read(path, uid, now).unwrap();
        let checkpoint = journal.checkpoint().unwrap().clone();
        assert_eq!(checkpoint.cursor, 1);
        let writer = File::open(path.join("progress")).unwrap();
        flock(&writer, FlockOperation::NonBlockingLockExclusive).unwrap();
        assert!(matches!(
            journal.read(path, uid, now),
            Err(JournalError::Busy)
        ));
        assert!(journal.checkpoint().is_err());
        drop(writer);
        journal.read(path, uid, now).unwrap();
        assert_eq!(journal.checkpoint().unwrap(), &checkpoint);
        let mut warm = Journal::at(path, "boot", uid, 0, Some(checkpoint.clone())).unwrap();
        warm.read(path, uid, now).unwrap();
        assert_eq!(*warm.checkpoint().unwrap(), checkpoint);
        let rewritten = payload.replace("1000", "1001");
        assert_ne!(payload, rewritten);
        put("events", rewritten.as_bytes());
        assert!(matches!(
            warm.read(path, uid, now),
            Err(JournalError::Progress)
        ));
        assert!(warm.checkpoint().is_err());
        put("events", payload.as_bytes());
        let mut corrupt = checkpoint;
        corrupt.chain = "wrong".into();
        assert!(
            Journal::at(path, "boot", uid, 0, Some(corrupt))
                .unwrap()
                .read(path, uid, now)
                .is_err()
        );
        // The reader can cross a segment boundary even when its last
        // cursor was in the middle of the previous segment.
        let encode = |first, last| {
            let mut bytes = Vec::new();
            for cursor in first..=last {
                serde_json::to_writer(
                    &mut bytes,
                    &Frame {
                        cursor,
                        ..frame.clone()
                    },
                )
                .unwrap();
                bytes.push(b'\n');
            }
            bytes
        };
        let publish = |name, first, last| {
            let bytes = encode(first, last);
            put(name, &bytes);
            put("progress", format!("{last} {}\n", bytes.len()).as_bytes());
        };
        publish("events", 1, SEGMENT);
        publish("alternate", SEGMENT + 1, 2 * SEGMENT);
        journal.read(path, uid, now).unwrap();
        assert_eq!(journal.checkpoint().unwrap().cursor, 2 * SEGMENT);
        let prior = journal.checkpoint().unwrap().clone();
        publish("events", 2 * SEGMENT + 1, 2 * SEGMENT + 1);
        journal.read(path, uid, now).unwrap();
        assert_eq!(journal.checkpoint().unwrap().cursor, 2 * SEGMENT + 1);
        assert!(matches!(
            warm.read(path, uid, now),
            Err(JournalError::Rotation)
        ));
        let mut recovery = Journal::at(path, "boot", uid, 0, Some(prior)).unwrap();
        let replay = recovery.read(path, uid, now).unwrap();
        assert_eq!(replay.checkpoint().unwrap().cursor, 2 * SEGMENT + 1);
        assert_eq!(replay.sessions().count(), 0);
        publish("events", 2 * SEGMENT + 1, 2 * SEGMENT + 2);
        recovery.read(path, uid, now).unwrap();
        assert_eq!(recovery.checkpoint().unwrap().cursor, 2 * SEGMENT + 2);
        put("ready", b"");
        assert!(matches!(
            journal.read(path, uid, now),
            Err(JournalError::Progress)
        ));
        assert!(journal.checkpoint().is_err());
        assert!(matches!(
            Journal::at(path, "boot", uid, 0, None),
            Err(JournalError::Progress)
        ));
        put("ready", b"NO\n");
        assert!(matches!(
            Journal::at(path, "boot", uid, 0, None),
            Err(JournalError::Progress)
        ));
        put("ready", b"OK\n");
        put("progress", b"1 0\n");
        assert!(matches!(
            journal.read(path, uid, now),
            Err(JournalError::Progress)
        ));
        assert!(journal.checkpoint().is_err());
        put("progress", format!("1 {}\n", payload.len()).as_bytes());
        fs::set_permissions(path.join("events"), fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            journal.read(path, uid, now),
            Err(JournalError::Origin)
        ));
        fs::rename(path.join("events"), path.join("old")).unwrap();
        put("events", payload.as_bytes());
        assert!(matches!(
            journal.read(path, uid, now),
            Err(JournalError::Rotation | JournalError::Origin)
        ));
    }
}
