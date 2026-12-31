//! A volatile completion record independent of delivery to reconciliation.
//! No identity, directory records or credentials are visible to the helper.
use crate::Result;
use evidence::directory::{Snapshot, Watermark};
use linux::{clock, files, writer};
use rustix::fs::{Mode, OFlags, open};
use std::{
    fs::{File, TryLockError},
    os::unix::fs::{FileExt, MetadataExt},
    path::Path,
    time::Duration,
};

pub(crate) const VERIFIED: &str = "/run/router-policy-reader/verified";
const HEADER: &[u8; 4] = b"LRD1";
const SIZE: usize = HEADER.len() + 2 * 64;

fn open_receipt(path: &Path, exclusive: bool) -> Result<File> {
    let fd = open(
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o640),
    )
    .map_err(|_| files::Error::Unavailable)?;
    let file = File::from(fd);
    let info = file.metadata().map_err(|_| files::Error::Unavailable)?;
    if !info.is_file()
        || info.nlink() != 1
        || info.uid() != rustix::process::geteuid().as_raw()
        || info.gid() != rustix::process::getegid().as_raw()
        || info.mode() & 0o027 != 0
    {
        return Err(files::Error::Authority.into());
    }
    if exclusive {
        file.try_lock().map_err(|_| files::Error::Authority)?;
    }
    file.set_len(0).map_err(|_| files::Error::Unavailable)?;
    rustix::fs::fchmod(&file, Mode::from_raw_mode(0o640)).map_err(|_| files::Error::Unavailable)?;
    Ok(file)
}

fn lock_target(path: &Path, reader: u32, directory: bool) -> Result<File> {
    let kind = if directory {
        OFlags::DIRECTORY
    } else {
        OFlags::empty()
    };
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | kind,
        Mode::empty(),
    )
    .map_err(|_| files::Error::Unavailable)?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(|_| files::Error::Unavailable)?;
    if meta.uid() != reader
        || meta.mode() & 0o027 != 0
        || (!directory && (!meta.is_file() || meta.nlink() != 1))
    {
        return Err(files::Error::Authority.into());
    }
    Ok(file)
}

fn shared(file: &File) -> std::result::Result<(), writer::Error> {
    file.try_lock_shared().map_err(|error| match error {
        TryLockError::WouldBlock => writer::Error::Superseded,
        TryLockError::Error(_) => writer::Error::Authority,
    })
}

/// Admit an activation only while no receipt change is pending. Hold the
/// directory fd across the final proof, the Netlink swap and its postcheck.
/// No lock spans a directory query, staging, the full readback or IPC reply.
pub(crate) fn activation(path: &Path, reader: u32) -> std::result::Result<File, writer::Error> {
    let parent = path.parent().ok_or(writer::Error::Authority)?;
    let active = lock_target(parent, reader, true).map_err(|_| writer::Error::Authority)?;
    shared(&active)?;
    let intent = lock_target(path, reader, false).map_err(|_| writer::Error::Authority)?;
    shared(&intent)?;
    Ok(active)
}

// All waiting shares a single absolute limit. Neither scheduling delays
// nor contention on the first lock can restart the budget on the second.
pub(super) fn cutoff(completed: u64, read_limit: u64, withdrawal_ms: u64) -> u64 {
    completed
        .saturating_add(100.min(withdrawal_ms / 8))
        .min(read_limit)
}

fn acquire(file: &File, until: u64, mut now: impl FnMut() -> u64) -> bool {
    loop {
        match file.try_lock() {
            Ok(()) => return true,
            Err(TryLockError::WouldBlock) if now() < until => {
                std::thread::sleep(Duration::from_micros(100));
            }
            Err(_) => return false,
        }
    }
}

struct Head {
    issuer: String,
    started_ms: u64,
    watermark: Watermark,
    receipt: String,
}

pub(super) struct Publisher {
    _publisher: File,
    active: File,
    file: File,
    previous: Option<Head>,
}

impl Publisher {
    pub(super) fn open(path: &Path) -> Result<Self> {
        let parent = path.parent().ok_or(files::Error::Authority)?;
        let uid = rustix::process::geteuid().as_raw();
        Ok(Self {
            _publisher: open_receipt(&parent.join("publisher"), true)?,
            active: lock_target(parent, uid, true)?,
            file: open_receipt(path, false)?,
            previous: None,
        })
    }

    pub(super) fn advance(&mut self, snapshot: &Snapshot, until: u64) -> Result<()> {
        // Close admission first. Allow one already-admitted swap to
        // finish on its original, pre-armed guard. If the helper stalls
        // or the gate cannot be taken, publish the new receipt anyway.
        // Its postcheck and the kernel window still fence the prior read.
        // An arriving helper can still hold its brief shared intent
        // check. Retry that race as well. Once the reader owns intent,
        // no other helper can start a swap while this one drains.
        if acquire(&self.file, until, clock::boot_ms) {
            acquire(&self.active, until, clock::boot_ms);
        }
        let result = self.write(snapshot);
        self.active
            .unlock()
            .map_err(|_| files::Error::Unavailable)?;
        self.file.unlock().map_err(|_| files::Error::Unavailable)?;
        result
    }

    fn write(&mut self, snapshot: &Snapshot) -> Result<()> {
        let head = Head {
            issuer: snapshot.issuer().to_owned(),
            started_ms: snapshot.started_ms(),
            watermark: snapshot.watermark().clone(),
            receipt: snapshot.receipt(),
        };
        // Allow a pending renewal to finish across an unchanged read.
        // Never lend it the later observation time. Even if membership
        // returns to its old value, the intervening removal breaks the chain.
        let previous = self.previous.take().filter(|old| {
            head.issuer == old.issuer
                && head.started_ms > old.started_ms
                && head.watermark.follows(&old.watermark)
                && head.watermark.content == old.watermark.content
        });
        let mut record = Vec::with_capacity(SIZE);
        record.extend_from_slice(HEADER);
        record.extend_from_slice(head.receipt.as_bytes());
        record.extend_from_slice(previous.as_ref().unwrap_or(&head).receipt.as_bytes());
        if previous.is_none() {
            // Invalidate first. A full filesystem or partial write must
            // not leave a superseded observation accessible.
            self.file
                .set_len(0)
                .map_err(|_| files::Error::Unavailable)?;
        }
        self.file
            .write_all_at(&record, 0)
            .map_err(|_| files::Error::Unavailable)?;
        self.previous = Some(head);
        Ok(())
    }
}

fn matches(bytes: &[u8], receipt: &str) -> bool {
    bytes.len() == SIZE
        && bytes.starts_with(HEADER)
        && bytes[HEADER.len()..]
            .iter()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        && bytes[HEADER.len()..]
            .as_chunks::<64>()
            .0
            .iter()
            .any(|value| value == receipt.as_bytes())
}

pub(crate) fn current(reader: u32, receipt: &str) -> Result<bool> {
    let bytes = files::read(Path::new(VERIFIED), SIZE, Some(reader), true)?;
    Ok(matches(&bytes, receipt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use evidence::directory::{Document, Membership, Records};

    fn observation(started: u64, domain: &str) -> Snapshot {
        Snapshot::complete(
            "issuer".into(),
            started,
            domain.into(),
            None,
            Records {
                devices: vec![],
                groups: vec![],
            },
        )
        .unwrap()
    }

    #[test]
    fn t05_receipt_obeys_both_absolute_limits_while_an_admitted_swap_drains() {
        assert_eq!(cutoff(1_000, 9_000, 2_000), 1_100);
        assert_eq!(cutoff(1_000, 9_000, 400), 1_050);
        assert_eq!(cutoff(1_000, 1_003, 2_000), 1_003);
        assert_eq!(cutoff(1_000, 999, 2_000), 999);

        // Use separate open descriptions just like the two processes.
        // Advance the monotonic clock deterministically through contention
        // on the admission lock and the swap, including a 25 ms stall.
        use std::os::unix::fs::DirBuilderExt;
        let root = std::env::temp_dir().join(format!("directory-gate-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let path = root.join("verified");
        let publisher = Publisher::open(&path).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let active = activation(&path, uid).unwrap();
        let intent = lock_target(&path, uid, false).unwrap();
        shared(&intent).unwrap();
        let limit = cutoff(1_000, 9_000, 2_000);
        assert!(acquire(&publisher.file, limit, || {
            intent.unlock().unwrap();
            1_006
        }));
        assert!(matches!(
            activation(&path, uid),
            Err(writer::Error::Superseded)
        ));
        assert!(acquire(&publisher.active, limit, || {
            active.unlock().unwrap();
            1_031
        }));
        publisher.active.unlock().unwrap();
        publisher.file.unlock().unwrap();

        let suspended = activation(&path, uid).unwrap();
        assert!(!acquire(&publisher.active, limit, || limit));
        drop(suspended);
        drop(publisher);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(root.join("publisher")).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn pending_work_may_cross_only_continuously_identical_complete_reads() {
        let root = std::env::temp_dir().join(format!("directory-head-{}", std::process::id()));
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let path = root.join("verified");
        let mut publisher = Publisher::open(&path).unwrap();
        let current =
            |snapshot: &Snapshot| matches(&std::fs::read(&path).unwrap(), &snapshot.receipt());
        let first = observation(1, "a");
        let later = observation(2, "a");
        assert!(!current(&first));
        publisher.advance(&first, 0).unwrap();
        assert!(Publisher::open(&path).is_err());
        assert!(current(&first));
        assert!(!current(&later));
        publisher.advance(&later, 0).unwrap();
        assert!(current(&first) && current(&later));
        let records = Records {
            devices: vec![],
            groups: vec![Membership {
                id: "other".into(),
                members: Default::default(),
                document: Document::Absent,
            }],
        };
        let changed = Snapshot::complete("issuer".into(), 3, "a".into(), None, records).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        publisher.file.try_lock().unwrap();
        assert!(matches!(
            activation(&path, uid),
            Err(writer::Error::Superseded)
        ));
        publisher.file.unlock().unwrap();
        let suspended = activation(&path, uid).unwrap();
        // A frozen helper cannot prevent supersession.
        publisher.advance(&changed, clock::boot_ms() + 3).unwrap();
        drop(suspended);
        assert!(activation(&path, uid).is_ok());
        assert!(current(&changed) && !current(&later));
        let returned = observation(4, "a");
        publisher.advance(&returned, 0).unwrap();
        assert!(!current(&changed) && !current(&first) && !current(&later));
        assert!(current(&returned));
        publisher
            .file
            .write_all_at(b"Z", (SIZE - 1) as u64)
            .unwrap();
        assert!(!current(&returned));
        publisher.file.set_len((SIZE - 1) as u64).unwrap();
        assert!(!current(&returned));
        drop(publisher);
        assert!(Publisher::open(&path).is_ok());
        assert!(!current(&returned));
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(root.join("publisher")).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
