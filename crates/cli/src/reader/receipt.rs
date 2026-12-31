//! A volatile completion record independent of delivery to reconciliation.
//! No identity, directory records or credentials are visible to the helper.
use crate::Result;
use evidence::directory::{Snapshot, Watermark};
use linux::files;
use std::{
    fs::File,
    os::unix::fs::{FileExt, MetadataExt},
    path::Path,
};

pub(crate) const VERIFIED: &str = "/run/router-policy-reader/verified";
const HEADER: &[u8; 4] = b"LRD1";
const SIZE: usize = HEADER.len() + 2 * 64;

fn open_receipt(path: &Path) -> Result<File> {
    use rustix::fs::{Mode, OFlags, open};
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
    file.try_lock().map_err(|_| files::Error::Authority)?;
    file.set_len(0).map_err(|_| files::Error::Unavailable)?;
    rustix::fs::fchmod(&file, Mode::from_raw_mode(0o640)).map_err(|_| files::Error::Unavailable)?;
    Ok(file)
}

struct Head {
    issuer: String,
    started_ms: u64,
    watermark: Watermark,
    receipt: String,
}

pub(super) struct Publisher {
    file: File,
    previous: Option<Head>,
}

impl Publisher {
    pub(super) fn open(path: &Path) -> Result<Self> {
        Ok(Self {
            file: open_receipt(path)?,
            previous: None,
        })
    }

    pub(super) fn advance(&mut self, snapshot: &Snapshot) -> Result<()> {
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
    fn pending_work_may_cross_only_continuously_identical_complete_reads() {
        let root = std::env::temp_dir().join(format!("directory-head-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("verified");
        let mut publisher = Publisher::open(&path).unwrap();
        let current =
            |snapshot: &Snapshot| matches(&std::fs::read(&path).unwrap(), &snapshot.receipt());
        let first = observation(1, "a");
        let later = observation(2, "a");
        assert!(!current(&first));
        publisher.advance(&first).unwrap();
        assert!(Publisher::open(&path).is_err());
        assert!(current(&first));
        assert!(!current(&later));
        publisher.advance(&later).unwrap();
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
        publisher.advance(&changed).unwrap();
        assert!(current(&changed) && !current(&later));
        let returned = observation(4, "a");
        publisher.advance(&returned).unwrap();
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
        std::fs::remove_dir(root).unwrap();
    }
}
