use rustix::fs::{Mode, OFlags, open};
use std::{fs::File, io::Read, os::unix::fs::MetadataExt, path::Path};

const MAX_OPENS: usize = 8;
const MAX_READS: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("file_unavailable")]
    Unavailable,
    #[error("file_replaced")]
    Replaced,
    #[error("file_authority")]
    Authority,
    #[error("file_capacity")]
    Capacity,
}

/// Open a fixed, locally configured file without following a last-component
/// symlink or blocking on a special file. All parent directories are owner
/// managed. Service-specific files must not be readable by other users.
pub fn read(
    path: &Path,
    limit: usize,
    owner: Option<u32>,
    private: bool,
) -> Result<Vec<u8>, Error> {
    read_with(path, limit, owner, private, |_| {})
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Opened,
    Read,
}

fn read_with(
    path: &Path,
    limit: usize,
    owner: Option<u32>,
    private: bool,
    mut step: impl FnMut(Step),
) -> Result<Vec<u8>, Error> {
    // Owner samplers rename complete files. An fd opened immediately
    // before replacement can have zero links by the first fstat. Never
    // use that stale observation or treat it as a forged hard link.
    // A preempted rename can leave the same unlinked inode
    // visible for several consecutive opens. Give the producer a turn
    // before reopening. Bound both lookup work and full reads independently.
    let mut reads = 0;
    for attempt in 0..MAX_OPENS {
        if attempt == 3 {
            // One bounded backoff for a rename that outlasted several
            // yields. The owner sample and publication anchor never move.
            std::thread::sleep(std::time::Duration::from_micros(100));
        } else if attempt > 0 {
            std::thread::yield_now();
        }
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| Error::Unavailable)?;
        let file = File::from(fd);
        step(Step::Opened);
        let meta = file.metadata().map_err(|_| Error::Unavailable)?;
        if owner.is_some() && meta.nlink() == 0 {
            continue;
        }
        if !meta.is_file()
            || owner.is_some_and(|uid| {
                meta.uid() != uid || meta.nlink() != 1 || meta.mode() & 0o022 != 0
            })
            || (private && meta.mode() & 0o007 != 0)
        {
            return Err(Error::Authority);
        }
        if meta.len() > limit as u64 {
            return Err(Error::Capacity);
        }
        reads += 1;
        // One spare byte permits an EOF check without growing the buffer.
        let mut data = Vec::new();
        data.try_reserve_exact((meta.len() as usize).saturating_add(1))
            .map_err(|_| Error::Capacity)?;
        (&file)
            .take((limit as u64).saturating_add(1))
            .read_to_end(&mut data)
            .map_err(|_| Error::Unavailable)?;
        if data.len() > limit {
            return Err(Error::Capacity);
        }
        if owner.is_some() {
            step(Step::Read);
            let after = file.metadata().map_err(|_| Error::Unavailable)?;
            if after.nlink() > 1
                || after.mode() != meta.mode()
                || after.uid() != meta.uid()
                || after.gid() != meta.gid()
            {
                return Err(Error::Authority);
            }
            if after.len() != data.len() as u64
                || after.len() != meta.len()
                || after.mtime() != meta.mtime()
                || after.mtime_nsec() != meta.mtime_nsec()
            {
                return Err(Error::Replaced);
            }
            // A concurrent rename can advance ctime while fstat still
            // reports one link. Discard this descriptor and authenticate
            // the path again even when the bytes looked stable.
            if after.nlink() == 0
                || after.ctime() != meta.ctime()
                || after.ctime_nsec() != meta.ctime_nsec()
            {
                if reads == MAX_READS {
                    break;
                }
                continue;
            }
        }
        return Ok(data);
    }
    Err(Error::Replaced)
}

pub fn root(path: &str, limit: usize) -> Result<Vec<u8>, Error> {
    read(Path::new(path), limit, Some(0), false)
}

pub fn account(name: &str) -> Result<u32, Error> {
    if name == "root" {
        return Ok(0);
    }
    // These are static sysusers accounts, never resolved through NSS or LDAP.
    let data = root("/etc/passwd", 1024 * 1024)?;
    let text = std::str::from_utf8(&data).map_err(|_| Error::Authority)?;
    let mut matches = text.lines().filter_map(|line| {
        let mut parts = line.split(':');
        (parts.next()? == name).then_some(parts.nth(1)?.parse::<u32>().ok()?)
    });
    let uid = matches.next().ok_or(Error::Authority)?;
    if matches.next().is_some() || uid == 0 {
        return Err(Error::Authority);
    }
    Ok(uid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn replaced_observations_reopen_the_path_with_all_checks_and_a_bound() {
        let dir = std::env::temp_dir().join(format!("policy-files-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("evidence");
        let temp = dir.join("next");
        let uid = Some(rustix::process::geteuid().as_raw());
        let replace = || {
            fs::write(&temp, b"new").unwrap();
            fs::rename(&temp, &path).unwrap();
        };
        fs::write(&path, b"old").unwrap();
        let mut opens = 0;
        let bytes = read_with(&path, 3, uid, false, |step| {
            if step != Step::Opened {
                return;
            }
            opens += 1;
            if opens <= 3 {
                replace()
            }
        })
        .unwrap();
        assert_eq!(bytes, b"new");
        assert_eq!(opens, 4);
        let mut attempts = 0;
        assert_eq!(
            read_with(&path, 3, uid, false, |step| {
                if step != Step::Opened {
                    return;
                }
                attempts += 1;
                replace();
            }),
            Err(Error::Replaced)
        );
        assert_eq!(attempts, MAX_OPENS);

        let mut full_reads = 0;
        assert_eq!(
            read_with(&path, 3, uid, false, |step| {
                if step == Step::Read {
                    full_reads += 1;
                    replace();
                }
            }),
            Err(Error::Replaced)
        );
        assert_eq!(full_reads, MAX_READS);

        // A partial rewrite of the current inode must never be confused
        // with a complete publication, even if the old bytes parsed.
        assert_eq!(
            read_with(&path, 3, uid, false, |step| {
                if step == Step::Read {
                    fs::write(&path, b"").unwrap();
                }
            }),
            Err(Error::Replaced)
        );
        replace();
        fs::hard_link(&path, &temp).unwrap();
        assert_eq!(read(&path, 3, uid, false), Err(Error::Authority));
        fs::remove_file(&temp).unwrap();

        let mut attempts = 0;
        assert_eq!(
            read_with(&path, 3, uid, false, |step| {
                if step != Step::Opened {
                    return;
                }
                attempts += 1;
                if attempts == 1 {
                    replace();
                    fs::hard_link(&path, &temp).unwrap();
                }
            }),
            Err(Error::Authority)
        );
        assert_eq!(attempts, 2);
        fs::remove_file(temp).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
