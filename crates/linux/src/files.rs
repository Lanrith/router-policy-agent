use rustix::fs::{Mode, OFlags, open};
use std::{fs::File, io::Read, os::unix::fs::MetadataExt, path::Path};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("file_unavailable")]
    Unavailable,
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

fn read_with(
    path: &Path,
    limit: usize,
    owner: Option<u32>,
    private: bool,
    mut opened: impl FnMut(&File),
) -> Result<Vec<u8>, Error> {
    // Owner samplers rename complete files. An fd opened immediately
    // before replacement can have zero links by the first fstat. Never
    // use that stale observation or treat it as a forged hard link.
    for _ in 0..3 {
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| Error::Unavailable)?;
        let file = File::from(fd);
        opened(&file);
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
        let mut data = Vec::new();
        (&file)
            .take(limit as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|_| Error::Unavailable)?;
        if data.len() > limit {
            return Err(Error::Capacity);
        }
        if owner.is_some() {
            let after = file.metadata().map_err(|_| Error::Unavailable)?;
            if after.nlink() == 0 {
                continue;
            }
            if after.nlink() != 1
                || after.mode() != meta.mode()
                || after.uid() != meta.uid()
                || after.gid() != meta.gid()
            {
                return Err(Error::Authority);
            }
        }
        return Ok(data);
    }
    Err(Error::Unavailable)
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
        let bytes = read_with(&path, 3, uid, false, |_| {
            opens += 1;
            if opens == 1 {
                replace()
            }
        })
        .unwrap();
        assert_eq!(bytes, b"new");
        assert_eq!(opens, 2);
        let mut attempts = 0;
        assert_eq!(
            read_with(&path, 3, uid, false, |_| {
                attempts += 1;
                replace();
            }),
            Err(Error::Unavailable)
        );
        assert_eq!(attempts, 3);
        fs::hard_link(&path, &temp).unwrap();
        assert_eq!(read(&path, 3, uid, false), Err(Error::Authority));
        fs::remove_file(temp).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
