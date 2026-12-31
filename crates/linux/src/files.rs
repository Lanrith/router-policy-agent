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
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| Error::Unavailable)?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(|_| Error::Unavailable)?;
    if !meta.is_file()
        || owner
            .is_some_and(|uid| meta.uid() != uid || meta.nlink() != 1 || meta.mode() & 0o022 != 0)
        || (private && meta.mode() & 0o007 != 0)
    {
        return Err(Error::Authority);
    }
    if meta.len() > limit as u64 {
        return Err(Error::Capacity);
    }
    let mut data = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| Error::Unavailable)?;
    if data.len() > limit {
        return Err(Error::Capacity);
    }
    Ok(data)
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
