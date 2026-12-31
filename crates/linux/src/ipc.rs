//! One request and one reply per authenticated Unix stream. No descriptor
//! passing, dynamic operation names, shell commands or caller-supplied paths.
use policy::strict;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::timeout,
};

pub const DIRECTORY: &str = "/run/router-policy-reconcile/directory.sock";
pub const READER_PROGRESS: &str = "/run/router-policy-reconcile/reader-progress.sock";
pub const COLLECTION: &str = "/run/router-policy-reconcile/collection.sock";
pub const STATUS: &str = "/run/router-policy-reconcile/status.sock";
pub const CONTINUITY: &str = "/run/router-policy-collector/continuity.sock";
pub const WRITER: &str = "/run/router-policy-helper/writer.sock";
const MAGIC: &[u8; 4] = b"LRP1";
const MAX_PENDING_QUERIES: i32 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("ipc_peer")]
    Peer,
    #[error("ipc_frame")]
    Frame,
    #[error("ipc_timeout")]
    Timeout,
    #[error("ipc_transport")]
    Io,
    #[error("ipc_capacity")]
    Capacity,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub accepted: bool,
    pub sequence: u64,
}

pub fn authenticate(stream: &UnixStream, uid: u32) -> Result<(), Error> {
    let cred = stream.peer_cred().map_err(|_| Error::Peer)?;
    if cred.uid() != uid || cred.pid().is_none_or(|pid| pid <= 0) {
        return Err(Error::Peer);
    }
    Ok(())
}

pub fn bind(path: &str) -> Result<UnixListener, Error> {
    let path = Path::new(path);
    let parent = path
        .parent()
        .ok_or(Error::Peer)?
        .symlink_metadata()
        .map_err(|_| Error::Peer)?;
    let me = rustix::process::geteuid().as_raw();
    if !parent.is_dir() || parent.uid() != me || parent.mode() & 0o022 != 0 {
        return Err(Error::Peer);
    }
    if let Ok(existing) = path.symlink_metadata() {
        if !existing.file_type().is_socket() || existing.uid() != me {
            return Err(Error::Peer);
        }
        // Only the service that holds the runtime directory lock may bind.
        std::fs::remove_file(path).map_err(|_| Error::Io)?;
    }
    let listener = UnixListener::bind(path).map_err(|_| Error::Io)?;
    // Bound pending diagnostics separately from the reader, collector,
    // continuity and writer channels. A slow operator must not consume
    // the system's default listener queue or an evidence slot.
    if path == Path::new(STATUS) {
        rustix::net::listen(&listener, MAX_PENDING_QUERIES).map_err(|_| Error::Io)?;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|_| Error::Io)?;
    Ok(listener)
}

pub fn length(header: [u8; 8], limit: usize) -> Result<usize, Error> {
    if &header[..4] != MAGIC {
        return Err(Error::Frame);
    }
    let size = u32::from_be_bytes(header[4..].try_into().map_err(|_| Error::Frame)?) as usize;
    if size == 0 || size > limit {
        return Err(Error::Capacity);
    }
    Ok(size)
}

pub async fn receive<T: DeserializeOwned>(
    stream: &mut UnixStream,
    limit: usize,
    budget: Duration,
) -> Result<T, Error> {
    let data = timeout(budget, async {
        let mut header = [0; 8];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|_| Error::Io)?;
        let mut data = vec![0; length(header, limit)?];
        stream.read_exact(&mut data).await.map_err(|_| Error::Io)?;
        Ok::<_, Error>(data)
    })
    .await
    .map_err(|_| Error::Timeout)??;
    strict::decode(&data, limit).map_err(|_| Error::Frame)
}

pub async fn send<T: Serialize>(
    stream: &mut UnixStream,
    data: &T,
    limit: usize,
    budget: Duration,
) -> Result<(), Error> {
    let body = serde_json::to_vec(data).map_err(|_| Error::Frame)?;
    if body.len() > limit {
        return Err(Error::Capacity);
    }
    let size = u32::try_from(body.len()).map_err(|_| Error::Capacity)?;
    timeout(budget, async {
        stream.write_all(MAGIC).await?;
        stream.write_all(&size.to_be_bytes()).await?;
        stream.write_all(&body).await?;
        stream.shutdown().await
    })
    .await
    .map_err(|_| Error::Timeout)?
    .map_err(|_| Error::Io)
}

pub async fn request<T: Serialize, R: DeserializeOwned>(
    path: &str,
    server_uid: u32,
    data: &T,
    write_limit: usize,
    read_limit: usize,
    budget: Duration,
) -> Result<R, Error> {
    timeout(budget, async {
        let mut stream = UnixStream::connect(path).await.map_err(|_| Error::Io)?;
        authenticate(&stream, server_uid)?;
        send(&mut stream, data, write_limit, budget).await?;
        receive(&mut stream, read_limit, budget).await
    })
    .await
    .map_err(|_| Error::Timeout)?
}
