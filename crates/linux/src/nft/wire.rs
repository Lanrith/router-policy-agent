//! A small subset of the Linux nfnetlink ABI. Native endian headers,
//! network endian numeric nf_tables attributes, four-byte alignment.
//! No user-provided message types, attributes or nesting are accepted.
use super::{Error, Result};
use rustix::{
    fd::OwnedFd,
    net::{
        AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, bind,
        netlink::{NETFILTER, SocketAddrNetlink},
        recvfrom, sendto, socket_with,
        sockopt::{Timeout, set_socket_recv_buffer_size, set_socket_timeout},
    },
};
use std::time::{Duration, Instant};

const REQUEST: u16 = 1;
const ACK: u16 = 4;
const DUMP_INTR: u16 = 16;
const DUMP: u16 = 0x300;
const CREATE: u16 = 0x400;
const NFT: u16 = 10;
const ERROR: u16 = 2;
const DONE: u16 = 3;
const BEGIN: u16 = 16;
const END: u16 = 17;
const NESTED: u16 = 1 << 15;
const MAX_REPLY: usize = 16 * 1024 * 1024;
const MAX_BATCH: usize = 96 * 1024;

#[derive(Clone, Copy, Debug)]
#[repr(u16)]
pub(super) enum Read {
    Tables = 1,
    Chains = 4,
    Rules = 7,
    Sets = 10,
    Elements = 13,
    Generation = 16,
}

#[derive(Debug)]
pub(super) struct Answer {
    pub family: u8,
    pub body: Vec<u8>,
}

#[derive(Default)]
pub(super) struct Attributes(Vec<u8>);

impl Attributes {
    pub fn add(&mut self, kind: u16, bytes: &[u8]) -> Result<()> {
        let length = u16::try_from(bytes.len() + 4).map_err(|_| Error::Capacity)?;
        self.0.extend(length.to_ne_bytes());
        self.0.extend(kind.to_ne_bytes());
        self.0.extend(bytes);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        Ok(())
    }
    pub fn nested(&mut self, kind: u16, data: Self) -> Result<()> {
        self.add(kind | NESTED, &data.0)
    }
    pub fn string(&mut self, kind: u16, name: &str) -> Result<()> {
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        self.add(kind, &bytes)
    }
}

fn bytes<const N: usize>(part: &[u8], offset: usize) -> Result<[u8; N]> {
    part.get(offset..offset + N)
        .and_then(|v| v.try_into().ok())
        .ok_or(Error::Kernel)
}
fn word(data: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_ne_bytes(bytes(data, offset)?))
}
fn integer(data: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_ne_bytes(bytes(data, offset)?))
}

// Small element attributes are inspected several times on readback.
// Scan slices directly, including the suffix after a match so duplicate
// attributes and malformed padding cannot be hidden by an early return.
fn field<'a>(input: &mut &'a [u8]) -> Result<(u16, &'a [u8])> {
    let end = word(input, 0)? as usize;
    let kind = word(input, 2)? & 0x3fff;
    let data = input.get(4..end).ok_or(Error::Kernel)?;
    *input = input.get(end.next_multiple_of(4)..).ok_or(Error::Kernel)?;
    Ok((kind, data))
}

pub(super) fn fields(mut input: &[u8]) -> Result<Vec<(u16, &[u8])>> {
    let mut result = Vec::new();
    while !input.is_empty() {
        result.push(field(&mut input)?);
    }
    Ok(result)
}

pub(super) fn optional(mut input: &[u8], key: u16) -> Result<Option<&[u8]>> {
    let mut found = None;
    while !input.is_empty() {
        let (kind, part) = field(&mut input)?;
        if kind == key && found.replace(part).is_some() {
            return Err(Error::Kernel);
        }
    }
    Ok(found)
}

pub(super) fn get(input: &[u8], key: u16) -> Result<&[u8]> {
    optional(input, key)?.ok_or(Error::Kernel)
}

pub(super) fn be32(input: &[u8], key: u16) -> Result<u32> {
    Ok(u32::from_be_bytes(
        get(input, key)?.try_into().map_err(|_| Error::Kernel)?,
    ))
}

pub(super) fn string(input: &[u8], key: u16) -> Result<&str> {
    let text = std::ffi::CStr::from_bytes_with_nul(get(input, key)?).map_err(|_| Error::Kernel)?;
    text.to_str().map_err(|_| Error::Kernel)
}

fn message(kind: u16, flags: u16, sequence: u32, family: u8, attrs: Attributes) -> Result<Vec<u8>> {
    let mut msg = Vec::new();
    let length = u32::try_from(20 + attrs.0.len()).map_err(|_| Error::Capacity)?;
    msg.extend(length.to_ne_bytes());
    msg.extend(kind.to_ne_bytes());
    msg.extend((flags | REQUEST).to_ne_bytes());
    msg.extend(sequence.to_ne_bytes());
    msg.extend(0_u32.to_ne_bytes());
    msg.extend([family, 0]);
    msg.extend(if kind == BEGIN || kind == END { NFT } else { 0 }.to_be_bytes());
    msg.extend(attrs.0);
    Ok(msg)
}

struct Channel {
    fd: OwnedFd,
    by: Instant,
}

impl Channel {
    fn send(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_BATCH {
            return Err(Error::Capacity);
        }
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            Some(NETFILTER),
        )
        .map_err(|_| Error::Kernel)?;
        let kernel = SocketAddrNetlink::new(0, 0);
        bind(&fd, &kernel).map_err(|_| Error::Kernel)?;
        set_socket_recv_buffer_size(&fd, 512 * 1024).map_err(|_| Error::Kernel)?;
        for which in [Timeout::Recv, Timeout::Send] {
            set_socket_timeout(&fd, which, Some(Duration::from_millis(100)))
                .map_err(|_| Error::Kernel)?;
        }
        let by = Instant::now() + Duration::from_millis(450);
        if sendto(&fd, data, SendFlags::empty(), &kernel).map_err(|_| Error::Kernel)? != data.len()
        {
            return Err(Error::Kernel);
        }
        Ok(Self { fd, by })
    }

    fn receive(&self, buf: &mut [u8]) -> Result<usize> {
        if Instant::now() >= self.by {
            return Err(Error::KernelTimeout);
        }
        let (copied, len, addr) =
            recvfrom(&self.fd, buf, RecvFlags::TRUNC).map_err(|_| Error::Kernel)?;
        let peer =
            SocketAddrNetlink::try_from(addr.ok_or(Error::Kernel)?).map_err(|_| Error::Kernel)?;
        if peer.pid() != 0 || peer.groups() != 0 || copied != len || len == 0 {
            return Err(Error::Kernel);
        }
        Ok(len)
    }
}

struct Frame<'a> {
    kind: u16,
    sequence: u32,
    body: &'a [u8],
}

fn frames(mut input: &[u8]) -> Result<Vec<Frame<'_>>> {
    let mut result = Vec::new();
    while !input.is_empty() {
        let end = integer(input, 0)? as usize;
        let kind = word(input, 4)?;
        let flags = word(input, 6)?;
        let sequence = integer(input, 8)?;
        let body = input.get(16..end).ok_or(Error::Kernel)?;
        if flags & DUMP_INTR != 0 {
            return Err(Error::Generation);
        }
        if (kind == ERROR || kind == DONE) && !body.is_empty() {
            let code = i32::from_ne_bytes(bytes(body, 0)?);
            if code != 0 {
                return Err(if code == -rustix::io::Errno::RESTART.raw_os_error() {
                    Error::Generation
                } else {
                    Error::Kernel
                });
            }
        }
        if kind == ERROR && body.len() < 20 {
            return Err(Error::Kernel);
        }
        result.push(Frame {
            kind,
            sequence,
            body,
        });
        input = input.get(end.next_multiple_of(4)..).ok_or(Error::Kernel)?;
    }
    Ok(result)
}

pub(super) fn read(kind: Read, family: u8, query: Attributes) -> Result<Vec<Answer>> {
    let request = (NFT << 8) + kind as u16;
    let dump = !matches!(kind, Read::Generation);
    let channel = Channel::send(&message(
        request,
        if dump { DUMP } else { 0 },
        1,
        family,
        query,
    )?)?;
    let mut buf = vec![0; 128 * 1024];
    let mut total = 0;
    let mut result = Vec::new();
    loop {
        let size = channel.receive(&mut buf)?;
        total += size;
        if total > MAX_REPLY {
            return Err(Error::Capacity);
        }
        for frame in frames(&buf[..size])? {
            if frame.sequence != 1 {
                return Err(Error::Kernel);
            }
            if dump && frame.kind == DONE {
                return Ok(result);
            }
            if frame.kind != request - 1 || frame.body.len() < 4 {
                return Err(Error::Kernel);
            }
            result.push(Answer {
                family: frame.body[0],
                body: frame.body[4..].to_owned(),
            });
            if !dump {
                return Ok(result);
            }
        }
    }
}

/// Batch generation is enforced by the kernel. The only modifying
/// operations are NFT_MSG_NEWSETELEM and NFT_MSG_DELSETELEM.
pub(super) struct Batch {
    bytes: Vec<u8>,
    sequence: u32,
}

impl Batch {
    pub fn new(generation: u32) -> Result<Self> {
        if generation == 0 {
            return Err(Error::Generation);
        }
        let mut attr = Attributes::default();
        attr.add(1, &generation.to_be_bytes())?;
        Ok(Self {
            bytes: message(BEGIN, 0, 1, 0, attr)?,
            sequence: 1,
        })
    }

    pub fn elements(&mut self, family: u8, insert: bool, attrs: Attributes) -> Result<()> {
        self.sequence += 1;
        let (kind, flags) = if insert {
            (12, CREATE | ACK)
        } else {
            (14, ACK)
        };
        self.bytes.extend(message(
            (NFT << 8) + kind,
            flags,
            self.sequence,
            family,
            attrs,
        )?);
        if self.bytes.len() > MAX_BATCH || self.sequence > 256 {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    pub fn commit(mut self) -> Result<()> {
        if self.sequence == 1 {
            return Err(Error::Authority);
        }
        self.bytes.extend(message(
            END,
            0,
            self.sequence + 1,
            0,
            Attributes::default(),
        )?);
        let channel = Channel::send(&self.bytes)?;
        let mut next = 2;
        let mut buf = vec![0; 128 * 1024];
        while next <= self.sequence {
            let size = channel.receive(&mut buf)?;
            for frame in frames(&buf[..size])? {
                if frame.kind != ERROR || frame.sequence != next {
                    return Err(Error::Kernel);
                }
                next += 1;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_attributes_headers_and_acks_are_never_success() {
        for size in 1..16 {
            assert!(frames(&vec![0; size]).is_err());
        }
        for length in [0, 1, 3, 5, 255] {
            assert!(fields(&[length, 0, 1, 0]).is_err());
        }
        let mut attrs = Attributes::default();
        attrs.add(1, &[3]).unwrap();
        attrs.add(1, &[4]).unwrap();
        assert!(get(&attrs.0, 1).is_err());
        let ack = message(ERROR, 0, 1, 0, Attributes::default()).unwrap();
        assert!(frames(&ack).is_err());
        assert!(Batch::new(0).is_err());
    }
}
