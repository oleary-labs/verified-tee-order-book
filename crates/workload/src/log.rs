//! Canonical workload log.
//!
//! Layout (all integers little-endian, borsh encoding):
//!
//! ```text
//! Header | entry_count: u64 | Entry * entry_count | sha256(all preceding bytes): [u8; 32]
//! ```
//!
//! Every byte of the entry region is meaningful (fixed-width integers, enum
//! tags, no padding or length prefixes), so any bit flip there changes a
//! decoded value or fails decoding at a known entry.

use std::fmt;
use std::io::{self, BufReader, Read, Write};

use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest, Sha256};

use crate::model::{Entry, Fault, Op};
use crate::{GENERATOR_VERSION, Header, LOG_FORMAT_VERSION, LOG_MAGIC, Workload};

pub type Hash32 = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogDigests {
    /// Hash of the encoded header: identifies the workload config and genesis.
    pub header: Hash32,
    /// Hash of everything before the trailer: identifies the whole log.
    pub log: Hash32,
}

pub fn sha256(bytes: &[u8]) -> Hash32 {
    Sha256::digest(bytes).into()
}

pub fn hex(h: &Hash32) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn write_log<W: Write>(w: W, workload: &Workload) -> io::Result<LogDigests> {
    let mut w = HashingWriter {
        inner: w,
        hasher: Sha256::new(),
    };
    let header_bytes = borsh::to_vec(&workload.header)?;
    w.write_all(&header_bytes)?;
    (workload.entries.len() as u64).serialize(&mut w)?;
    for e in &workload.entries {
        e.serialize(&mut w)?;
    }
    let log: Hash32 = w.hasher.finalize().into();
    w.inner.write_all(&log)?;
    w.inner.flush()?;
    Ok(LogDigests {
        header: sha256(&header_bytes),
        log,
    })
}

pub fn encode_log(workload: &Workload) -> (Vec<u8>, LogDigests) {
    let mut out = Vec::new();
    let digests = write_log(&mut out, workload).expect("writing to a Vec cannot fail");
    (out, digests)
}

/// Reads a whole log and verifies its trailer.
pub fn decode_log(bytes: &[u8]) -> Result<Workload, LogError> {
    let mut reader = LogReader::open(bytes)?;
    let mut entries = Vec::with_capacity(reader.entry_count().min(1 << 24) as usize);
    while let Some(item) = reader.next_entry() {
        entries.push(
            item.map_err(|e| LogError {
                offset: e.offset,
                msg: e.to_string(),
            })?
            .entry,
        );
    }
    let header = reader.header().clone();
    reader.finish()?;
    Ok(Workload { header, entries })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogError {
    pub offset: u64,
    pub msg: String,
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "workload log at byte {}: {}", self.offset, self.msg)
    }
}

impl std::error::Error for LogError {}

/// A failure decoding one entry. `t_ns` is the arrival time if the entry's
/// delta was readable, so callers can place the failure at a block height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryError {
    pub index: u64,
    pub offset: u64,
    pub t_ns: Option<u64>,
    pub msg: String,
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "entry {} at byte {}: {}", self.index, self.offset, self.msg)
    }
}

impl std::error::Error for EntryError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimedEntry {
    pub index: u64,
    /// Byte offset of the entry within the log.
    pub offset: u64,
    /// Absolute arrival time since the start of the workload.
    pub t_ns: u64,
    pub entry: Entry,
}

/// Streaming reader. Entries are yielded one at a time; the trailer is
/// checked by `finish`, after the last entry.
pub struct LogReader<R: Read> {
    r: HashingReader<BufReader<R>>,
    header: Header,
    header_digest: Hash32,
    count: u64,
    next_index: u64,
    t_ns: u64,
    failed: bool,
}

impl<R: Read> LogReader<R> {
    pub fn open(r: R) -> Result<Self, LogError> {
        let mut r = HashingReader {
            inner: BufReader::new(r),
            hasher: Sha256::new(),
            pos: 0,
        };
        let header = Header::deserialize_reader(&mut r).map_err(|e| LogError {
            offset: r.pos,
            msg: format!("header: {e}"),
        })?;
        if header.magic != LOG_MAGIC {
            return Err(LogError {
                offset: 0,
                msg: "not a workload log (bad magic)".into(),
            });
        }
        if header.format_version != LOG_FORMAT_VERSION {
            return Err(LogError {
                offset: 8,
                msg: format!(
                    "format version {} (this build reads {LOG_FORMAT_VERSION})",
                    header.format_version
                ),
            });
        }
        // Borsh decoding is canonical, so re-encoding reproduces the bytes we read.
        let header_digest = sha256(&borsh::to_vec(&header).expect("encodable"));
        let count = u64::deserialize_reader(&mut r).map_err(|e| LogError {
            offset: r.pos,
            msg: format!("entry count: {e}"),
        })?;
        Ok(LogReader {
            r,
            header,
            header_digest,
            count,
            next_index: 0,
            t_ns: 0,
            failed: false,
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn header_digest(&self) -> Hash32 {
        self.header_digest
    }

    pub fn entry_count(&self) -> u64 {
        self.count
    }

    /// Generator version mismatch is not an error for reading, but results
    /// are only comparable between logs with the same version.
    pub fn same_generator(&self) -> bool {
        self.header.generator_version == GENERATOR_VERSION
    }

    pub fn next_entry(&mut self) -> Option<Result<TimedEntry, EntryError>> {
        if self.failed || self.next_index >= self.count {
            return None;
        }
        let index = self.next_index;
        let offset = self.r.pos;
        let fail = |this: &mut Self, t_ns, msg: String| {
            this.failed = true;
            Some(Err(EntryError {
                index,
                offset,
                t_ns,
                msg,
            }))
        };
        let delta_ns = match u64::deserialize_reader(&mut self.r) {
            Ok(d) => d,
            Err(e) => return fail(self, None, format!("delta: {e}")),
        };
        let Some(t_ns) = self.t_ns.checked_add(delta_ns) else {
            return fail(self, Some(u64::MAX), "arrival time overflows u64".into());
        };
        let body = (|| -> io::Result<(u32, Op, Fault)> {
            Ok((
                u32::deserialize_reader(&mut self.r)?,
                Op::deserialize_reader(&mut self.r)?,
                Fault::deserialize_reader(&mut self.r)?,
            ))
        })();
        match body {
            Ok((account, op, fault)) => {
                self.t_ns = t_ns;
                self.next_index += 1;
                Some(Ok(TimedEntry {
                    index,
                    offset,
                    t_ns,
                    entry: Entry {
                        delta_ns,
                        account,
                        op,
                        fault,
                    },
                }))
            }
            Err(e) => fail(self, Some(t_ns), e.to_string()),
        }
    }

    /// Verifies the trailer. Call after the last entry has been read.
    pub fn finish(mut self) -> Result<LogDigests, LogError> {
        if self.failed || self.next_index != self.count {
            return Err(LogError {
                offset: self.r.pos,
                msg: "finish called before all entries were read".into(),
            });
        }
        let computed: Hash32 = self.r.hasher.clone().finalize().into();
        let mut trailer = [0u8; 32];
        self.r.inner.read_exact(&mut trailer).map_err(|e| LogError {
            offset: self.r.pos,
            msg: format!("trailer: {e}"),
        })?;
        if trailer != computed {
            return Err(LogError {
                offset: self.r.pos,
                msg: "checksum mismatch: log is corrupt".into(),
            });
        }
        let mut extra = [0u8; 1];
        if self.r.inner.read(&mut extra).map_err(|e| LogError {
            offset: self.r.pos + 32,
            msg: e.to_string(),
        })? != 0
        {
            return Err(LogError {
                offset: self.r.pos + 32,
                msg: "trailing bytes after trailer".into(),
            });
        }
        Ok(LogDigests {
            header: self.header_digest,
            log: computed,
        })
    }
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    pos: u64,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        self.pos += n as u64;
        Ok(n)
    }
}
