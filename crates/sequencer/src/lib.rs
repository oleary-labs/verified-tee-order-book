//! Batch producer (implementation plan, chunk 6).
//!
//! The sequencer runs one [`Producer`]; every notary runs another for its
//! direct-submission endpoint. A producer admits transactions after
//! stateless checks, cuts a batch every interval or at a size cap, signs and
//! chains it, writes it to a durable [`BatchLog`], and only then issues
//! receipts. It is sans-IO: callers pass in the current time and deliver its
//! outputs, so the same code runs in the simulator and behind a network.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use borsh::{BorshDeserialize, BorshSerialize};
use crypto::sig::Keypair;
use types::batch::{Batch, BatchBody, BatchHeader, Receipt, data_root};
use types::hash::Hash32;
use types::tx::Tx;
use types::{ChainId, ChannelId, KeyEpoch, ProducerId};

/// Who submitted a transaction: an authenticated connection.
pub type Source = u64;

/// Where batches are made durable before receipts are issued.
pub trait BatchLog {
    fn append(&mut self, batch: &Batch) -> io::Result<()>;
    /// Every logged batch, in order.
    fn load(&self) -> io::Result<Vec<Batch>>;
}

/// A log that survives simulated crashes: the simulator keeps it outside
/// the node's volatile state.
#[derive(Clone, Debug, Default)]
pub struct MemLog(pub Vec<Batch>);

impl BatchLog for MemLog {
    fn append(&mut self, batch: &Batch) -> io::Result<()> {
        self.0.push(batch.clone());
        Ok(())
    }

    fn load(&self) -> io::Result<Vec<Batch>> {
        Ok(self.0.clone())
    }
}

/// An append-only file of length-prefixed borsh batches, fsynced per append.
pub struct FileLog {
    path: PathBuf,
    file: File,
}

impl FileLog {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(FileLog {
            path: path.to_owned(),
            file,
        })
    }
}

impl BatchLog for FileLog {
    fn append(&mut self, batch: &Batch) -> io::Result<()> {
        let bytes = borsh::to_vec(batch)?;
        self.file.write_all(&(bytes.len() as u32).to_le_bytes())?;
        self.file.write_all(&bytes)?;
        self.file.sync_data()
    }

    fn load(&self) -> io::Result<Vec<Batch>> {
        let mut r = BufReader::new(File::open(&self.path)?);
        let mut out = Vec::new();
        let mut len = [0u8; 4];
        loop {
            match r.read_exact(&mut len) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }
            let mut buf = vec![0u8; u32::from_le_bytes(len) as usize];
            match r.read_exact(&mut buf) {
                Ok(()) => out.push(Batch::try_from_slice(&buf)?),
                // A torn final write: the batch was never acknowledged.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }
}

/// A deterministic token bucket in virtual time, in milli-tokens.
#[derive(Clone, Copy, Debug, BorshSerialize, BorshDeserialize)]
pub struct Bucket {
    tokens_milli: u64,
    last_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimit {
    /// Burst size.
    pub capacity: u64,
    pub per_sec: u64,
}

impl Bucket {
    fn take(&mut self, limit: RateLimit, now: u64) -> bool {
        let elapsed = now.saturating_sub(self.last_ns);
        let refill = (elapsed as u128 * limit.per_sec as u128 / 1_000_000) as u64;
        self.tokens_milli = (self.tokens_milli + refill).min(limit.capacity * 1_000);
        self.last_ns = now;
        if self.tokens_milli >= 1_000 {
            self.tokens_milli -= 1_000;
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub producer: ProducerId,
    pub chain: ChainId,
    /// Cut a batch this long after its first transaction arrived.
    pub interval_ns: u64,
    pub max_txs: usize,
    /// Key epochs envelopes may be encrypted to. Empty: any (with a custody
    /// set, TDs enforce the schedule; the sequencer only screens spam).
    pub epochs: BTreeSet<KeyEpoch>,
    pub per_source: RateLimit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Encrypted to a key epoch the TDs don't hold.
    UnknownEpoch,
    /// A channel's envelope from a connection not authenticated for it.
    NotAuthenticated,
    RateLimited,
}

/// A cut batch and the receipts owed for it. Returned only after the batch
/// is durable.
#[derive(Clone, Debug)]
pub struct Cut {
    pub batch: Batch,
    pub receipts: Vec<(Source, Receipt)>,
}

pub struct Producer<L: BatchLog> {
    cfg: Config,
    key: Keypair,
    log: L,
    seq: u64,
    prev: Hash32,
    open: Vec<(Tx, Source)>,
    opened_at: Option<u64>,
    buckets: BTreeMap<Source, Bucket>,
    /// Which connection may submit for each order channel.
    channel_auth: BTreeMap<ChannelId, Source>,
}

impl<L: BatchLog> Producer<L> {
    /// Starts, or restarts after a crash, from whatever the log holds.
    pub fn recover(cfg: Config, key: Keypair, log: L) -> io::Result<Self> {
        let logged = log.load()?;
        let (seq, prev) = logged
            .last()
            .map_or((0, [0; 32]), |b| (b.header.body.seq, b.header.body.id()));
        Ok(Producer {
            cfg,
            key,
            log,
            seq,
            prev,
            open: Vec::new(),
            opened_at: None,
            buckets: BTreeMap::new(),
            channel_auth: BTreeMap::new(),
        })
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn public_key(&self) -> types::PublicKey {
        self.key.public()
    }

    /// The last sequence number made durable.
    pub fn last_seq(&self) -> u64 {
        self.seq
    }

    pub fn log(&self) -> &L {
        &self.log
    }

    /// Registers which connection may submit for a channel (from the TD's
    /// channel-opened output).
    pub fn authorize_channel(&mut self, channel: ChannelId, source: Source) {
        self.channel_auth.insert(channel, source);
    }

    fn epoch_known(&self, e: KeyEpoch) -> bool {
        self.cfg.epochs.is_empty() || self.cfg.epochs.contains(&e)
    }

    /// Admits a transaction after stateless checks only.
    pub fn submit(&mut self, tx: Tx, source: Source, now: u64) -> Result<(), Reject> {
        match &tx {
            Tx::Order(e) if !self.epoch_known(e.key_epoch) => return Err(Reject::UnknownEpoch),
            Tx::AccountOp(e) if !self.epoch_known(e.key_epoch) => return Err(Reject::UnknownEpoch),
            Tx::ChannelOrder(e) if self.channel_auth.get(&e.channel) != Some(&source) => {
                return Err(Reject::NotAuthenticated);
            }
            _ => {}
        }
        let limit = self.cfg.per_source;
        let bucket = self.buckets.entry(source).or_insert(Bucket {
            tokens_milli: limit.capacity * 1_000,
            last_ns: now,
        });
        if !bucket.take(limit, now) {
            return Err(Reject::RateLimited);
        }
        self.opened_at.get_or_insert(now);
        self.open.push((tx, source));
        Ok(())
    }

    /// When the open batch must be cut, if there is one.
    pub fn deadline(&self) -> Option<u64> {
        self.opened_at.map(|t| t + self.cfg.interval_ns)
    }

    /// Cuts a batch if the interval has elapsed or the cap is reached. The
    /// batch is logged before this returns, so receipts are never issued
    /// for a batch that a crash could lose.
    pub fn poll(&mut self, now: u64) -> io::Result<Option<Cut>> {
        let due = self.deadline().is_some_and(|d| now >= d) || self.open.len() >= self.cfg.max_txs;
        if !due || self.open.is_empty() {
            return Ok(None);
        }
        let take = self.open.len().min(self.cfg.max_txs);
        let rest = self.open.split_off(take);
        let entries = std::mem::replace(&mut self.open, rest);
        self.opened_at = if self.open.is_empty() { None } else { Some(now) };
        let (txs, sources): (Vec<Tx>, Vec<Source>) = entries.into_iter().unzip();
        let body = BatchBody {
            producer: self.cfg.producer,
            seq: self.seq + 1,
            prev: self.prev,
            data_root: data_root(&txs),
            count: txs.len() as u32,
        };
        let sig = self.key.sign(&body.signing_message(&self.cfg.chain));
        let batch = Batch {
            header: BatchHeader { body, sig },
            txs,
        };
        self.log.append(&batch)?;
        self.seq = body.seq;
        self.prev = body.id();
        let receipts = sources.into_iter().zip(batch.receipts()).collect();
        Ok(Some(Cut { batch, receipts }))
    }
}

/// Two signed headers from one producer for one sequence number: proof the
/// producer equivocated. Anyone can check it.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Equivocation {
    pub a: BatchHeader,
    pub b: BatchHeader,
}

impl Equivocation {
    pub fn verify(&self, chain: &ChainId, producer_key: &types::PublicKey) -> bool {
        let (a, b) = (&self.a.body, &self.b.body);
        a.producer == b.producer
            && a.seq == b.seq
            && a.id() != b.id()
            && crypto::sig::verify(producer_key, &a.signing_message(chain), &self.a.sig)
            && crypto::sig::verify(producer_key, &b.signing_message(chain), &self.b.sig)
    }
}
