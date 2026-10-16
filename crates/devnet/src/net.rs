//! Messages between devnet processes, and a small TCP transport: one
//! connection per peer, length-prefixed borsh frames, a writer thread per
//! connection, and every received message delivered to one inbox.
//!
//! A connection opens with `Hello(node)`, so either side can address the
//! other by `Node`. Processes with a listening address are dialed on
//! demand; clients are only ever answered on the connection they opened.

use std::collections::BTreeMap;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use borsh::{BorshDeserialize, BorshSerialize};
use sequencer::Equivocation;
use types::batch::{Batch, Receipt};
use types::block::{Block, FinalizedBlock};
use types::commitment::SignedCommitment;
use types::hash::Hash32;
use types::tx::Tx;
use types::{Height, ProducerId, Signature};

use crate::config::Node;

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeStatus {
    /// Finalized height (notaries), applied height (TDs), latest batch
    /// sequence number (sequencer) or latest frame (relay).
    pub height: Height,
    /// TDs: why it halted, if it did.
    pub halted: Option<String>,
    /// TDs: whether it would answer clients now.
    pub serving: bool,
    /// TDs: the newest snapshot's height.
    pub snapshot: Option<Height>,
    /// TDs: agreement digest of the last commitment.
    pub agreement: Option<Hash32>,
    /// Batches held (notaries), subscribers (relay).
    pub items: u64,
    /// Since this process started, in ms.
    pub uptime_ms: u64,
    pub pid: u32,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Msg {
    Hello(Node),
    /// Client to sequencer or notary. `tag` comes back with the answer.
    Submit {
        tag: u64,
        tx: Tx,
    },
    Receipt {
        tag: u64,
        receipt: Receipt,
    },
    Refused {
        tag: u64,
        reason: String,
    },
    Batch(Batch),
    FetchBatch(Hash32),
    FetchSlot(ProducerId, u64),
    Evidence(Equivocation),
    Proposal {
        round: u32,
        block: Block,
    },
    Vote {
        height: Height,
        round: u32,
        block_hash: Hash32,
        notary: u16,
        sig: Signature,
    },
    /// Notary to notary: a decision, for laggards.
    Decided(FinalizedBlock),
    /// Ask a notary to stream finalized blocks from `from`.
    Subscribe {
        from: Height,
    },
    Finalized(FinalizedBlock),
    FetchBlock(Height),
    Status,
    NodeStatus(NodeStatus),
    /// TD to TD: a signed commitment, with the registration of the
    /// signer's output key.
    Commitment {
        replica: u16,
        registration: Box<TdReg>,
        sc: SignedCommitment,
    },
    /// TD to relay, relay to subscriber.
    Frame(feed::Frame),
    SubscribeFeed,
    FetchFrames {
        from: Height,
        to: Height,
    },
    /// TD to KMS: ask for a fresh nonce to bind into a quote.
    KmsChallenge,
    KmsNonce([u8; 32]),
    KmsRequest(Box<KeyRequest>),
    KmsRelease(Box<KeyRelease>),
    KmsRefused(String),
    /// Anyone to KMS: the current epoch's public key, signed.
    KmsEpoch,
    KmsEpochPublic {
        epoch: u16,
        pk: [u8; crypto::envelope::EPOCH_PK],
        sig: Signature,
    },
    /// Custodian to custodian: a `kms_node::msg::Envelope` (borsh).
    Custody(Vec<u8>),
    /// Ready links of the announcement chain (borsh `ChainLink`s): from a
    /// custodian to its peers, and to anyone who asks. Self-verifying.
    Links(Vec<Vec<u8>>),
    /// Ask a custodian for every link it has.
    GetLinks,
    /// TD to custodian: a fresh nonce for a release request.
    ReleaseNonce,
    ReleaseNonceIs {
        node: u16,
        nonce: [u8; 32],
    },
    /// TD to custodian: a `kms_node::release::ReleaseRequest` (borsh).
    ReleaseRequest(Vec<u8>),
    /// Custodian to TD: `Vec<kms_node::release::Release>` (borsh).
    Released(Vec<u8>),
    ReleaseRefused {
        node: u16,
        reason: String,
    },
}

/// A TD's output-key registration: by the single KMS, or by t custodians.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub enum TdReg {
    Kms(attest::Registration),
    Custody(kms_node::release::TdRegistration),
}

impl TdReg {
    pub fn output_key(&self) -> [u8; 32] {
        match self {
            TdReg::Kms(r) => r.output_key,
            TdReg::Custody(r) => r.output_key,
        }
    }

    pub fn measurement(&self) -> &attest::Measurement {
        match self {
            TdReg::Kms(r) => &r.measurement,
            TdReg::Custody(r) => &r.measurement,
        }
    }
}

/// A TD asking for keys: its evidence and everything the evidence binds.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct KeyRequest {
    pub evidence: attest::Evidence,
    pub output_key: [u8; 32],
    pub tls_cert: Vec<u8>,
    pub wrap_key: [u8; 32],
    pub nonce: [u8; 32],
    /// The trust roots the TD booted with (`Devnet::trust_roots`).
    pub roots: [u8; 32],
}

/// Keys wrapped to the TD's one-time key, and its registration.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct KeyRelease {
    pub enc: [u8; 32],
    pub sealed: Vec<u8>,
    pub registration: attest::Registration,
}

/// What a KMS releases to an attested TD.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct ReleasedKeys {
    pub epoch: u16,
    pub epoch_ikm: [u8; 32],
    pub snapshot: [u8; 32],
    pub blinding: [u8; 32],
}

pub const RELEASE_INFO: &[u8] = b"vtob/v1/kms-release";

pub fn epoch_message(epoch: u16, pk: &[u8]) -> Vec<u8> {
    let mut m = b"vtob/v1/epoch-public".to_vec();
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(pk);
    m
}

pub enum Event {
    Msg(Node, Box<Msg>),
    Disconnected(Node),
}

const MAX_FRAME: usize = 64 << 20;

fn write_frame(w: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    w.write_all(&(bytes.len() as u32).to_le_bytes())?;
    w.write_all(bytes)
}

fn read_frame(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let n = u32::from_le_bytes(len) as usize;
    if n > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

struct Peer {
    conn: u64,
    tx: SyncSender<Arc<Vec<u8>>>,
}

struct Shared {
    peers: BTreeMap<Node, Peer>,
    /// Peers we failed to dial, and when; not redialed for a while.
    failed: BTreeMap<Node, Instant>,
    next_conn: u64,
}

#[derive(Clone)]
pub struct Net {
    me: Node,
    addrs: Arc<BTreeMap<Node, SocketAddr>>,
    shared: Arc<Mutex<Shared>>,
    inbox: Sender<Event>,
}

const QUEUE: usize = 65_536;
const REDIAL: Duration = Duration::from_millis(300);

impl Net {
    /// Starts the transport. `listen` is this node's address, if it has one;
    /// `addrs` are the peers it may dial.
    pub fn start(
        me: Node,
        listen: Option<SocketAddr>,
        addrs: BTreeMap<Node, SocketAddr>,
    ) -> io::Result<(Net, Receiver<Event>)> {
        let (inbox, rx) = mpsc::channel();
        let net = Net {
            me,
            addrs: Arc::new(addrs),
            shared: Arc::new(Mutex::new(Shared {
                peers: BTreeMap::new(),
                failed: BTreeMap::new(),
                next_conn: 0,
            })),
            inbox,
        };
        if let Some(addr) = listen {
            let listener = bind_retrying(addr)?;
            let n = net.clone();
            std::thread::spawn(move || {
                for s in listener.incoming().flatten() {
                    let n = n.clone();
                    std::thread::spawn(move || n.accept(s));
                }
            });
        }
        Ok((net, rx))
    }

    pub fn me(&self) -> Node {
        self.me
    }

    fn accept(&self, s: TcpStream) {
        let _ = s.set_nodelay(true);
        let mut r = BufReader::new(match s.try_clone() {
            Ok(c) => c,
            Err(_) => return,
        });
        let Ok(first) = read_frame(&mut r) else { return };
        let Ok(Msg::Hello(peer)) = borsh::from_slice::<Msg>(&first) else {
            return;
        };
        let conn = self.register(peer, s);
        self.read_loop(peer, conn, r);
    }

    /// Records a connection's writer and starts its writer thread.
    fn register(&self, peer: Node, s: TcpStream) -> u64 {
        let (tx, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(QUEUE);
        let conn = {
            let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            sh.next_conn += 1;
            let conn = sh.next_conn;
            sh.peers.insert(peer, Peer { conn, tx });
            sh.failed.remove(&peer);
            conn
        };
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            let mut w = BufWriter::with_capacity(1 << 16, s);
            'outer: while let Ok(first) = rx.recv() {
                if write_frame(&mut w, &first).is_err() {
                    break;
                }
                // Batch whatever else is queued before flushing.
                while let Ok(more) = rx.try_recv() {
                    if write_frame(&mut w, &more).is_err() {
                        break 'outer;
                    }
                }
                if w.flush().is_err() {
                    break;
                }
            }
            let mut sh = shared.lock().unwrap_or_else(|e| e.into_inner());
            if sh.peers.get(&peer).is_some_and(|p| p.conn == conn) {
                sh.peers.remove(&peer);
            }
        });
        conn
    }

    fn read_loop(&self, peer: Node, conn: u64, mut r: BufReader<TcpStream>) {
        while let Ok(bytes) = read_frame(&mut r) {
            match borsh::from_slice::<Msg>(&bytes) {
                Ok(m) => {
                    if self.inbox.send(Event::Msg(peer, Box::new(m))).is_err() {
                        return;
                    }
                }
                Err(_) => break,
            }
        }
        let gone = {
            let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            let mine = sh.peers.get(&peer).is_some_and(|p| p.conn == conn);
            if mine {
                sh.peers.remove(&peer);
            }
            mine
        };
        if gone {
            let _ = self.inbox.send(Event::Disconnected(peer));
        }
    }

    /// Sends `msg` to `to`, dialing it if needed. Returns false if it can't
    /// be delivered now (no connection, queue full); callers retry at the
    /// protocol level, as over any lossy network.
    pub fn send(&self, to: Node, msg: &Msg) -> bool {
        let bytes = Arc::new(borsh::to_vec(msg).expect("encodable"));
        self.send_bytes(to, bytes)
    }

    pub fn send_bytes(&self, to: Node, bytes: Arc<Vec<u8>>) -> bool {
        if let Some(ok) = self.try_queue(to, &bytes) {
            return ok;
        }
        if self.dial(to).is_none() {
            return false;
        }
        self.try_queue(to, &bytes).unwrap_or(false)
    }

    fn try_queue(&self, to: Node, bytes: &Arc<Vec<u8>>) -> Option<bool> {
        let sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        let p = sh.peers.get(&to)?;
        Some(match p.tx.try_send(bytes.clone()) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => false,
        })
    }

    fn dial(&self, to: Node) -> Option<()> {
        let addr = *self.addrs.get(&to)?;
        {
            let sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            if sh.failed.get(&to).is_some_and(|t| t.elapsed() < REDIAL) {
                return None;
            }
        }
        let s = match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            Ok(s) => s,
            Err(_) => {
                let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                sh.failed.insert(to, Instant::now());
                return None;
            }
        };
        let _ = s.set_nodelay(true);
        let mut w = s.try_clone().ok()?;
        write_frame(&mut w, &borsh::to_vec(&Msg::Hello(self.me)).expect("encodable")).ok()?;
        w.flush().ok()?;
        let r = BufReader::new(s.try_clone().ok()?);
        let conn = self.register(to, s);
        let n = self.clone();
        std::thread::spawn(move || n.read_loop(to, conn, r));
        Some(())
    }

    pub fn connected(&self, to: Node) -> bool {
        self.shared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .peers
            .contains_key(&to)
    }
}

/// A restarted process may find its port briefly in use.
fn bind_retrying(addr: SocketAddr) -> io::Result<TcpListener> {
    let mut last = None;
    for _ in 0..50 {
        match TcpListener::bind(addr) {
            Ok(l) => return Ok(l),
            Err(e) => {
                last = Some(e);
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    Err(last.expect("tried"))
}

/// An event loop's clock: the inbox, waited on until the next timer.
pub fn next_event(rx: &Receiver<Event>, deadline: Option<Instant>) -> Option<Event> {
    match deadline {
        Some(d) => rx.recv_timeout(d.saturating_duration_since(Instant::now())).ok(),
        None => rx.recv().ok(),
    }
}
