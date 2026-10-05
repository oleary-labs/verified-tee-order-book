//! Devnet layout and dev keys: everything every process derives from the
//! same seed and base port, so no configuration file is needed.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use borsh::{BorshDeserialize, BorshSerialize};
use crypto::sig::Keypair;
use state::Input;
use types::account::RegisterAccount;
use types::hash::{Domain, hash_parts};
use types::system::{AdminAction, AdminTx, ChannelPolicy, Deposit, MarketConfig, MarketStatus, NotaryInfo};
use types::{ChainId, ProducerId, PublicKey};

/// A process in the devnet.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Node {
    Sequencer,
    Notary(u16),
    Td(u16),
    Relay,
    /// Key management: attests TDs and releases keys to them.
    Kms,
    /// A client connection (gateway, bots); never dialed.
    Client(u64),
}

impl std::fmt::Display for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Node::Sequencer => write!(f, "sequencer"),
            Node::Notary(i) => write!(f, "notary-{i}"),
            Node::Td(j) => write!(f, "td-{j}"),
            Node::Relay => write!(f, "relay"),
            Node::Kms => write!(f, "kms"),
            Node::Client(c) => write!(f, "client-{c}"),
        }
    }
}

impl std::str::FromStr for Node {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let num = |p: &str| s[p.len()..].parse::<u16>().map_err(|e| e.to_string());
        match s {
            "sequencer" => Ok(Node::Sequencer),
            "relay" => Ok(Node::Relay),
            "kms" => Ok(Node::Kms),
            _ if s.starts_with("notary-") => Ok(Node::Notary(num("notary-")?)),
            _ if s.starts_with("td-") => Ok(Node::Td(num("td-")?)),
            _ => Err(format!("unknown node {s}")),
        }
    }
}

pub const MARKET_NAMES: [&str; 4] = ["BTC-USD", "ETH-USD", "SOL-USD", "ATOM-USD"];
/// The bots' reference prices, in ticks. Every market's tick is one quote
/// unit, so these are kept large enough that a tick is a few basis points
/// or less (read SOL as 150.00 and ATOM as 8.000).
pub const START_MID: [u64; 4] = [60_000, 3_000, 15_000, 8_000];

#[derive(Clone, Debug)]
pub struct Devnet {
    pub seed: u64,
    pub base_port: u16,
    pub notaries: u16,
    pub tds: u16,
    pub markets: u16,
    pub accounts: u32,
    pub data_dir: PathBuf,
    /// Block target and propose timeout, in ms.
    pub block_ms: u64,
    pub propose_timeout_ms: u64,
    /// TDs snapshot every this many blocks.
    pub snapshot_every: u64,
    /// Where each node runs. Empty means everything on localhost; otherwise
    /// every process listens on all interfaces and dials peers here.
    pub hosts: BTreeMap<Node, IpAddr>,
    /// TDs run from the locked image (`deploy/image`): the image's boot
    /// chain measures the binary, so RTMR3 stays zero.
    pub measured_image: bool,
}

impl Default for Devnet {
    fn default() -> Self {
        Devnet {
            seed: 1,
            base_port: 27_000,
            notaries: 4,
            tds: 3,
            markets: 4,
            accounts: 64,
            data_dir: PathBuf::from("target/devnet"),
            block_ms: 200,
            propose_timeout_ms: 400,
            snapshot_every: 150,
            hosts: BTreeMap::new(),
            measured_image: false,
        }
    }
}

fn seed_bytes(seed: u64, what: &[u8], i: u64) -> [u8; 32] {
    hash_parts(
        Domain::PlaceholderKey,
        &[b"devnet", &seed.to_le_bytes(), what, &i.to_le_bytes()],
    )
}

impl Devnet {
    pub fn chain(&self) -> ChainId {
        seed_bytes(self.seed, b"chain", 0)
    }

    fn port(&self, n: Node) -> Option<u16> {
        Some(
            self.base_port
                + match n {
                    Node::Sequencer => 0,
                    Node::Notary(i) => 1 + i,
                    Node::Td(j) => 20 + j,
                    Node::Relay => 30,
                    Node::Kms => 32,
                    Node::Client(_) => return None,
                },
        )
    }

    fn host(&self, n: Node) -> IpAddr {
        self.hosts.get(&n).copied().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    /// Where peers reach `n`.
    pub fn addr(&self, n: Node) -> Option<SocketAddr> {
        Some(SocketAddr::new(self.host(n), self.port(n)?))
    }

    /// Where `n` listens: localhost for a local devnet, every interface when
    /// nodes run on separate hosts.
    pub fn listen_addr(&self, n: Node) -> Option<SocketAddr> {
        let ip = if self.hosts.is_empty() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        Some(SocketAddr::new(ip, self.port(n)?))
    }

    /// Where TD `j` serves client sessions.
    pub fn session_addr(&self, j: u16) -> SocketAddr {
        SocketAddr::new(self.host(Node::Td(j)), self.base_port + 40 + j)
    }

    /// Where TD `j` listens for sessions.
    pub fn session_listen(&self, j: u16) -> SocketAddr {
        let mut a = self.listen_addr(Node::Td(j)).expect("td addr");
        a.set_port(self.base_port + 40 + j);
        a
    }

    /// Reads a hosts file: `{"sequencer": "10.10.0.2", "notary-0": ..., "td-0": ...}`.
    pub fn load_hosts(&mut self, path: &std::path::Path) -> Result<(), String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let map: BTreeMap<String, String> = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        for (k, v) in map {
            let node: Node = k.parse()?;
            let ip: IpAddr = v.parse().map_err(|e| format!("{k}: {e}"))?;
            self.hosts.insert(node, ip);
        }
        let notaries = self.hosts.keys().filter(|n| matches!(n, Node::Notary(_))).count() as u16;
        let tds = self.hosts.keys().filter(|n| matches!(n, Node::Td(_))).count() as u16;
        if notaries > 0 {
            self.notaries = notaries;
        }
        if tds > 0 {
            self.tds = tds;
        }
        Ok(())
    }

    pub fn gateway_addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.base_port + 50))
    }

    pub fn dir(&self, n: Node) -> PathBuf {
        self.data_dir.join(n.to_string())
    }

    pub fn nodes(&self) -> Vec<Node> {
        let mut v = vec![Node::Kms, Node::Sequencer];
        v.extend((0..self.notaries).map(Node::Notary));
        v.extend((0..self.tds).map(Node::Td));
        v.push(Node::Relay);
        v
    }

    pub fn sequencer_key(&self) -> Keypair {
        Keypair::from_seed(seed_bytes(self.seed, b"sequencer", 0))
    }

    pub fn notary_key(&self, i: u16) -> Keypair {
        Keypair::from_seed(seed_bytes(self.seed, b"notary", i as u64))
    }

    pub fn account_key(&self, a: u32) -> Keypair {
        Keypair::from_seed(seed_bytes(self.seed, b"account", a as u64))
    }

    /// The local stand-in for TDX: TDs on machines without TDX quote with
    /// this, and the local devnet's policy accepts it.
    pub fn mock_quoter(&self) -> attest::MockQuoter {
        let h = seed_bytes(self.seed, b"mock-measurement", 0);
        let mut mrtd = [0u8; 48];
        mrtd[..32].copy_from_slice(&h);
        attest::MockQuoter {
            key: Keypair::from_seed(seed_bytes(self.seed, b"mock-attestor", 0)),
            measurement: attest::Measurement {
                mrtd,
                rtmr: [[0; 48]; 4],
            },
        }
    }

    /// The local devnet's attestation policy: mock evidence only.
    pub fn local_policy(&self) -> attest::Policy {
        let q = self.mock_quoter();
        attest::Policy {
            measurements: vec![q.measurement],
            tcb_statuses: vec![],
            mock_attestor: Some(q.key.public()),
            ..attest::Policy::default()
        }
    }

    /// The attestation policy: `policy.json` in the data directory, written
    /// by the launcher locally and by Ansible on GCP.
    pub fn policy_path(&self) -> PathBuf {
        self.data_dir.join("policy.json")
    }

    /// The KMS's public keys, published by the KMS at first start.
    pub fn kms_public_path(&self) -> PathBuf {
        self.data_dir.join("kms-public.json")
    }

    pub fn load_policy(&self) -> std::io::Result<attest::Policy> {
        attest::Policy::load(&self.policy_path())
    }

    /// Waits for the KMS's public key file, then reads the signing key.
    pub fn kms_public(&self) -> std::io::Result<PublicKey> {
        let path = self.kms_public_path();
        for _ in 0..600 {
            if let Ok(text) = std::fs::read_to_string(&path) {
                let v: serde_json::Value = serde_json::from_str(&text).map_err(std::io::Error::other)?;
                let hex = v["signing"]
                    .as_str()
                    .ok_or_else(|| std::io::Error::other("kms-public.json: no signing key"))?;
                return attest::unhex(hex).map_err(std::io::Error::other);
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        Err(std::io::Error::other(format!("{} never appeared", path.display())))
    }

    pub fn notary_infos(&self) -> Vec<NotaryInfo> {
        (0..self.notaries)
            .map(|i| NotaryInfo {
                pubkey: self.notary_key(i).public(),
                power: 1,
            })
            .collect()
    }

    /// Producer 0 is the sequencer; notary `i` produces as `i + 1`.
    pub fn producer_keys(&self) -> BTreeMap<ProducerId, PublicKey> {
        let mut m = BTreeMap::from([(0, self.sequencer_key().public())]);
        for i in 0..self.notaries {
            m.insert(i + 1, self.notary_key(i).public());
        }
        m
    }

    pub fn td_config(&self) -> td_node::Config {
        td_node::Config {
            chain: self.chain(),
            genesis_notaries: self.notary_infos(),
            producer_keys: self.producer_keys(),
            threads: 4,
        }
    }

    /// Markets, dev accounts and their deposits. Deterministic, so every TD
    /// starts from the same state.
    pub fn genesis(&self) -> Vec<Input> {
        let mut v = Vec::new();
        let mut seq = 0;
        let mut admin = |action| {
            seq += 1;
            Input::Admin(AdminTx {
                seq,
                action,
                sig: [0; 64],
            })
        };
        for m in 0..self.markets {
            v.push(admin(AdminAction::MarketConfig(MarketConfig {
                market: m,
                base_asset: m + 1,
                quote_asset: 0,
                tick_size: 1,
                lot_size: 1,
                maker_fee_bps: -1,
                taker_fee_bps: 4,
                status: MarketStatus::Active,
            })));
        }
        v.push(admin(AdminAction::ChannelPolicy(ChannelPolicy {
            max_lifetime_blocks: 172_800,
            idle_timeout_blocks: 7_200,
            max_per_account: 16,
        })));
        let mut deposit = 0;
        for a in 0..self.accounts {
            v.push(Input::RegisterAccount(RegisterAccount {
                pubkey: self.account_key(a).public(),
                possession: [0; 64],
            }));
            for asset in 0..=self.markets {
                deposit += 1;
                v.push(Input::Deposit(Deposit {
                    account: a,
                    asset,
                    amount: 1 << 50,
                    deposit_id: deposit,
                    attestations: vec![],
                }));
            }
        }
        v
    }
}

/// Wall-clock nanoseconds since the Unix epoch.
pub fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

/// 32 random bytes from the OS.
pub fn random32() -> [u8; 32] {
    use std::io::Read;
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .expect("/dev/urandom");
    b
}
