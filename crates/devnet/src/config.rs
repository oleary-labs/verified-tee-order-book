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
use types::system::{
    AdminAction, AdminTx, ChannelPolicy, CollateralConfig, CollateralPrice, Deposit, FundingConfig, MarketConfig,
    MarketStatus, NotaryInfo, OracleConfig, OracleUpdate, PerpRisk, RiskTier,
};
use types::{ChainId, ProducerId, PublicKey};

/// A process in the devnet.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Node {
    Sequencer,
    Notary(u16),
    Td(u16),
    Relay,
    /// Key management: attests TDs and releases keys to them. The single
    /// KMS, still used by the GCP deploy until custodians run there.
    Kms,
    /// A custodian: one of the custody set that generates each epoch's key
    /// by DKG and releases shares to attested TDs (`kms-node`).
    Custodian(u16),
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
            Node::Custodian(i) => write!(f, "custodian-{i}"),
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
            _ if s.starts_with("custodian-") => Ok(Node::Custodian(num("custodian-")?)),
            _ => Err(format!("unknown node {s}")),
        }
    }
}

pub const MARKET_NAMES: [&str; 4] = ["BTC-USD", "ETH-USD", "SOL-USD", "ATOM-USD"];
/// The bots' reference prices, in ticks. Every market's tick is one quote
/// unit, so these are kept large enough that a tick is a few basis points
/// or less (read SOL as 150.00 and ATOM as 8.000).
pub const START_MID: [u64; 4] = [60_000, 3_000, 15_000, 8_000];
/// The settlement asset, and the perps' only collateral.
pub const USDC: u16 = 0;
/// What each UI account (0..HUMANS) holds in USDC: little enough that a
/// leveraged perp position can be liquidated.
pub const HUMAN_USDC: u64 = 1_000_000;
pub const INSURANCE_SEED: u64 = 10_000_000;
/// The oracle stops counting a source after this long without a quote.
pub const ORACLE_MAX_AGE_NS: u64 = 10_000_000_000;
/// Perps fund every minute, so it shows in the UI (venues use 8 hours).
pub const FUNDING_INTERVAL_NS: u64 = 60_000_000_000;
/// Taker orders on the perps wait 2 blocks (400 ms); post-only and cancels
/// don't.
pub const PERP_SPEED_BUMP: u8 = 2;

#[derive(Clone, Debug)]
pub struct Devnet {
    pub seed: u64,
    pub base_port: u16,
    pub notaries: u16,
    pub tds: u16,
    /// Spot markets, IDs `0..markets`.
    pub markets: u16,
    /// Perp markets, IDs `markets..markets + perps`: perp `p` tracks spot
    /// market `p`'s asset, settles in USDC and is marked by the oracle.
    pub perps: u16,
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
    /// Custodians in the custody set; 0 runs the single KMS instead.
    pub custodians: u16,
    /// Epoch length and the DKG window before each epoch, in ms.
    pub epoch_ms: u64,
    pub custody_window_ms: u64,
    /// After an epoch starts, envelopes to the previous one are accepted
    /// for this long.
    pub grace_ms: u64,
}

impl Default for Devnet {
    fn default() -> Self {
        Devnet {
            seed: 1,
            base_port: 27_000,
            notaries: 4,
            tds: 3,
            markets: 4,
            perps: 2,
            accounts: 64,
            data_dir: PathBuf::from("target/devnet"),
            block_ms: 200,
            propose_timeout_ms: 400,
            snapshot_every: 150,
            hosts: BTreeMap::new(),
            measured_image: false,
            custodians: 4,
            // One long epoch: rollover (deterministic boundaries through the
            // notaries) comes next.
            epoch_ms: 3_600_000,
            custody_window_ms: 12_000,
            grace_ms: 5_000,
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
                    // 40s are TD sessions, 50 the gateway.
                    Node::Custodian(i) => 60 + i,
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
        let mut v = if self.custodians == 0 {
            vec![Node::Kms]
        } else {
            (0..self.custodians).map(Node::Custodian).collect()
        };
        v.push(Node::Sequencer);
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

    /// Every market: spot, then perps.
    pub fn all_markets(&self) -> std::ops::Range<u16> {
        0..self.markets + self.perps
    }

    pub fn is_perp(&self, m: u16) -> bool {
        (self.markets..self.markets + self.perps).contains(&m)
    }

    /// The spot market whose asset market `m` trades: itself, or a perp's
    /// underlying.
    pub fn underlying(&self, m: u16) -> u16 {
        if self.is_perp(m) { m - self.markets } else { m }
    }

    pub fn market_name(&self, m: u16) -> String {
        let spot = MARKET_NAMES.get(self.underlying(m) as usize).copied().unwrap_or("?");
        if self.is_perp(m) {
            format!("{}-PERP", spot.trim_end_matches("-USD"))
        } else {
            spot.to_string()
        }
    }

    /// Where a market starts: its underlying's reference price, in ticks.
    pub fn start_mid(&self, m: u16) -> u64 {
        START_MID[self.underlying(m) as usize % START_MID.len()]
    }

    /// Signs the perps' oracle quotes; TDs pin its public key.
    pub fn oracle_key(&self) -> Keypair {
        Keypair::from_seed(seed_bytes(self.seed, b"oracle", 0))
    }

    /// What TDs pin for pre-validation: the oracle key.
    pub fn pinned(&self) -> ingress::Pinned {
        ingress::Pinned {
            oracles: vec![self.oracle_key().public()],
            ..ingress::Pinned::default()
        }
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

    /// The custody set's registry context.
    pub fn custody_ctx(&self) -> kms_identity::message::Context {
        let c = self.chain();
        kms_identity::message::Context {
            chain_id: u64::from_le_bytes(c[..8].try_into().expect("8 bytes")),
            registry: c[8..28].try_into().expect("20 bytes"),
        }
    }

    /// Custodian `i`'s identity. Devnet custodians keep it across restarts
    /// (there's no registry to re-key against yet).
    pub fn custodian_identity(&self, i: u16) -> kms_node::identity::Identity {
        kms_node::identity::Identity::from_seed(seed_bytes(self.seed, b"custodian", i as u64))
    }

    fn ecdsa_key(&self, what: &[u8], i: u64) -> kms_identity::ecdsa::EcdsaKey {
        let id = kms_node::identity::Identity::from_seed(seed_bytes(self.seed, what, i));
        kms_identity::ecdsa::EcdsaKey::from_bytes(&id.key().to_bytes()).expect("valid")
    }

    /// The TD operator every devnet TD's ticket comes from.
    pub fn td_operator(&self) -> kms_identity::ecdsa::EcdsaKey {
        self.ecdsa_key(b"td-operator", 0)
    }

    /// The custody set's registry view: static in the devnet.
    pub fn custody_view(&self) -> kms_node::node::ChainView {
        kms_node::node::ChainView {
            members: (0..self.custodians)
                .map(|i| kms_node::node::Member {
                    id: u32::from(i),
                    identity: self.custodian_identity(i).public(),
                    operator: self.ecdsa_key(b"custodian-operator", i as u64).address().to_vec(),
                    rotations: 0,
                    evidence: None,
                })
                .collect(),
            policy: seed_bytes(self.seed, b"td-policy", 0),
            anchors: Vec::new(),
            archive: Vec::new(),
            checkpoint: None,
            td_operators: vec![self.td_operator().address().to_vec()],
        }
    }

    /// The pinned genesis announcement every custodian, TD and client
    /// starts the chain from.
    pub fn custody_genesis(&self) -> kms_node::announce::Announcement {
        let v = self.custody_view();
        kms_node::announce::Announcement::genesis(
            &self.custody_ctx(),
            v.members
                .iter()
                .map(|m| kms_node::announce::Listed {
                    id: m.id,
                    identity: m.identity.clone(),
                    operator: m.operator.clone(),
                    rotations: m.rotations,
                })
                .collect(),
            v.policy,
            &self.local_policy(),
        )
    }

    pub fn custody_params(&self) -> kms_node::node::Params {
        let mut p = kms_node::node::Params::windowed(self.epoch_ms, 300, self.custody_window_ms);
        // Keep the previous epoch's share, for TDs replaying recent blocks.
        p.retention_ms = self.epoch_ms;
        p
    }

    /// What every replica's pre-validation needs to follow the custody set.
    pub fn custody_ingress(&self) -> std::io::Result<ingress::Custody> {
        Ok(ingress::Custody {
            ctx: self.custody_ctx(),
            genesis: self.custody_genesis(),
            origin_ms: self.custody_origin()?,
            grace_ns: self.grace_ms * 1_000_000,
        })
    }

    /// When epoch 0 started (unix ms): written by the launcher so the first
    /// key is ready a few seconds after start.
    pub fn custody_origin_path(&self) -> PathBuf {
        self.data_dir.join("custody-origin")
    }

    pub fn custody_origin(&self) -> std::io::Result<u64> {
        for _ in 0..600 {
            if let Ok(t) = std::fs::read_to_string(self.custody_origin_path())
                && let Ok(v) = t.trim().parse()
            {
                return Ok(v);
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        Err(std::io::Error::other("no custody origin"))
    }

    /// Milliseconds since epoch 0 started: the custody set's clock.
    pub fn custody_now(&self, origin: u64) -> u64 {
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        unix.saturating_sub(origin)
    }

    /// The blinding and snapshot keys, still fixed for the chain's lifetime
    /// (deriving them per epoch needs re-blinding at a boundary height;
    /// that step comes later).
    pub fn state_keys(&self) -> ([u8; 32], [u8; 32]) {
        (
            seed_bytes(self.seed, b"blinding", 0),
            seed_bytes(self.seed, b"snapshot", 0),
        )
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

    /// A digest of what a TD trusts: the chain, the genesis committee and
    /// producers, the genesis state, and where its keys come from (the
    /// custody genesis, or the single KMS's key). A TD learns these from
    /// configuration the host supplies (metadata on GCP), so its quote binds
    /// them (`attest::td_report_data`): the KMS, custodians and clients each
    /// recompute this from their own configuration, and refuse a TD the host
    /// pointed at another committee or key source.
    pub fn trust_roots(&self, kms_public: Option<&PublicKey>) -> [u8; 32] {
        let enc = |v: &dyn Fn() -> std::io::Result<Vec<u8>>| v().expect("encodable");
        let key_source = if self.custodians > 0 {
            enc(&|| borsh::to_vec(&self.custody_genesis()))
        } else {
            kms_public.map(|k| k.to_vec()).unwrap_or_default()
        };
        hash_parts(
            Domain::Attestation,
            &[
                b"trust-roots",
                &self.chain(),
                &enc(&|| borsh::to_vec(&self.notary_infos())),
                &enc(&|| borsh::to_vec(&self.producer_keys())),
                &enc(&|| borsh::to_vec(&self.genesis())),
                &enc(&|| borsh::to_vec(&self.pinned().oracles)),
                &key_source,
            ],
        )
    }

    pub fn td_config(&self) -> td_node::Config {
        td_node::Config {
            chain: self.chain(),
            genesis_notaries: self.notary_infos(),
            producer_keys: self.producer_keys(),
            threads: 4,
        }
    }

    /// Markets, dev accounts and their deposits, USDC collateral, the perps
    /// with their oracle configs and first quotes, and the insurance fund.
    /// Deterministic, so every TD starts from the same state.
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
                quote_asset: USDC,
                tick_size: 1,
                lot_size: 1,
                maker_fee_bps: -1,
                taker_fee_bps: 4,
                status: MarketStatus::Active,
            })));
        }
        if self.perps > 0 {
            v.push(admin(AdminAction::Collateral(CollateralConfig {
                asset: USDC,
                haircut_bps: 0,
                price: CollateralPrice::Settlement,
            })));
        }
        for m in self.markets..self.markets + self.perps {
            v.push(admin(AdminAction::PerpMarket {
                config: MarketConfig {
                    market: m,
                    // Never held: a perp's base is a label.
                    base_asset: 100 + m,
                    quote_asset: USDC,
                    tick_size: 1,
                    lot_size: 1,
                    maker_fee_bps: -1,
                    taker_fee_bps: 4,
                    status: MarketStatus::Active,
                },
                risk: perp_risk(),
            }));
            v.push(admin(AdminAction::OracleConfig(OracleConfig {
                market: m,
                sources: vec![0],
                min_sources: 1,
                max_age_ns: ORACLE_MAX_AGE_NS,
                max_lag_ns: ORACLE_MAX_AGE_NS,
                future_tolerance_ns: 5_000_000_000,
                max_move_bps: 0,
                ema_blocks: 30,
            })));
            // 0.01% interest a minute, the rate capped at 0.3%, and the
            // premium measured on a 20-lot fill.
            v.push(admin(AdminAction::FundingConfig(FundingConfig {
                market: m,
                interval_ns: FUNDING_INTERVAL_NS,
                interest_ppb: 100_000,
                cap_ppb: 3_000_000,
                impact_notional: 20 * self.start_mid(m) as u128,
            })));
            v.push(admin(AdminAction::SpeedBump {
                market: m,
                blocks: PERP_SPEED_BUMP,
            }));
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
                let human_usdc = asset == USDC && a < crate::gateway::HUMANS && self.perps > 0;
                v.push(Input::Deposit(Deposit {
                    account: a,
                    asset,
                    amount: if human_usdc { HUMAN_USDC } else { 1 << 50 },
                    deposit_id: deposit,
                    attestations: vec![],
                }));
            }
        }
        if self.perps > 0 {
            deposit += 1;
            v.push(Input::Deposit(Deposit {
                account: state::INSURANCE_ACCOUNT,
                asset: USDC,
                amount: INSURANCE_SEED,
                deposit_id: deposit,
                attestations: vec![],
            }));
        }
        // Each perp's first quote, at its underlying's starting price. At
        // genesis, inputs aren't pre-validated, so it carries no signature;
        // the gateway signs every later one.
        for m in self.markets..self.markets + self.perps {
            v.push(Input::Oracle(OracleUpdate {
                oracle: 0,
                market: m,
                price_ticks: self.start_mid(m),
                publish_time_ns: 0,
                sig: [0; 64],
            }));
        }
        v
    }
}

/// 5% initial (20×) and 2.5% maintenance up to 10^9 of notional, then 10%
/// and 5%; a 1% liquidation fee.
pub fn perp_risk() -> PerpRisk {
    PerpRisk {
        tiers: vec![
            RiskTier {
                notional_ceiling: 1_000_000_000,
                initial_bps: 500,
                maintenance_bps: 250,
            },
            RiskTier {
                notional_ceiling: 1 << 100,
                initial_bps: 1_000,
                maintenance_bps: 500,
            },
        ],
        liquidation_fee_bps: 100,
    }
}

/// Wall-clock nanoseconds since the Unix epoch.
/// The host registry a policy needs: Google's, if it names a GCP provider
/// that checks it; none otherwise (mock devnets).
pub fn registry_for(policy: &attest::Policy) -> Box<dyn attest::HostRegistry> {
    let gcp = policy.providers.iter().any(|p| {
        matches!(
            p,
            attest::Provider::Gcp {
                host_registry: true,
                ..
            }
        )
    });
    if gcp {
        Box::new(attest::GcpRegistry::new())
    } else {
        Box::new(attest::NoRegistry)
    }
}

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
