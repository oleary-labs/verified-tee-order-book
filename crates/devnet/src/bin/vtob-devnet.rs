//! `vtob-devnet up`: the whole system on localhost, with a web UI.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use devnet::config::{Devnet, Node};
use devnet::gateway::Gateway;
use devnet::supervisor::Supervisor;

#[derive(Parser)]
#[command(name = "vtob-devnet", about = "Verified TEE order book: local devnet")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args, Clone)]
struct Common {
    #[arg(long, default_value_t = 27_000)]
    base_port: u16,
    #[arg(long, default_value = "target/devnet")]
    data: PathBuf,
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// TDs snapshot every this many blocks.
    #[arg(long, default_value_t = 150)]
    snapshot_every: u64,
    /// A JSON file mapping each node to the address of its host, for
    /// deployments across machines. Without it, everything is localhost.
    #[arg(long)]
    hosts: Option<PathBuf>,
    /// Custodians in the custody set (0: the single KMS). Defaults to 4
    /// locally, and to 0 across machines until custodians run on GCP.
    #[arg(long)]
    custodians: Option<u16>,
    /// Key epoch length, the custodians' DKG window before each epoch, and
    /// how long envelopes to the previous epoch stay valid, in ms.
    #[arg(long, default_value_t = 3_600_000)]
    epoch_ms: u64,
    #[arg(long, default_value_t = 12_000)]
    custody_window_ms: u64,
    #[arg(long, default_value_t = 5_000)]
    grace_ms: u64,
}

impl Common {
    fn devnet(&self) -> std::io::Result<Devnet> {
        let mut d = Devnet {
            seed: self.seed,
            base_port: self.base_port,
            data_dir: self.data.clone(),
            snapshot_every: self.snapshot_every,
            epoch_ms: self.epoch_ms,
            custody_window_ms: self.custody_window_ms,
            grace_ms: self.grace_ms,
            ..Devnet::default()
        };
        if let Some(h) = &self.hosts {
            d.load_hosts(h).map_err(std::io::Error::other)?;
            d.custodians = 0;
        }
        if let Some(n) = self.custodians {
            d.custodians = n;
        }
        Ok(d)
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Start every process, the gateway, the bots and the UI.
    Up {
        #[command(flatten)]
        common: Common,
        /// Delete the data directory first.
        #[arg(long)]
        fresh: bool,
        /// Bot orders per second (changeable from the UI).
        #[arg(long, default_value_t = 200)]
        bots: u64,
        /// Stop after this many seconds and print a summary.
        #[arg(long)]
        duration: Option<u64>,
    },
    /// Run one role (the launcher starts these; systemd does on GCP).
    Node {
        #[command(flatten)]
        common: Common,
        #[arg(long, required_unless_present = "from_metadata")]
        role: Option<Node>,
        /// Take the role, hosts and KMS key from GCE instance metadata (the
        /// locked TD image, which has no other way in).
        #[arg(long)]
        from_metadata: bool,
        /// Running from the locked image: RTMR3 stays zero.
        #[arg(long)]
        measured_image: bool,
    },
    /// Inspect a TD's evidence as the KMS kept it (`evidence-td-N.bin`):
    /// replay the boot event log against the quoted registers and list what
    /// was measured. With `--uki`, also find that unified kernel image's
    /// Authenticode digest among the boot applications.
    Evidence {
        file: PathBuf,
        #[arg(long)]
        uki: Option<PathBuf>,
    },
    /// What a built image's boot measures: the UKI's Authenticode digest,
    /// its sections' digests, and the boot disk's GPT event digest. Writes
    /// image.json for the deploy.
    ImageMeasure {
        #[arg(long)]
        uki: PathBuf,
        /// The first MiB of the boot disk.
        #[arg(long)]
        gpt: Option<PathBuf>,
        #[arg(long, default_value = "")]
        name: String,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Check TDs' evidence (as the KMS kept it) against an image's expected
    /// measurements and the policy's TCB rules, and record the RTMR0 values
    /// and image registers they establish in approved.json.
    Approve {
        evidence: Vec<PathBuf>,
        #[arg(long)]
        image: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        approved: PathBuf,
    },
    /// Run only the gateway, bots and UI, against nodes started elsewhere.
    Gateway {
        #[command(flatten)]
        common: Common,
        #[arg(long, default_value_t = 200)]
        bots: u64,
        /// Where the UI listens.
        #[arg(long, default_value = "127.0.0.1:27050")]
        ui: std::net::SocketAddr,
    },
}

fn main() -> ExitCode {
    let r = match Cli::parse().cmd {
        Cmd::Node {
            common,
            role,
            from_metadata,
            measured_image,
        } => node(common, role, from_metadata, measured_image),
        Cmd::Up {
            common,
            fresh,
            bots,
            duration,
        } => common.devnet().and_then(|d| up(d, fresh, bots, duration)),
        Cmd::Approve {
            evidence,
            image,
            policy,
            approved,
        } => approve(&evidence, &image, &policy, &approved),
        Cmd::Evidence { file, uki } => evidence(&file, uki.as_deref()),
        Cmd::ImageMeasure { uki, gpt, name, out } => image_measure(&uki, gpt.as_deref(), &name, out.as_deref()),
        Cmd::Gateway { common, bots, ui } => common.devnet().and_then(|d| gateway(d, bots, ui)),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn node(mut common: Common, role: Option<Node>, from_metadata: bool, measured_image: bool) -> std::io::Result<()> {
    let role = if from_metadata {
        let (role, base_port, snapshot_every) = devnet::metadata::configure(&common.data)?;
        common.hosts = Some(common.data.join("hosts.json"));
        common.base_port = base_port.unwrap_or(common.base_port);
        common.snapshot_every = snapshot_every.unwrap_or(common.snapshot_every);
        role.parse().map_err(std::io::Error::other)?
    } else {
        role.expect("clap requires --role")
    };
    let mut d = common.devnet()?;
    d.measured_image = measured_image;
    devnet::run_node(&d, role)
}

fn evidence(file: &std::path::Path, uki: Option<&std::path::Path>) -> std::io::Result<()> {
    use attest::eventlog;
    let e: attest::Evidence = borsh::from_slice(&std::fs::read(file)?)?;
    let m = attest::claimed_measurement(&e).ok_or_else(|| std::io::Error::other("unreadable quote"))?;
    println!("MRTD  {}", attest::hex(&m.mrtd));
    for (i, r) in m.rtmr.iter().enumerate() {
        println!("RTMR{i} {}", attest::hex(r));
    }
    let attest::Evidence::Tdx {
        endorsement, event_log, ..
    } = &e
    else {
        println!("mock evidence");
        return Ok(());
    };
    match attest::endorsement::verify(
        endorsement,
        attest::endorsement::GOOGLE_TCB_ROOT,
        devnet::kms_role::now_secs(),
    ) {
        Ok(en) => println!(
            "firmware: endorsed by Google, svn {}, lists MRTD: {}",
            en.svn,
            en.mrtds.contains(&m.mrtd)
        ),
        Err(err) => println!("firmware: no valid endorsement ({err})"),
    }
    let events = eventlog::parse(event_log).map_err(std::io::Error::other)?;
    let replayed = eventlog::replay(&events);
    for (i, (r, q)) in replayed.iter().zip(&m.rtmr).take(3).enumerate() {
        println!("RTMR{i} replay: {}", if r == q { "matches" } else { "DIFFERS" });
    }
    let uki_digest = uki
        .map(|p| std::fs::read(p).and_then(|b| eventlog::authenticode_sha384(&b).map_err(std::io::Error::other)))
        .transpose()?;
    for ev in &events {
        let mark = if Some(ev.digest) == uki_digest {
            "  <= the UKI"
        } else {
            ""
        };
        println!(
            "  RTMR{} {:<34} {}  {}{mark}",
            ev.rtmr,
            ev.kind_name(),
            attest::hex(&ev.digest[..8]),
            ev.describe()
        );
    }
    if let Some(d) = uki_digest {
        println!("UKI authenticode {}", attest::hex(&d));
    }
    Ok(())
}

fn approve(
    evidence: &[PathBuf],
    image: &std::path::Path,
    policy: &std::path::Path,
    approved: &std::path::Path,
) -> std::io::Result<()> {
    let facts = devnet::approve::ImageFacts::load(image)?;
    let policy = attest::Policy::load(policy)?;
    let now = devnet::kms_role::now_secs();
    let days = (now / 86_400) as i64;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let (y, m, d) = {
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        (yoe + era * 400 + i64::from(m <= 2), m, d)
    };
    let date = format!("{y:04}-{m:02}-{d:02}");
    let mut failed = 0;
    for f in evidence {
        let who = f
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("?")
            .trim_start_matches("evidence-")
            .to_string();
        // Evidence left by a TD that ran an older build may not decode:
        // that TD isn't running this image, so skip it rather than abort.
        let e: attest::Evidence = match borsh::from_slice(&std::fs::read(f)?) {
            Ok(e) => e,
            Err(e) => {
                println!("{who}: skipped: {} doesn't decode ({e}); stale evidence?", f.display());
                continue;
            }
        };
        match devnet::approve::check(&e, &policy, &facts, now) {
            Ok(a) => {
                for line in &a.report {
                    println!("{who}: {line}");
                }
                let changed = devnet::approve::record(approved, &facts, &a, &who, &date)?;
                println!("{who}: approved{}", if changed { " (new)" } else { " (already)" });
            }
            Err(e) => {
                println!("{who}: NOT approved: {e}");
                failed += 1;
            }
        }
    }
    if failed > 0 {
        return Err(std::io::Error::other(format!("{failed} TD(s) not approved")));
    }
    Ok(())
}

fn image_measure(
    uki: &std::path::Path,
    gpt: Option<&std::path::Path>,
    name: &str,
    out: Option<&std::path::Path>,
) -> std::io::Result<()> {
    use attest::eventlog;
    use sha2::{Digest, Sha384};
    let pe = std::fs::read(uki)?;
    let mut sections = serde_json::Map::new();
    for (n, data) in eventlog::pe_sections(&pe).map_err(std::io::Error::other)? {
        sections.insert(n, attest::hex(&Sha384::digest(&data)).into());
    }
    let mut v = serde_json::json!({
        "name": name,
        "uki_authenticode": attest::hex(&eventlog::authenticode_sha384(&pe).map_err(std::io::Error::other)?),
        "uki_sha384": attest::hex(&Sha384::digest(&pe)),
        "sections": sections,
    });
    if let Some(g) = gpt {
        let data = eventlog::gpt_event_data(&std::fs::read(g)?).map_err(std::io::Error::other)?;
        v["gpt_event"] = attest::hex(&Sha384::digest(&data)).into();
    }
    let text = serde_json::to_string_pretty(&v).map_err(std::io::Error::other)?;
    match out {
        Some(p) => std::fs::write(p, text + "\n"),
        None => {
            println!("{text}");
            Ok(())
        }
    }
}

fn up(d: Devnet, fresh: bool, bots: u64, duration: Option<u64>) -> std::io::Result<()> {
    if fresh {
        let _ = std::fs::remove_dir_all(&d.data_dir);
    }
    std::fs::create_dir_all(&d.data_dir)?;
    devnet::write_local_policy(&d)?;
    let sup = Arc::new(Supervisor::new(d.clone(), std::env::current_exe()?));
    sup.start_all()?;
    let gw = Gateway::start(d.clone(), bots)?;
    devnet::http::serve(d.gateway_addr(), gw.clone(), Some(sup.clone()))?;
    println!(
        "devnet up: UI at http://{}  (logs and data in {})",
        d.gateway_addr(),
        d.data_dir.display()
    );
    match duration {
        Some(secs) => {
            std::thread::sleep(Duration::from_secs(secs));
            let snap = devnet::http::snapshot(&gw, Some(&sup));
            println!("{}", serde_json::to_string_pretty(&snap["stats"]).unwrap_or_default());
            println!("{}", serde_json::to_string_pretty(&snap["nodes"]).unwrap_or_default());
            sup.stop_all();
            Ok(())
        }
        None => loop {
            std::thread::sleep(Duration::from_secs(3600));
        },
    }
}

fn gateway(d: Devnet, bots: u64, ui: std::net::SocketAddr) -> std::io::Result<()> {
    let gw = Gateway::start(d, bots)?;
    devnet::http::serve(ui, gw, None)?;
    println!("gateway up: UI at http://{ui}");
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
