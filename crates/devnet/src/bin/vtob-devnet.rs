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
}

impl Common {
    fn devnet(&self) -> std::io::Result<Devnet> {
        let mut d = Devnet {
            seed: self.seed,
            base_port: self.base_port,
            data_dir: self.data.clone(),
            snapshot_every: self.snapshot_every,
            ..Devnet::default()
        };
        if let Some(h) = &self.hosts {
            d.load_hosts(h).map_err(std::io::Error::other)?;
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
        #[arg(long)]
        role: Node,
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
        Cmd::Node { common, role } => common.devnet().and_then(|d| devnet::run_node(&d, role)),
        Cmd::Up {
            common,
            fresh,
            bots,
            duration,
        } => common.devnet().and_then(|d| up(d, fresh, bots, duration)),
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
