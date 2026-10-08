//! `kms-identity`: LMS identity operations, printing hex. The Solidity tests
//! call it through Foundry's `ffi`, so the registry is tested against this
//! signer, not just its own vectors.
//!
//!   kms-identity pubkey  --params h10w4 --seed <hex32> --id <hex16>
//!   kms-identity sign    --params h10w4 --seed <hex32> --id <hex16> --leaf 3 --message <hex>
//!   kms-identity digest  --chain-id 31337 --registry <addr> --node 1 --kind post --epoch 7 --payload <hex32>
//!   kms-identity rotation-payload --scheme 1 --key <hex>
//!   kms-identity ecdsa-address --secret <hex32>
//!   kms-identity ecdsa-sign    --secret <hex32> --digest <hex32>

use clap::{Parser, Subcommand};
use kms_identity::lms::{LmsType, OtsType, PrivateKey};
use kms_identity::message::{self, Context, Kind};
use kms_identity::{hex, unhex};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args)]
struct KeyArgs {
    /// h5w1 … h25w8.
    #[arg(long, default_value = "h10w4")]
    params: String,
    #[arg(long)]
    seed: String,
    #[arg(long)]
    id: String,
}

#[derive(Subcommand)]
enum Cmd {
    Pubkey {
        #[command(flatten)]
        key: KeyArgs,
    },
    Sign {
        #[command(flatten)]
        key: KeyArgs,
        #[arg(long)]
        leaf: u64,
        #[arg(long)]
        message: String,
    },
    Digest {
        #[arg(long)]
        chain_id: u64,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        node: u32,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        epoch: u64,
        #[arg(long)]
        payload: String,
    },
    RotationPayload {
        #[arg(long)]
        scheme: u16,
        #[arg(long)]
        key: String,
    },
    EcdsaAddress {
        #[arg(long)]
        secret: String,
    },
    EcdsaSign {
        #[arg(long)]
        secret: String,
        #[arg(long)]
        digest: String,
    },
}

fn fixed<const N: usize>(s: &str) -> Result<[u8; N], String> {
    unhex(s)?.try_into().map_err(|_| format!("expected {N} bytes"))
}

fn key(a: &KeyArgs) -> Result<PrivateKey, String> {
    let p = a.params.to_lowercase();
    let (h, w) = p
        .strip_prefix('h')
        .and_then(|r| r.split_once('w'))
        .ok_or("params: like h10w4")?;
    let lms = LmsType::from_code(match h {
        "5" => 5,
        "10" => 6,
        "15" => 7,
        "20" => 8,
        "25" => 9,
        _ => return Err("h: 5, 10, 15, 20 or 25".into()),
    })
    .expect("listed");
    let ots = OtsType::from_code(match w {
        "1" => 1,
        "2" => 2,
        "4" => 3,
        "8" => 4,
        _ => return Err("w: 1, 2, 4 or 8".into()),
    })
    .expect("listed");
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    Ok(PrivateKey::generate(lms, ots, fixed(&a.id)?, fixed(&a.seed)?, threads))
}

fn run(cmd: Cmd) -> Result<Vec<u8>, String> {
    Ok(match cmd {
        Cmd::Pubkey { key: k } => key(&k)?.public_key().to_vec(),
        Cmd::Sign { key: k, leaf, message } => key(&k)?.sign_at(leaf, &unhex(&message)?, None)?,
        Cmd::Digest {
            chain_id,
            registry,
            node,
            kind,
            epoch,
            payload,
        } => {
            let kind = match kind.as_str() {
                "post" => Kind::Post,
                "rotate" => Kind::Rotate,
                "rekey" => Kind::Rekey,
                _ => return Err("kind: post, rotate or rekey".into()),
            };
            let ctx = Context {
                chain_id,
                registry: fixed(&registry)?,
            };
            message::digest(&ctx, node, kind, epoch, &fixed(&payload)?).to_vec()
        }
        Cmd::RotationPayload { scheme, key } => message::rotation_payload(scheme, &unhex(&key)?).to_vec(),
        Cmd::EcdsaAddress { secret } => kms_identity::ecdsa::EcdsaKey::from_bytes(&fixed(&secret)?)
            .ok_or("invalid secret")?
            .address()
            .to_vec(),
        Cmd::EcdsaSign { secret, digest } => kms_identity::ecdsa::EcdsaKey::from_bytes(&fixed(&secret)?)
            .ok_or("invalid secret")?
            .sign(&fixed(&digest)?)
            .to_vec(),
    })
}

fn main() -> std::process::ExitCode {
    match run(Cli::parse().cmd) {
        Ok(b) => {
            println!("0x{}", hex(&b));
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::from(2)
        }
    }
}
