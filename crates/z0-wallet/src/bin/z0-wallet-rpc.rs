//! z0-wallet-rpc: the exchange wallet API. JSON-RPC over HTTP on localhost with a
//! bearer token; methods in `z0_wallet::wallet_rpc`. See docs/exchanges.md.
//!
//! The wallet passphrase is read once at start (`--passphrase-env` / `--passphrase-file`); a
//! full wallet's spending keys are then held in memory for `transfer` (a hot wallet). Run a
//! watch-only wallet file for a deposit-only server. The RPC token is read from `--token-file`
//! or generated into it (mode 0600) when the file does not exist.
//!
//! Proving (`transfer`, `consolidate`): `--prover-kind pa2` with `--pa2-prover` and `--pa2-keys`
//! runs the payment-air prover (`pa2-prover serve`, kept running between proofs). The suite, its
//! kind and its key manifest are read from the node unless given, so a new suite kind (for
//! example the zero-knowledge build, `pa2-d2-pqzk`) needs another `pa2-prover` and key directory
//! and no other change. `--prover-kind openvm` with `--prover`, `--openvm-toml` and `--vmexe` runs
//! the OpenVM prover (suite 1). `auto` (the default) takes whichever is configured.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use zeroize::Zeroizing;

use z0_wallet::store::write_private;
use z0_wallet::wallet_rpc::{prover_from_config, serve, NodeFactory, ProveFn, SuiteCheck, WalletService};
use z0_wallet::{HttpNode, NodeRpc, Pa2Options, ProverConfig, Wallet, WalletError};

#[derive(Parser)]
#[command(name = "z0-wallet-rpc", version, about = "z0 exchange wallet JSON-RPC server")]
struct Cli {
    /// Wallet file (full or watch-only).
    #[arg(long, env = "Z0_WALLET_FILE", default_value = "z0-wallet.json")]
    wallet: PathBuf,
    /// Environment variable holding the wallet passphrase.
    #[arg(long, default_value = "Z0_WALLET_PASSPHRASE")]
    passphrase_env: String,
    /// File holding the wallet passphrase (first line).
    #[arg(long)]
    passphrase_file: Option<PathBuf>,
    /// Listen address (keep it on localhost).
    #[arg(long, default_value = "127.0.0.1:9940")]
    listen: String,
    /// Bearer token file for this server (created with a random token if missing).
    #[arg(long, default_value = "z0-wallet-rpc-token")]
    token_file: PathBuf,
    /// z0d RPC URL.
    #[arg(long, default_value = "http://127.0.0.1:9930")]
    node: String,
    /// z0d RPC token file.
    #[arg(long, default_value = "z0-data/rpc-token")]
    node_token_file: PathBuf,
    /// Which prover `transfer` uses: `pa2` (payment-air, `--pa2-prover` and `--pa2-keys`),
    /// `openvm` (`--prover`, `--openvm-toml`, `--vmexe`) or `auto` (pa2 when configured, else
    /// OpenVM when configured, else transfers are disabled).
    #[arg(long, env = "Z0_PROVER_KIND", default_value = "auto")]
    prover_kind: String,
    /// `z0-openvm-prover` executable.
    #[arg(long, env = "Z0_PROVER")]
    prover: Option<PathBuf>,
    #[arg(long, env = "Z0_OPENVM_TOML")]
    openvm_toml: Option<PathBuf>,
    #[arg(long, env = "Z0_VMEXE")]
    vmexe: Option<PathBuf>,
    /// `pa2-prover` executable (the payment-air prover; the build decides the proof system, so
    /// the zero-knowledge build is another executable here).
    #[arg(long, env = "Z0_PA2_PROVER")]
    pa2_prover: Option<PathBuf>,
    /// The suite's key directory (manifest.txt + verifying keys, as pinned by the node).
    #[arg(long, env = "Z0_PA2_KEYS")]
    pa2_keys: Option<PathBuf>,
    /// Payment suite id. Default: the newest payment-air suite the node accepts in the next block.
    #[arg(long, env = "Z0_PA2_SUITE")]
    pa2_suite: Option<u16>,
    /// Suite kind (`pa2-v1`, `pa2-d2`, `pa2-d2-pqzk`, ...). Default: the node's kind for the suite.
    #[arg(long, env = "Z0_PA2_KIND")]
    pa2_kind: Option<String>,
    /// SHA3-512 of the key manifest. Default: the node's pin (pa2-prover checks the key
    /// directory against it). Give it to pin the keys independently of the node.
    #[arg(long, env = "Z0_PA2_MANIFEST")]
    pa2_manifest: Option<String>,
    /// Proving-key cache directory (default: <keys>/../pa2-cache).
    #[arg(long, env = "Z0_PA2_CACHE")]
    pa2_cache: Option<PathBuf>,
    /// Where the payment-air prover runs: `auto` (the graphics card when the shape fits its
    /// memory, else the processor), `gpu` or `cpu`.
    #[arg(long, env = "Z0_PROVER_DEVICE")]
    prover_device: Option<String>,
    /// Run the prover at normal priority instead of `nice -n 10`.
    #[arg(long)]
    no_nice: bool,
    /// This machine's prover slot (exclusive `flock` lock file shared by every prover here):
    /// taken before each witness is built and held while proving.
    #[arg(long, env = "Z0_PROVER_SLOT")]
    prover_slot: Option<PathBuf>,
}

/// The prover the options describe: what proves, the payment suite of its proofs, the check
/// against the node before each proof, and a line for the start-up message. `None`: no prover.
type Prover = (ProveFn, u16, Option<SuiteCheck>, String);

fn prover(cli: &Cli, node: &NodeFactory) -> Result<Option<Prover>, WalletError> {
    let bad = |m: String| WalletError::Format(m);
    let openvm = cli.prover.is_some() && cli.openvm_toml.is_some() && cli.vmexe.is_some();
    let kind = match cli.prover_kind.as_str() {
        "auto" if cli.pa2_prover.is_some() => "pa2",
        "auto" if openvm => "openvm",
        "auto" => return Ok(None),
        k @ ("pa2" | "openvm") => k,
        other => return Err(bad(format!("--prover-kind must be auto, pa2 or openvm, not `{other}`"))),
    };
    let mut cfg = if kind == "pa2" {
        let exe = cli.pa2_prover.clone().ok_or_else(|| bad("--prover-kind pa2 needs --pa2-prover (or Z0_PA2_PROVER)".into()))?;
        let keys = cli.pa2_keys.clone().ok_or_else(|| bad("--prover-kind pa2 needs --pa2-keys (or Z0_PA2_KEYS)".into()))?;
        let options = Pa2Options { exe, keys, cache: cli.pa2_cache.clone(), suite: cli.pa2_suite, kind: cli.pa2_kind.clone(), manifest_sha3_512: cli.pa2_manifest.clone() };
        let pa2 = options.resolve(node().as_mut()).map_err(|e| if options.needs_node() { bad(format!("reading the payment suite from z0d: {e} (or pass --pa2-suite, --pa2-kind and --pa2-manifest)")) } else { e })?;
        ProverConfig::pa2(pa2)
    } else {
        match (&cli.prover, &cli.openvm_toml, &cli.vmexe) {
            (Some(p), Some(t), Some(v)) => ProverConfig::new(p.clone(), t.clone(), v.clone()),
            _ => return Err(bad("--prover-kind openvm needs --prover, --openvm-toml and --vmexe".into())),
        }
    };
    cfg.device = cli.prover_device.clone();
    if cli.no_nice {
        cfg.nice = None;
    }
    cfg.check()?;
    let what = match &cfg.pa2 {
        Some(p) => format!("payment-air prover, suite {} ({})", p.suite, p.kind),
        None => "OpenVM prover, suite 1".to_string(),
    };
    let (prove, suite, check) = prover_from_config(cfg);
    // Fail at start, not at the first withdrawal, when the node is up and disagrees. A node that
    // does not answer yet is not an error here: the check runs again before every proof.
    if let Some(check) = &check {
        match check(node().as_mut()) {
            Ok(()) => {}
            Err(WalletError::Node(e)) => eprintln!("z0-wallet-rpc: warning: could not compare the payment suite with z0d yet ({e}); it is checked before every proof"),
            Err(e) => return Err(e),
        }
    }
    Ok(Some((prove, suite, check, what)))
}

fn run(cli: &Cli) -> Result<(), WalletError> {
    if !cli.listen.starts_with("127.0.0.1:") && !cli.listen.starts_with("localhost:") && !cli.listen.starts_with("[::1]:") {
        eprintln!("z0-wallet-rpc: warning: listening on {} (not localhost); put TLS and a firewall in front of it", cli.listen);
    }
    let pass = match &cli.passphrase_file {
        Some(p) => Zeroizing::new(std::fs::read_to_string(p)?),
        None => Zeroizing::new(std::env::var(&cli.passphrase_env).map_err(|_| WalletError::Keys(format!("no passphrase: set {} or pass --passphrase-file", cli.passphrase_env)))?),
    };
    let pass = Zeroizing::new(pass.lines().next().unwrap_or("").to_string());
    let wallet = Wallet::open(&cli.wallet, pass.as_bytes())?;
    let keys = if wallet.is_watch_only() { None } else { Some(wallet.unlock(pass.as_bytes())?) };
    drop(pass);

    let token = match std::fs::read_to_string(&cli.token_file) {
        Ok(t) => Zeroizing::new(t.trim().to_string()),
        Err(_) => {
            let mut b = [0u8; 32];
            getrandom::fill(&mut b).map_err(|_| WalletError::Keys("operating system entropy unavailable".into()))?;
            let t = Zeroizing::new(hex::encode(b));
            write_private(&cli.token_file, t.as_bytes())?;
            eprintln!("z0-wallet-rpc: wrote a new RPC token to {}", cli.token_file.display());
            t
        }
    };
    if token.len() < 16 {
        return Err(WalletError::Keys("RPC token too short (16 characters minimum)".into()));
    }
    let node_token = Zeroizing::new(std::fs::read_to_string(&cli.node_token_file)?);
    let (url, nt) = (cli.node.clone(), node_token.trim().to_string());
    let node: NodeFactory = Arc::new(move || Box::new(HttpNode::new(&url, &nt)) as Box<dyn NodeRpc>);

    let watch = keys.is_none();
    // A watch-only wallet never proves: its prover options are not even read.
    let prover = if watch { None } else { prover(cli, &node)? };
    let how = match &prover {
        _ if watch => String::new(),
        Some((_, _, _, what)) => format!(", {what}"),
        None => ", transfers disabled: no prover configured".to_string(),
    };
    let (prove_fn, suite, check) = match prover {
        Some((p, s, c, _)) => (Some(p), s, c),
        None => (None, 1, None),
    };
    let service = Arc::new(
        WalletService::new(wallet, cli.wallet.clone(), keys, node, prove_fn)
            .with_suite(suite, check)
            .with_slot(z0_wallet::prover_slot::ProverSlot { path: cli.prover_slot.clone() }),
    );
    eprintln!("z0-wallet-rpc: serving {} on http://{} ({}{how})", cli.wallet.display(), cli.listen, if watch { "watch-only" } else { "hot wallet" });
    serve(service, &cli.listen, &token)?;
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("z0-wallet-rpc: {e}");
            ExitCode::FAILURE
        }
    }
}
