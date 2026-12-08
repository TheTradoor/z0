//! Time the steps of a sign-in: `signin_timing <wallet file> <node url>...`.
//! Creates the wallet (default Argon2id cost, passphrase from Z0_PASS) when the file is absent.

use std::path::PathBuf;
use std::time::Instant;

use z0_wallet::{KdfParams, NodeChoice, Wallet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path = PathBuf::from(args.next().ok_or("wallet file")?);
    let urls: Vec<String> = args.collect();
    let pass = std::env::var("Z0_PASS").unwrap_or_else(|_| "a timing passphrase".into());
    let kdf = KdfParams::default();
    println!("kdf: m_cost {} KiB, t_cost {}, p_cost {}", kdf.m_cost_kib, kdf.t_cost, kdf.p_cost);
    if !path.exists() {
        let t = Instant::now();
        let exe = PathBuf::from(std::env::var_os("Z0_PA2_PROVER").ok_or("Z0_PA2_PROVER")?);
        let kind = z0_wallet::AddressForm::main().binding.unwrap_or_default();
        let bind = |pk: &[u8]| z0_wallet::prover::owner_binding(&exe, &kind, pk);
        let form = z0_wallet::CapabilityForm::V3(Some((kind.as_str(), &bind)));
        let (w, _) = Wallet::create_with_phrase_as("z0-main", pass.as_bytes(), kdf, form)?;
        w.save_new(&path)?;
        println!("create: {:?}", t.elapsed());
    }
    let size = std::fs::metadata(&path)?.len();
    let t = Instant::now();
    Wallet::open(&path, pass.as_bytes())?;
    println!("open (argon2id + decrypt, {size} bytes): {:?}", t.elapsed());
    let t = Instant::now();
    let (mut wallet, keys) = Wallet::open_with_keys(&path, pass.as_bytes())?;
    println!("open_with_keys: {:?}", t.elapsed());
    if urls.is_empty() {
        return Ok(());
    }
    let t = Instant::now();
    let mut rpc = z0_wallet::connect(&NodeChoice::Public { urls }, None)?;
    println!("connect: {:?}", t.elapsed());
    let t = Instant::now();
    let _ = z0_wallet::node::attach_owner_binder(&mut wallet, &mut rpc, None);
    println!("owner binder: {:?}", t.elapsed());
    let t = Instant::now();
    let rep = z0_wallet::sync(&mut wallet, &mut rpc)?;
    println!("sync ({} blocks, tip {}): {:?}", rep.scanned_blocks, rep.tip_height, t.elapsed());
    let t = Instant::now();
    let r = z0_wallet::receive(&mut wallet, &keys, &mut rpc)?;
    println!("receive ({} blocks, {} notes): {:?}", r.blocks, r.new_notes, t.elapsed());
    let t = Instant::now();
    wallet.save(&path)?;
    println!("save: {:?}", t.elapsed());
    Ok(())
}
