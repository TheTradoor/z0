//! Export the `SA2-V1` verifying keys: `export_keys <out dir> <program>=<fixture> ...`, e.g.
//! `attest=bench/fixtures/attest.bin exit=bench/fixtures/exit.bin create1=bench/fixtures/create1.bin`.
//!
//! A fixture is any valid input of the program (the differential tests write them);
//! it is used only to build the program's AIR list, which does not depend on the witness. Keygen
//! is deterministic, so a second export from the same build reproduces the same key digests.
//! Writes `<dir>/vk_<program>.bin` and `<dir>/manifest.txt`, and prints the manifest digest (the
//! network.json pin). One program at a time (peak memory is one program's keygen).
//!
//! `--params <epoch_blocks>,<reward_maturity_blocks>` (before the out dir) fixes another relation
//! parameter set than the dev's (e.g. `--params 2880,20160` for mainnet): the manifest gets a
//! first line `params 2880 20160`. The key files do not depend on it (neither constant is in the
//! AIRs), so the key digests equal the dev export's; only the manifest, and so the pin, differ.
//!
//! `--d2` (after `--note`, before the out dir): the bond creation programs prove the d2 owner
//! binding of their inputs (version 3 capabilities under a `pa2-d2...` payment suite); the
//! manifest gets the line `binding d2` and the `create<n>` fixtures must hold d2-bound notes
//! (`tests/create_air.rs` writes `bench/fixtures/note3/d2-create<n>.bin`). The attestation and
//! exit keys are those of the v1 export.

use openvm_stark_backend::StarkEngine;
use stake_air::suite::{params_line, StakeProgram, MANIFEST};
use z0_stake::StakeParams;

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut params = StakeParams::DEV;
    if args.first().map(String::as_str) == Some("--params") {
        let v = args.get(1).expect("--params <epoch_blocks>,<reward_maturity_blocks>").clone();
        let (e, m) = v.split_once(',').expect("--params <epoch_blocks>,<reward_maturity_blocks>");
        params = StakeParams { epoch_blocks: e.parse().expect("epoch_blocks"), reward_maturity_blocks: m.parse().expect("reward_maturity_blocks"), note_version: 2 };
        args.drain(..2);
    }
    // `--note 3`: keys for a chain with note version 3. The exit and creation fixtures must
    // then hold version 3 notes (the differential tests write them under STAKE_NOTE=3).
    if args.first().map(String::as_str) == Some("--note") {
        params = params.with_note_version(args.get(1).expect("--note <2|3>").parse().expect("--note <2|3>"));
        args.drain(..2);
    }
    let mut mode = stake_air::create::KeyMode::V1;
    if args.first().map(String::as_str) == Some("--d2") {
        mode = stake_air::create::KeyMode::D2;
        args.drain(..1);
    }
    assert!(params.is_valid(), "invalid relation parameters");
    let (out, specs) = args.split_first().expect("usage: export_keys [--params E,M] [--note 2|3] [--d2] <out dir> <program>=<fixture> ...");
    let out = std::path::PathBuf::from(out);
    std::fs::create_dir_all(&out).unwrap();
    let mut manifest = params_line(&params).unwrap_or_default();
    manifest.push_str(stake_air::suite::binding_line(mode).unwrap_or_default());
    for spec in specs {
        let (name, fixture) = spec.split_once('=').expect("<program>=<fixture>");
        let program = StakeProgram::parse(name).unwrap_or_else(|| panic!("unknown program {name}"));
        let bytes = std::fs::read(fixture).unwrap_or_else(|e| panic!("{fixture}: {e}"));
        assert_eq!(StakeProgram::of_input(&bytes), Some(program), "{fixture} is not a {name} input");
        let kind = match program {
            StakeProgram::Attest => "attest",
            StakeProgram::Exit => "exit",
            StakeProgram::Create(_) => "create",
            StakeProgram::Unbond => "unbond",
        };
        let w = stake_air::bench::workload_m(kind, fixture, &params, mode);
        let t = std::time::Instant::now();
        let (_, vk) = payment_air::keygen(&payment_air::engine(20), &w.airs);
        let vk_bytes = payment_air::suite::encode_vk(&vk);
        let file = format!("vk_{}.bin", program.name());
        std::fs::write(out.join(&file), &vk_bytes).unwrap();
        let line = format!("{} {} {file}\n", program.name(), payment_air::suite::sha3_hex(&vk_bytes));
        eprintln!("{name}: {} AIRs, {} bytes, keygen {:.1} s", vk.inner.per_air.len(), vk_bytes.len(), t.elapsed().as_secs_f64());
        manifest.push_str(&line);
    }
    std::fs::write(out.join(MANIFEST), &manifest).unwrap();
    println!("{}", payment_air::suite::sha3_hex(manifest.as_bytes()));
}
