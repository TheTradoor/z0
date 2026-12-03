//! `pa2-prover`: the wallet's payment-air prover process (DESIGN section 17).
//!
//! ```text
//! pa2-prover prove --kind <pa2-v1|pa2-d2|pa2-v1-pqzk|pa2-d2-pqzk> --keys <dir> --manifest <sha3-512 hex> --cache <dir>
//!                  --input <file> --out <file>
//! pa2-prover serve --kind <pa2-v1|pa2-d2|pa2-v1-pqzk|pa2-d2-pqzk> --keys <dir> --manifest <sha3-512 hex> --cache <dir> [--device auto|cpu]
//! pa2-prover binding --kind <pa2-v1|pa2-d2|pa2-v1-pqzk|pa2-d2-pqzk> --public-key <hex>
//! pa2-prover info
//! ```
//!
//! `serve` is the session mode the wallet starts and owns: requests on stdin, answers on stdout
//! (`Prover::serve`; no network port). The manifest pin is checked before the ready line, the
//! last shape's loaded key stays in memory between proofs, and the server exits when the wallet
//! closes its stdin.
//!
//! `prove` reads the private prover input (`encode_private_transport_input` bytes; it carries the
//! ledger context the payment is proven against), proves it with the CPU engine, verifies the
//! proof against the pinned key of its shape, and writes the encoded proof to `--out`. Progress
//! goes to stdout as one JSON object per line (`{"phase": .., "elapsed_s": ..}`, no secrets);
//! the last line is `{"phase":"done", ...}` or `{"error": ..}` (exit status 1). The input file
//! belongs to the caller, which zeroes and removes it.
//!
//! `binding` prints `{"binding":"<hex>"}`: the 64-byte owner key binding the suite kind proves
//! for an ML-DSA-87 public key (`pa2-v1`: SHA3-512 of the key; `pa2-d2`: the d2 binding). A
//! wallet puts it into its version 3 capability. Public data in, public data out; no keys
//! directory is needed.
//!
//! `info` prints the build (`backend`, `zeroize_on_free`, `params_id`) as one JSON line; a GPU
//! build reports `"backend":"cuda"` and must report `"zeroize_on_free":true` (DESIGN 17.3).

use std::path::PathBuf;

use payment_air::{
    payment::parse_transport_input,
    prover::Prover,
};

pub use payment_air::PARAMS_ID;

fn arg(args: &[String], name: &str) -> Result<String, String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned().ok_or_else(|| format!("missing {name}"))
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn kind(args: &[String]) -> Result<payment_air::payment::KeyMode, String> {
    let kind = arg(args, "--kind")?;
    payment_air::suite::kind_mode(&kind).ok_or_else(|| {
        let kinds: Vec<&str> = payment_air::suite::KINDS.iter().map(|(k, _)| *k).collect();
        format!("unknown --kind {kind} (this build proves {})", kinds.join(", "))
    })
}

fn binding(args: &[String]) -> Result<(), String> {
    let mode = kind(args)?;
    let hex = arg(args, "--public-key")?;
    let nib = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let pk: Vec<u8> = (hex.len() % 2 == 0)
        .then(|| hex.as_bytes().chunks(2).map(|p| Some(nib(p[0])? << 4 | nib(p[1])?)).collect::<Option<Vec<u8>>>())
        .flatten()
        .ok_or("--public-key is not hex")?;
    let b = payment_air::prover::owner_binding(mode, &pk)?;
    println!("{{\"binding\":\"{}\"}}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
    Ok(())
}

fn prover(args: &[String]) -> Result<Prover, String> {
    let mode = kind(args)?;
    let p = Prover {
        keys: PathBuf::from(arg(args, "--keys")?),
        manifest_sha3_512: arg(args, "--manifest")?,
        mode,
        cache: PathBuf::from(arg(args, "--cache")?),
        log_stacked_height: 20,
    };
    Ok(p)
}

fn serve(args: &[String]) -> Result<(), String> {
    let p = prover(args)?;
    // this build has no GPU engine: `--device auto` and `cpu` serve on the CPU, `gpu` is refused
    match args.iter().position(|a| a == "--device").and_then(|i| args.get(i + 1)).map(String::as_str) {
        None | Some("auto") | Some("cpu") => {}
        Some("gpu") => return Err("this pa2-prover is the CPU build; --device gpu needs the CUDA build".into()),
        Some(d) => return Err(format!("unknown --device {d} (auto, gpu or cpu)")),
    }
    let ready = format!("{{\"ready\":true,\"backend\":\"cpu\",\"device\":\"cpu\",\"zeroize_on_free\":false,\"params_id\":{}}}", json_str(PARAMS_ID));
    let engine = payment_air::engine(p.log_stacked_height);
    p.serve(&engine, &mut |_, t| t, &ready, &mut std::io::stdin().lock(), &mut std::io::stdout().lock())
}

fn prove(args: &[String]) -> Result<(), String> {
    let p = prover(args)?;
    let input_path = PathBuf::from(arg(args, "--input")?);
    let out = PathBuf::from(arg(args, "--out")?);
    let input = zeroize_on_drop(std::fs::read(&input_path).map_err(|e| format!("{}: {e}", input_path.display()))?);
    let fields = parse_transport_input(&input.0).ok_or("the input is not a supported payment input")?;
    let ctx = fields.context.clone();
    let shape = fields.shape();
    drop(fields);
    println!("{{\"phase\":\"start\",\"elapsed_s\":0,\"shape\":\"{}x{}\"}}", shape.n_in, shape.n_out);
    let proof = p.prove(&input.0, &ctx, &mut |e| println!("{{\"phase\":{},\"elapsed_s\":{:.3}}}", json_str(e.phase), e.elapsed_s))?;
    let tmp = out.with_extension("tmp");
    std::fs::write(&tmp, &proof).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &out).map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(())
}

struct Zeroed(Vec<u8>);
impl Drop for Zeroed {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(|b| *b = 0);
    }
}
fn zeroize_on_drop(v: Vec<u8>) -> Zeroed {
    Zeroed(v)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let r = match args.get(1).map(String::as_str) {
        Some("prove") => prove(&args),
        Some("serve") => serve(&args),
        Some("binding") => binding(&args),
        Some("info") => {
            println!(
                "{{\"name\":\"pa2-prover\",\"version\":{},\"backend\":\"cpu\",\"zeroize_on_free\":false,\"params_id\":{}}}",
                json_str(env!("CARGO_PKG_VERSION")),
                json_str(PARAMS_ID)
            );
            Ok(())
        }
        _ => Err("usage: pa2-prover prove --kind <pa2-v1|pa2-d2|pa2-v1-pqzk|pa2-d2-pqzk> --keys <dir> --manifest <hex> --cache <dir> --input <file> --out <file> | pa2-prover serve --kind <k> --keys <dir> --manifest <hex> --cache <dir> [--device auto|cpu] | pa2-prover binding --kind <k> --public-key <hex> | pa2-prover info".into()),
    };
    if let Err(e) = r {
        println!("{{\"error\":{}}}", json_str(&e));
        std::process::exit(1);
    }
}
