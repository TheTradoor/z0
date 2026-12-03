//! Standalone node-side verification time of a payment proof (what every node pays per payment):
//!
//!   verify_bench <v1|d2> <keys dir> <manifest sha3-512> <input> <proof file> [repeats]
//!
//! Loads the pinned suite keys (`SuiteVerifier`, as the node), then times `verify` (decode +
//! statement binding + STARK verification) `repeats` times and prints one JSON line. Threads:
//! `RAYON_NUM_THREADS` (1 = single-threaded). `VERIFY_TRACE=1` prints the verifier's tracing
//! spans with their durations to stderr (batch constraints / stacked reduction / WHIR, the last
//! holding the Merkle openings).
use std::time::Instant;

use payment_air::{
    payment::{parse_transport_input, KeyMode},
    suite::SuiteVerifier,
    PARAMS_ID,
};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 6 {
        eprintln!("usage: verify_bench <v1|d2> <keys dir> <manifest> <input> <proof> [repeats]");
        std::process::exit(2);
    }
    if std::env::var("VERIFY_TRACE").as_deref() == Ok("1") {
        use tracing_subscriber::fmt::format::FmtSpan;
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("openvm_stark_backend=debug"))
            .with_span_events(FmtSpan::CLOSE)
            .with_writer(std::io::stderr)
            .init();
    }
    let mode = if a[1] == "d2" { KeyMode::D2 } else { KeyMode::V1 };
    let repeats: usize = a.get(6).map(|r| r.parse().unwrap()).unwrap_or(3);
    let t = Instant::now();
    let v = SuiteVerifier::load(std::path::Path::new(&a[2]), &a[3], mode, 20).expect("suite keys");
    let load_s = t.elapsed().as_secs_f64();
    let input = std::fs::read(&a[4]).expect("input");
    let fields = parse_transport_input(&input).expect("input");
    let shape = fields.shape();
    let proof = std::fs::read(&a[5]).expect("proof");
    let mut times = vec![];
    for _ in 0..repeats {
        let t = Instant::now();
        v.verify(&fields.statement, &proof, &fields.context).expect("the proof verifies");
        times.push(t.elapsed().as_secs_f64());
    }
    times.sort_by(f64::total_cmp);
    let threads = std::env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| "all".into());
    println!(
        "{{\"params_id\":\"{PARAMS_ID}\",\"shape\":\"{}x{}\",\"proof_bytes\":{},\"threads\":\"{threads}\",\"key_load_s\":{load_s:.3},\"verify_min_s\":{:.3},\"verify_median_s\":{:.3},\"repeats\":{repeats}}}",
        shape.n_in,
        shape.n_out,
        proof.len(),
        times[0],
        times[times.len() / 2]
    );
}
