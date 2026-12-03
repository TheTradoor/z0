//! Measure prove time, verify time, proof size and peak RSS.
//!
//! Usage: bench <keccak|sha3|membership|origin> <N permutations> [log_stacked_height]
//!
//! * `keccak`: N Keccak-f permutations, plain p3-keccak-air (no bus) - the raw permutation cost.
//! * `sha3`:   SHA3-512 over private messages through the whole bus layer (blob, assembler,
//!   sponge, digest bytes, Keccak-f), messages totalling exactly N permutations (482-byte
//!   messages = 7 permutations each, as in the plan's profile, plus one filler message).
//! * `membership` / `origin`: one depth-32 path (N ignored).
//!
//! Prints one JSON line. Peak RSS is VmHWM of this process (includes keygen and trace gen).

use std::{sync::Arc, time::Instant};

use eyre::eyre;
use openvm_stark_backend::{
    codec::Encode,
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues},
    p3_field::Field,
    p3_matrix::dense::RowMajorMatrix,
    prover::{AirProvingContext, DeviceDataTransporter, ProvingContext},
    AirRef, PartitionedBaseAir, StarkEngine,
};
use p3_keccak_air::KeccakAir;
use payment_air::{
    engine,
    program::{build, evaluate, Program, Witness},
    programs::{hash_messages, membership, membership_witness, origin, origin_witness},
    sponge::{RATE_SHA3_512, SHA3_DOMAIN},
    F, SC,
};
use rand::{rngs::StdRng, Rng, SeedableRng};

struct PlainKeccak(KeccakAir);
impl<T> BaseAir<T> for PlainKeccak {
    fn width(&self) -> usize {
        BaseAir::<T>::width(&self.0)
    }
}
impl<T: Field> BaseAirWithPublicValues<T> for PlainKeccak {}
impl<T: Field> PartitionedBaseAir<T> for PlainKeccak {}
impl<AB: AirBuilder> Air<AB> for PlainKeccak {
    fn eval(&self, builder: &mut AB) {
        self.0.eval(builder);
    }
}

fn vm_hwm_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
        })
        .unwrap_or(0)
}

/// user + system CPU seconds of this process so far (from /proc/self/stat, clock ticks = 100 Hz).
fn cpu_s() -> f64 {
    let s = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let after = s.rsplit_once(')').map(|(_, r)| r).unwrap_or("");
    let f: Vec<&str> = after.split_whitespace().collect();
    let tick = |i: usize| f.get(i).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
    // fields after ')' start at index 0 = state; utime = 11, stime = 12
    (tick(11) + tick(12)) / 100.0
}

/// A depth-32 membership or origin path with random data (the root is computed natively by the
/// program; tests check it against z0-relation).
fn merkle_case(mode: &str, rng: &mut StdRng) -> (Program, Witness) {
    let mut r64 = || {
        let mut a = [0u8; 64];
        rng.fill(&mut a[..]);
        a
    };
    let sibs: Vec<[u8; 64]> = (0..32).map(|_| r64()).collect();
    let chain = [7u8; 32];
    let leaf = r64();
    if mode == "membership" {
        let (p, ids) = membership(32);
        let w0 = membership_witness(&ids, chain, leaf, 12345, &sibs, [0; 64]);
        let root: [u8; 64] = evaluate(&p, &w0).vals[ids.root as usize][..64].try_into().unwrap();
        (p, membership_witness(&ids, chain, leaf, 12345, &sibs, root))
    } else {
        let (p, ids) = origin(32);
        let record = [3u8; payment_air::programs::ORIGIN_RECORD_BYTES];
        let w0 = origin_witness(&ids, chain, &record, 12345, 1 << 20, &sibs, [0; 64]);
        let root: [u8; 64] = evaluate(&p, &w0).vals[ids.root as usize][..64].try_into().unwrap();
        (p, origin_witness(&ids, chain, &record, 12345, 1 << 20, &sibs, root))
    }
}

fn main() -> eyre::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("sha3").to_string();
    let n: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(64);
    let log_stacked: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(20);
    let mut rng = StdRng::seed_from_u64(42);
    if std::env::var_os("BENCH_TRACE").is_some() {
        openvm_stark_sdk::utils::setup_tracing();
    }

    let t0 = Instant::now();
    let (airs, traces): (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) = match mode.as_str() {
        "keccak" => {
            let inputs: Vec<[u64; 25]> = (0..n).map(|_| rng.random()).collect();
            let t = p3_keccak_air::generate_trace_rows::<F>(inputs, 0);
            (vec![Arc::new(PlainKeccak(KeccakAir {})) as AirRef<SC>], vec![(t, vec![])])
        }
        "sha3" => {
            // SHA3-512 over private messages through the full bus layer (blob, assembler,
            // sponge, digest bytes, Keccak-f): 482-byte messages = 7 permutations each.
            let mut lens = vec![482usize; n / 7];
            if n % 7 > 0 {
                lens.push(72 * (n % 7) - 1);
            }
            let (p, ins, _) = hash_messages(RATE_SHA3_512, SHA3_DOMAIN, &lens, 1);
            let mut w = Witness::default();
            for (o, &len) in ins.iter().zip(&lens) {
                w.bytes.insert(*o, (0..len).map(|_| rng.random()).collect());
            }
            let b = build(&p, &evaluate(&p, &w));
            (b.airs, b.traces)
        }
        "membership" | "origin" => {
            let (p, w) = merkle_case(&mode, &mut rng);
            let b = build(&p, &evaluate(&p, &w));
            (b.airs, b.traces)
        }
        "ntt-dsa" | "ntt-kem" => {
            let (mp, trs) = payment_air::ntt::payment_transforms(&mode[4..], 42);
            payment_air::ntt::build_ntt(mp, &trs)
        }
        "d2" => payment_air::d2air::bench_d2(42),
        "payment" => payment_air::payment::bench_payment("bench/fixtures/payment_v1.bin", payment_air::payment::KeyMode::V1),
        "payment-d2" => payment_air::payment::bench_payment("bench/fixtures/payment_d2.bin", payment_air::payment::KeyMode::D2),
        "gcm" => payment_air::aes_air::bench_gcm(),
        "kem" => payment_air::kem_air::bench_kem("bench/fixtures/mlkem1024_ek.bin"),
        "mldsa" => payment_air::mldsa_air::bench_mldsa("bench/fixtures/mldsa87_case.bin"),
        _ => return Err(eyre!("mode must be keccak, sha3, membership, origin, ntt-dsa or ntt-kem")),
    };
    let tracegen_s = t0.elapsed().as_secs_f64();
    let heights: Vec<usize> = traces.iter().map(|(t, _)| t.values.len() / t.width).collect();
    let widths: Vec<usize> = traces.iter().map(|(t, _)| t.width).collect();
    let cells: usize = heights.iter().zip(&widths).map(|(h, w)| h * w).sum();

    let eng = engine(log_stacked);
    let t1 = Instant::now();
    let (pk, vk) = eng.keygen(&airs);
    let d_pk = eng.device().transport_pk_to_device(&pk);
    let keygen_s = t1.elapsed().as_secs_f64();
    if std::env::var_os("BENCH_PROFILE").is_some() {
        // per-AIR profile: name, height, width, interactions, interaction rows (height x interactions)
        let (mut tot_cells, mut tot_ir, mut tot_cols) = (0usize, 0usize, 0usize);
        for (i, a) in airs.iter().enumerate() {
            let sc = &vk.inner.per_air[i].symbolic_constraints;
            let k = sc.interactions.len();
            let ncons = sc.constraints.constraint_idx.len();
            let nodes = sc.constraints.nodes.len();
            let msg: usize = sc.interactions.iter().map(|x| x.message.len() + 1).sum();
            let pw = vk.inner.per_air[i].params.width.preprocessed.unwrap_or(0);
            tot_cols += widths[i] + pw;
            let h = heights[i];
            tot_cells += h * widths[i];
            tot_ir += h * k;
            eprintln!("AIR {i:>2} {:<40} h=2^{:<2} w={:<5} int={:<4} cons={:<5} nodes={:<6} msg={:<6} cells={:<10} int_rows={:<8} work={}", a.name(), h.trailing_zeros(), widths[i], k, ncons, nodes, msg, h * widths[i], h * k, h.max(16) * (nodes + msg));
        }
        let snd = openvm_stark_backend::soundness::SoundnessCalculator::calculate_from_vk(&vk);
        eprintln!("SOUNDNESS {snd:?}");
        eprintln!("TOTAL airs={} cols={tot_cols} cells={tot_cells} interaction_rows={tot_ir}", airs.len());
    }

    let ctx = ProvingContext::new(
        traces.into_iter().map(|(t, pv)| AirProvingContext::simple(t, pv)).enumerate().collect(),
    );
    let c2 = cpu_s();
    let t2 = Instant::now();
    let proof = eng.prove(&d_pk, ctx).map_err(|e| eyre!("prover: {e:?}"))?;
    let prove_s = t2.elapsed().as_secs_f64();
    let prove_cpu_s = cpu_s() - c2;

    let t3 = Instant::now();
    eng.verify(&vk, &proof).map_err(|e| eyre!("verifier: {e}"))?;
    let verify_s = t3.elapsed().as_secs_f64();
    let proof_bytes = proof.encode_to_vec()?.len();

    println!(
        "{{\"mode\":\"{mode}\",\"n\":{n},\"log_stacked\":{log_stacked},\"heights\":{heights:?},\"widths\":{widths:?},\"cells\":{cells},\"tracegen_s\":{tracegen_s:.3},\"keygen_s\":{keygen_s:.3},\"prove_s\":{prove_s:.3},\"prove_cpu_s\":{prove_cpu_s:.2},\"verify_s\":{verify_s:.4},\"proof_bytes\":{proof_bytes},\"peak_rss_mb\":{}}}",
        vm_hwm_kb() / 1024
    );
    Ok(())
}
