//! z0 fork: parameter exploration for the PQ128 target (docs/zk-engine-plan.md, section 4).
//!
//! Runs the upstream soundness calculator (proven round-by-round bounds, unique decoding, NO
//! grinding credit: every `*_pow_bits` is 0) for candidate challenge-field sizes and RBR targets.
//! Prints a table; asserts nothing about the protocol. Run with:
//!   cargo test --release -p openvm-stark-backend --test z0_pq_params -- --ignored --nocapture
use openvm_stark_backend::{
    interaction::LogUpSecurityParameters, soundness::SoundnessCalculator, SystemParams,
    WhirProximityStrategy,
};

const BABYBEAR_P: f64 = 2013265921.0;

fn params(log_blowup: usize, target_bits: usize, max_interaction_count: u32) -> SystemParams {
    // App-layer shape of the z0 OpenVM prover: l_skip 4, log stacked height 20, k_whir 4,
    // w_stack 2048, max constraint degree 3.
    SystemParams::new(
        log_blowup,
        4,
        16,
        2048,
        4, // log final poly len: 4 WHIR rounds of k = 4
        0,
        0,
        WhirProximityStrategy::UniqueDecoding,
        target_bits,
        LogUpSecurityParameters {
            max_interaction_count,
            log_max_message_length: 7,
            pow_bits: 0,
        },
        3,
        0,
        4,
    )
}

#[test]
#[ignore]
fn z0_pq128_parameter_table() {
    println!(
        "| EF degree | field bits | RBR target | log_blowup | WHIR queries (per round) | total queries | logup | zerocheck | batching | stacked | gkr | whir | min |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    for (deg, target, count) in [
        (4usize, 128usize, 1u32 << 30),
        (5, 128, 1 << 30),
        (6, 128, 1 << 30),
        (8, 260, 1 << 30),
        (10, 260, 1 << 30),
    ] {
        let field_bits = deg as f64 * BABYBEAR_P.log2();
        for log_blowup in [1usize, 2, 3, 4] {
            let p = params(log_blowup, target, count);
            let s = SoundnessCalculator::calculate(
                &p, BABYBEAR_P, field_bits,
                5000,  // max constraints per AIR (upstream app assumption)
                100,   // AIRs
                3,     // max constraint degree
                20,    // max log trace height
                30000, // trace columns
                2048,  // stacked columns
                24,    // n_logup
            );
            let q: Vec<usize> = p.whir.rounds.iter().map(|r| r.num_queries).collect();
            println!(
                "| {deg} | {field_bits:.1} | {target} | {log_blowup} | {q:?} | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} |",
                q.iter().sum::<usize>(),
                s.logup_bits,
                s.zerocheck_sumcheck_bits,
                s.constraint_batching_bits,
                s.stacked_reduction_bits,
                s.gkr_sumcheck_bits.min(s.gkr_batching_bits),
                s.whir_bits,
                s.total_bits
            );
        }
    }
}
