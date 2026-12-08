//! Stake suite SA2-PQZK only (this workspace): for every stake program with a bench fixture
//! (attestation, registration, bond exit, bond creation 1 and 2), the zk layout of a real
//! witness (reserved rows, `openings_fully_hidden`, trace heights against the stacked height
//! minus the reserve) and the fork's PQ estimator on the real verifying key (M-QROM 128 target,
//! stake-air DESIGN 10: "re-run the soundness calculator on each real key"). One JSON line per
//! program.
//!
//!   cargo test --offline --manifest-path pqzk/Cargo.toml --test pqzk_layout -- --nocapture
use openvm_stark_backend::{
    p3_matrix::Matrix,
    soundness::pq::{PqEstimate, PqTarget},
    zk::protocol::{ZkLayout, ZkTraceShape},
    StarkEngine, StarkProtocolConfig,
};
use openvm_stark_sdk::config::pq::p24_hash_spec;
use payment_air::{engine, PARAMS_ID, SC};

const LOG_STACKED: usize = stake_air::prove::LOG_STACKED;
const PROGRAMS: [(&str, &str); 5] = [
    ("attest", "attest.bin"),
    ("register", "register.bin"),
    ("exit", "exit.bin"),
    ("create", "create1.bin"),
    ("create", "create2.bin"),
];

#[test]
fn zk_layout_and_pq_estimate_per_program() {
    assert_eq!(stake_air::suite::PARAMS_ID, PARAMS_ID);
    assert_eq!(stake_air::suite::KIND, "sa2-pqzk");
    let e = engine(LOG_STACKED);
    let params = e.config().params().clone();
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../bench/fixtures");
    let mut failures = vec![];
    for (kind, file) in PROGRAMS {
        let w = stake_air::bench::workload(kind, fixtures.join(file).to_str().unwrap());
        let (_, vk) = payment_air::keygen(&e, &w.airs);
        // sorted proof order: descending height, then AIR index
        let mut present: Vec<(usize, usize)> =
            w.traces.iter().enumerate().map(|(i, (t, _))| (i, t.height().trailing_zeros() as usize)).collect();
        present.sort_by_key(|&(air, lh)| (std::cmp::Reverse(lh), air));
        let max_log_height = present.first().map_or(0, |p| p.1);
        let traces = present.iter().map(|&(air, lh)| ZkTraceShape::from_vk(&vk.inner.per_air[air], lh)).collect();
        let layout = ZkLayout::new(&params, vk.inner.max_constraint_degree(), <SC as StarkProtocolConfig>::D_EF, traces);
        let column_capacity = layout.stacked_height() - layout.reserve_rows;
        let est = PqEstimate::estimate_for_vk(&vk, p24_hash_spec(), PqTarget::QROM_128);
        println!(
            "{{\"program\":\"{file}\",\"airs\":{},\"cells\":{},\"max_log_height\":{max_log_height},\"stacked_height\":{},\"reserve_rows\":{},\"column_capacity\":{column_capacity},\"openings_fully_hidden\":{},\"rbr_bits\":{:.2},\"required_rbr_bits\":{:.2},\"zk_masking_bits\":{:.2},\"whir_bits\":{:.2},\"logup_bits\":{:.2},\"gkr_bits\":{:.2},\"security_bits\":{:.2},\"meets_target\":{},\"failures\":{:?}}}",
            w.airs.len(),
            w.cells(),
            layout.stacked_height(),
            layout.reserve_rows,
            layout.openings_fully_hidden(),
            est.rbr_bits,
            est.required_rbr_bits,
            est.zk_masking_bits,
            est.whir_bits,
            est.logup_bits,
            est.gkr_bits,
            est.security_bits,
            est.meets_target(),
            est.failures,
        );
        if !layout.openings_fully_hidden() {
            failures.push(format!("{file}: openings not fully hidden"));
        }
        if (1usize << max_log_height) > column_capacity {
            failures.push(format!("{file}: a trace column of 2^{max_log_height} rows exceeds the stacked column capacity {column_capacity}"));
        }
        if !est.meets_target() {
            failures.push(format!("{file}: PQ estimate below target: {:?}", est.failures));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
