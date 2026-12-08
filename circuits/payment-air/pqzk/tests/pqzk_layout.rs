//! Suite PA2-D2-PQZK only (this workspace): for every dev shape (and 8 -> 8), the zk layout of a
//! real payment (reserved rows, `openings_fully_hidden`, trace heights against the stacked
//! height minus the reserve) and the fork's PQ estimator on the real verifying key (pq128,
//! M-QROM 128 target). Prints one JSON line per shape.
//!
//!   cargo test --offline --manifest-path pqzk/Cargo.toml --test pqzk_layout -- --nocapture
#[path = "../../tests/common/fixture.rs"]
mod fixture;

use fixture::{build, Keys, Opts};
use openvm_stark_backend::{
    p3_matrix::Matrix,
    soundness::pq::{PqEstimate, PqTarget},
    zk::protocol::{ZkLayout, ZkTraceShape},
    StarkEngine, StarkProtocolConfig,
};
use openvm_stark_sdk::config::pq::p24_hash_spec;
use payment_air::{
    engine,
    payment::{build_payment, KeyMode},
    PARAMS_ID, SC,
};

const LOG_STACKED: usize = 20;
const SHAPES: [(usize, usize); 7] = [(1, 1), (1, 2), (2, 1), (2, 2), (3, 2), (4, 2), (8, 8)];

#[test]
fn zk_layout_and_pq_estimate_per_shape() {
    assert_eq!(PARAMS_ID, "fork-pq128-zk-m5pre-k2-list4");
    let e = engine(LOG_STACKED);
    let params = e.config().params().clone();
    let mut failures = vec![];
    for (n_in, n_out) in SHAPES {
        let keys = Keys::generate(n_in, n_out);
        let fx = build(&keys, 7, true, Opts { reward: n_in == 1, fee: 2, multi_asset: n_in >= 2 && n_out >= 2, skew: 0 });
        let built = build_payment(&fx.fields, &fx.fields.context, KeyMode::D2).expect("d2 build");
        let (_, vk) = payment_air::keygen(&e, &built.airs);
        // sorted proof order: descending height, then AIR index
        let mut present: Vec<(usize, usize)> =
            built.traces.iter().enumerate().map(|(i, (t, _))| (i, t.height().trailing_zeros() as usize)).collect();
        present.sort_by_key(|&(air, lh)| (std::cmp::Reverse(lh), air));
        let max_log_height = present.first().map_or(0, |p| p.1);
        let traces = present.iter().map(|&(air, lh)| ZkTraceShape::from_vk(&vk.inner.per_air[air], lh)).collect();
        let layout = ZkLayout::new(&params, vk.inner.max_constraint_degree(), <SC as StarkProtocolConfig>::D_EF, traces);
        let column_capacity = layout.stacked_height() - layout.reserve_rows;
        let cells: usize = built.traces.iter().map(|(t, _)| t.height() * t.width()).sum();
        let est = PqEstimate::estimate_for_vk(&vk, p24_hash_spec(), PqTarget::QROM_128);
        println!(
            "{{\"shape\":\"{n_in}x{n_out}\",\"airs\":{},\"cells\":{cells},\"max_log_height\":{max_log_height},\"stacked_height\":{},\"reserve_rows\":{},\"column_capacity\":{column_capacity},\"openings_fully_hidden\":{},\"rbr_bits\":{:.2},\"required_rbr_bits\":{:.2},\"zk_masking_bits\":{:.2},\"whir_bits\":{:.2},\"logup_bits\":{:.2},\"gkr_bits\":{:.2},\"security_bits\":{:.2},\"meets_target\":{},\"failures\":{:?}}}",
            built.airs.len(),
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
            failures.push(format!("{n_in}x{n_out}: openings not fully hidden"));
        }
        if (1usize << max_log_height) > column_capacity {
            failures.push(format!("{n_in}x{n_out}: a trace column of 2^{max_log_height} rows exceeds the stacked column capacity {column_capacity}"));
        }
        if !est.meets_target() {
            failures.push(format!("{n_in}x{n_out}: PQ estimate below target: {:?}", est.failures));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
