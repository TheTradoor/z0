//! Keygen determinism: two keygens of the same shape give the same verifying-key hash.
use openvm_stark_backend::StarkEngine;
use payment_air::payment::{bench_payment, KeyMode};
fn main() {
    let (airs, _) = bench_payment("bench/fixtures/payment_d2.bin", KeyMode::D2);
    let e = payment_air::engine(20);
    let (_, a) = payment_air::keygen(&e, &airs);
    let (airs2, _) = bench_payment("bench/fixtures/payment_d2.bin", KeyMode::D2);
    let (_, b) = payment_air::keygen(&e, &airs2);
    let (ha, hb) = (format!("{:?}", a.pre_hash), format!("{:?}", b.pre_hash));
    println!("pre_hash equal: {} ({ha})", ha == hb);
    assert_eq!(ha, hb);
}
