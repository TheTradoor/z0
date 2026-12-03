//! Shape and failure checks only; these do not establish salt entropy or joint zero knowledge.
#![cfg(feature = "hiding-merkle")]

use openvm_stark_backend::{hiding::sample_salts, prover::error::StackedPcsError};
use p3_baby_bear::BabyBear;

#[test]
fn salt_dimensions_refuse_empty_width() {
    assert!(matches!(sample_salts::<BabyBear, BabyBear>(1, 0), Err(StackedPcsError::HidingSaltEmpty)));
}

#[test]
fn salt_dimensions_refuse_overflows_before_entropy_or_allocation() {
    for (groups, width) in [(usize::MAX, 2), (1, usize::MAX), (usize::MAX / 2, 1)] {
        assert!(matches!(sample_salts::<BabyBear, BabyBear>(groups, width), Err(StackedPcsError::HidingSaltSizeOverflow)));
    }
}

#[test]
fn salt_zero_groups_need_no_storage_or_entropy() {
    assert!(sample_salts::<BabyBear, BabyBear>(0, usize::MAX).unwrap().is_empty());
}

#[test]
fn salt_sample_has_requested_shape() {
    let salts = sample_salts::<BabyBear, BabyBear>(3, 16).unwrap();
    assert_eq!(salts.len(), 48);
}
