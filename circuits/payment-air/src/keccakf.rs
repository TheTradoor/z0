//! Keccak-f[1600] permutation AIR.
//!
//! This is OpenVM v2.1.0's `KeccakfPermAir` (`extensions/keccak256/circuit/src/keccakf_perm/air.rs`)
//! re-instantiated outside the VM: the module is private in `openvm-keccak256-circuit`
//! (`lib.rs:11`, `mod keccakf_perm;`), so we wrap the same underlying AIR (`p3-keccak-air`
//! =0.4.3, the version OpenVM pins) with the same bus message layout:
//!
//! `(0, id, prestate u16 limbs[100])` and `(1, id, poststate u16 limbs[100])`, received on the
//! last round row of each permutation when `export = 1`.
//!
//! Like OpenVM, this AIR *assumes* that `id` is unique per permutation; the sender (the sponge
//! AIR) constrains that with a row counter.
//!
//! One permutation = 24 rows of `NUM_KECCAKF_PERM_COLS` (2,634) columns.

use std::{array::from_fn, borrow::Borrow, iter};

use openvm_stark_backend::{
    air_builders::sub::SubAirBuilder,
    interaction::{InteractionBuilder, PermutationCheckBus},
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues},
    p3_field::{PrimeCharacteristicRing, PrimeField64},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir,
};
use p3_keccak_air::{generate_trace_rows, KeccakAir, KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS, U64_LIMBS};

pub const KECCAK_WIDTH_U64S: usize = 25;
pub const STATE_LIMBS: usize = KECCAK_WIDTH_U64S * U64_LIMBS;

#[repr(C)]
#[derive(Debug)]
pub struct KeccakfPermCols<T> {
    pub inner: KeccakCols<T>,
    /// Permutation id on the state bus (OpenVM: `timestamp`).
    pub timestamp: T,
}

pub const NUM_KECCAKF_PERM_COLS: usize = size_of::<KeccakfPermCols<u8>>();

impl<T> Borrow<KeccakfPermCols<T>> for [T] {
    fn borrow(&self) -> &KeccakfPermCols<T> {
        debug_assert_eq!(self.len(), NUM_KECCAKF_PERM_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to::<KeccakfPermCols<T>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &shorts[0]
    }
}

impl<T> std::borrow::BorrowMut<KeccakfPermCols<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut KeccakfPermCols<T> {
        debug_assert_eq!(self.len(), NUM_KECCAKF_PERM_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to_mut::<KeccakfPermCols<T>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &mut shorts[0]
    }
}

impl<T: Copy> KeccakfPermCols<T> {
    pub fn postimage(&self, y: usize, x: usize, limb: usize) -> T {
        self.inner.a_prime_prime_prime(y, x, limb)
    }
    pub fn is_last_round(&self) -> T {
        *self.inner.step_flags.last().unwrap()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct KeccakfPermAir {
    pub keccakf_state_bus: PermutationCheckBus,
}

impl<F> BaseAirWithPublicValues<F> for KeccakfPermAir {}
impl<F> PartitionedBaseAir<F> for KeccakfPermAir {}
impl<F> BaseAir<F> for KeccakfPermAir {
    fn width(&self) -> usize {
        NUM_KECCAKF_PERM_COLS
    }
}

impl<AB: InteractionBuilder> Air<AB> for KeccakfPermAir {
    fn eval(&self, builder: &mut AB) {
        {
            let keccakf_air = KeccakAir {};
            let mut sub_builder =
                SubAirBuilder::<AB, KeccakAir, AB::Var>::new(builder, 0..NUM_KECCAK_COLS);
            keccakf_air.eval(&mut sub_builder);
        }

        let main = builder.main();
        let local = main.row_slice(0).unwrap();
        let local: &KeccakfPermCols<AB::Var> = (*local).borrow();

        // Only allowed to export on the last round of a permutation.
        builder
            .when(local.inner.export)
            .assert_one(local.is_last_round());

        // p3-keccak-air keeps `preimage` constant across the 24 rows of one permutation.
        self.keccakf_state_bus.receive(
            builder,
            iter::empty()
                .chain([AB::Expr::ZERO, local.timestamp.into()])
                .chain((0..KECCAK_WIDTH_U64S).flat_map(|i| {
                    let (y, x) = (i / 5, i % 5);
                    (0..U64_LIMBS).map(move |limb| local.inner.preimage[y][x][limb].into())
                })),
            local.inner.export,
        );
        self.keccakf_state_bus.receive(
            builder,
            iter::empty()
                .chain([AB::Expr::ONE, local.timestamp.into()])
                .chain((0..KECCAK_WIDTH_U64S).flat_map(|i| {
                    let (y, x) = (i / 5, i % 5);
                    (0..U64_LIMBS).map(move |limb| local.postimage(y, x, limb).into())
                })),
            local.inner.export,
        );
    }
}

/// Trace for the given pre-states; permutation `k` gets id `ids[k]` and `export = 1`.
/// Padding permutations (zero state) have `export = 0`.
pub fn keccakf_trace<F: PrimeField64>(prestates: &[[u64; 25]], ids: &[u32]) -> RowMajorMatrix<F> {
    assert_eq!(prestates.len(), ids.len());
    let p3_trace = generate_trace_rows::<F>(prestates.to_vec(), 0);
    let height = p3_trace.height();
    let mut values = F::zero_vec(NUM_KECCAKF_PERM_COLS * height);
    use openvm_stark_backend::p3_maybe_rayon::prelude::*;
    values
        .par_chunks_exact_mut(NUM_KECCAKF_PERM_COLS)
        .zip(p3_trace.values.par_chunks_exact(NUM_KECCAK_COLS))
        .enumerate()
        .for_each(|(row_idx, (row, p3_row))| {
            row[..NUM_KECCAK_COLS].copy_from_slice(p3_row);
            if row_idx % NUM_ROUNDS == NUM_ROUNDS - 1 {
                let k = row_idx / NUM_ROUNDS;
                if k < ids.len() {
                    let local: &mut KeccakfPermCols<F> = std::borrow::BorrowMut::borrow_mut(row);
                    local.inner.export = F::ONE;
                    local.timestamp = F::from_u32(ids[k]);
                }
            }
        });
    RowMajorMatrix::new(values, NUM_KECCAKF_PERM_COLS)
}

/// Split  permutations over Keccak-f AIR instances (each a power-of-two height of 24-row
/// permutations) to minimise trace rows: one instance, or the largest instance that is filled
/// completely plus one for the rest, whichever has fewer rows after charging an extra instance
///  rows (its fixed proving cost). Returns the permutations per instance.
pub fn keccakf_split(n: usize) -> Vec<usize> {
    const PENALTY: usize = 4096;
    let rows = |k: usize| (k * NUM_ROUNDS).next_power_of_two().max(1);
    if n == 0 {
        return vec![0];
    }
    let single = rows(n);
    // largest power-of-two instance that n permutations fill completely
    let mut h = single / 2;
    while h >= NUM_ROUNDS && h / NUM_ROUNDS > n {
        h /= 2;
    }
    let first = h / NUM_ROUNDS;
    if first == 0 || first >= n {
        return vec![n];
    }
    let split = rows(first) + rows(n - first) + PENALTY;
    if split < single { vec![first, n - first] } else { vec![n] }
}

/// Native Keccak-f[1600].
pub fn keccakf_native(state: &[u64; 25]) -> [u64; 25] {
    let mut s = *state;
    tiny_keccak::keccakf(&mut s);
    s
}

/// u64 lanes -> 100 u16 limbs (lane-major, little-endian limbs), the bus layout.
pub fn state_to_limbs(state: &[u64; 25]) -> [u16; STATE_LIMBS] {
    from_fn(|i| (state[i / 4] >> (16 * (i % 4))) as u16)
}
