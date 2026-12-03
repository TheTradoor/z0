//! BabyBear^10 arithmetic for the verifier AIRs (M5 step 1, plan 13.14).
//!
//! The inner configuration's challenge field is `BabyBear[X] / (X^10 - 11)`. Verifier AIRs hold an
//! extension element as 10 base columns (the basis coefficients, in the order the transcript
//! observes and samples them) and constrain products inline with the helpers below, which work on
//! any ring (`AB::Expr` in constraints, `BabyBear` in trace generation and tests).
//!
//! [`Ef10MulAddAir`] is the smallest AIR built from them: one row proves `c = a b + d`. A division
//! `a / b = q` is the row `(q, b, 0, a)`, an inversion the row `(a, a^-1, 0, 1)`. It is used to
//! test the helpers under the PQ engine and as a table for AIRs that prefer to outsource products.

use openvm_stark_backend::{
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues},
    p3_field::{extension::BinomialExtensionField, BasedVectorSpace, PrimeCharacteristicRing},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir,
};
use p3_baby_bear::BabyBear;

/// Extension degree.
pub const D: usize = 10;
/// The extension is `BabyBear[X] / (X^D - W)`.
pub const W: u32 = 11;

/// The native challenge field of `Pq128InnerConfig`.
pub type Ef10 = BinomialExtensionField<BabyBear, D>;

/// An extension element as its basis coefficients.
pub type Ext<E> = [E; D];

/// `a b` modulo `X^10 - 11`.
pub fn mul<E: PrimeCharacteristicRing>(a: &Ext<E>, b: &Ext<E>) -> Ext<E> {
    let w = E::from_u32(W);
    core::array::from_fn(|k| {
        let mut lo = E::ZERO;
        let mut hi = E::ZERO;
        for i in 0..D {
            // i + j = k, or i + j = k + D.
            if i <= k {
                lo += a[i].clone() * b[k - i].clone();
            } else {
                hi += a[i].clone() * b[k + D - i].clone();
            }
        }
        lo + hi * w.clone()
    })
}

pub fn add<E: PrimeCharacteristicRing>(a: &Ext<E>, b: &Ext<E>) -> Ext<E> {
    core::array::from_fn(|k| a[k].clone() + b[k].clone())
}

pub fn sub<E: PrimeCharacteristicRing>(a: &Ext<E>, b: &Ext<E>) -> Ext<E> {
    core::array::from_fn(|k| a[k].clone() - b[k].clone())
}

/// `a s` for a base-field `s`.
pub fn scale<E: PrimeCharacteristicRing>(a: &Ext<E>, s: &E) -> Ext<E> {
    core::array::from_fn(|k| a[k].clone() * s.clone())
}

/// The embedding of a base-field element.
pub fn from_base<E: PrimeCharacteristicRing>(x: E) -> Ext<E> {
    let mut out: Ext<E> = core::array::from_fn(|_| E::ZERO);
    out[0] = x;
    out
}

pub fn one<E: PrimeCharacteristicRing>() -> Ext<E> {
    from_base(E::ONE)
}

/// Constrains `a = b` coefficient by coefficient.
pub fn assert_eq<AB: AirBuilder>(builder: &mut AB, a: &Ext<AB::Expr>, b: &Ext<AB::Expr>) {
    for k in 0..D {
        builder.assert_zero(a[k].clone() - b[k].clone());
    }
}

/// Constrains `sel (a - b) = 0` coefficient by coefficient.
pub fn assert_eq_when<AB: AirBuilder>(builder: &mut AB, sel: &AB::Expr, a: &Ext<AB::Expr>, b: &Ext<AB::Expr>) {
    for k in 0..D {
        builder.assert_zero(sel.clone() * (a[k].clone() - b[k].clone()));
    }
}

/// Reads an extension element from columns `at .. at + D` of a row.
pub fn read<V: Clone + Into<E>, E>(row: &[V], at: usize) -> Ext<E> {
    core::array::from_fn(|k| row[at + k].clone().into())
}

/// Basis coefficients of a native element.
pub fn coeffs(x: Ef10) -> Ext<BabyBear> {
    let s: &[BabyBear] = x.as_basis_coefficients_slice();
    core::array::from_fn(|k| s[k])
}

/// The native element with the given basis coefficients.
pub fn from_coeffs(c: &Ext<BabyBear>) -> Ef10 {
    Ef10::from_basis_coefficients_fn(|k| c[k])
}

/// Column offsets of [`Ef10MulAddAir`].
pub const COL_A: usize = 0;
pub const COL_B: usize = D;
pub const COL_D: usize = 2 * D;
pub const COL_C: usize = 3 * D;
/// Width of [`Ef10MulAddAir`].
pub const MULADD_WIDTH: usize = 4 * D;

/// One row per operation: `c = a b + d` in BabyBear^10. All-zero rows are valid padding.
pub struct Ef10MulAddAir;

impl<F> BaseAir<F> for Ef10MulAddAir {
    fn width(&self) -> usize {
        MULADD_WIDTH
    }
}
impl<F> BaseAirWithPublicValues<F> for Ef10MulAddAir {}
impl<F> PartitionedBaseAir<F> for Ef10MulAddAir {}

impl<AB: AirBuilder> Air<AB> for Ef10MulAddAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let row = main.row_slice(0).unwrap();
        let local: &[AB::Var] = &row;
        let a: Ext<AB::Expr> = read(local, COL_A);
        let b: Ext<AB::Expr> = read(local, COL_B);
        let d: Ext<AB::Expr> = read(local, COL_D);
        let c: Ext<AB::Expr> = read(local, COL_C);
        assert_eq(builder, &add(&mul(&a, &b), &d), &c);
    }
}

/// Trace of [`Ef10MulAddAir`] for the operations `(a, b, d)`; `c` is computed natively.
pub fn muladd_trace(ops: &[(Ef10, Ef10, Ef10)], log_rows: usize) -> RowMajorMatrix<BabyBear> {
    let rows = 1usize << log_rows;
    assert!(ops.len() <= rows, "mul-add trace: more operations than rows");
    let mut values = vec![BabyBear::ZERO; rows * MULADD_WIDTH];
    for (r, &(a, b, d)) in ops.iter().enumerate() {
        let row = &mut values[r * MULADD_WIDTH..(r + 1) * MULADD_WIDTH];
        row[COL_A..COL_A + D].copy_from_slice(&coeffs(a));
        row[COL_B..COL_B + D].copy_from_slice(&coeffs(b));
        row[COL_D..COL_D + D].copy_from_slice(&coeffs(d));
        row[COL_C..COL_C + D].copy_from_slice(&coeffs(a * b + d));
    }
    RowMajorMatrix::new(values, MULADD_WIDTH)
}
