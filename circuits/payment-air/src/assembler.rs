//! Assembler AIR: builds each padded sponge block from constants (domain/length frames,
//! padding) and BYTE lookups, and sends it on the BLOCK bus. One AIR per rate.
//!
//! Preprocessed per row: `[is_real, inst, blk, dom, len]` then, per block byte `i`,
//! `[is_const, value, look, obj, off]` (`look = is_real and not is_const`).
//! Main: `bytes[rate_bytes]`. Constant bytes are forced; looked-up bytes are range-checked by
//! their provider.

use openvm_stark_backend::{
    interaction::{InteractionBuilder, LookupBus, PermutationCheckBus},
    p3_air::{Air, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir,
};

use crate::{
    bus::{BLOCK_BUS, BYTE_BUS},
    bytes::Prep,
};

pub const ASM_HEAD: usize = 5;
pub const ASM_PER_BYTE: usize = 5;

#[derive(Clone, Debug)]
pub struct AssemblerAir {
    pub rate_lanes: usize,
    pub prep: Prep,
}

impl AssemblerAir {
    pub fn rb(&self) -> usize {
        8 * self.rate_lanes
    }
    pub fn prep_width(rate_lanes: usize) -> usize {
        ASM_HEAD + ASM_PER_BYTE * 8 * rate_lanes
    }
}

impl<F: Field> BaseAirWithPublicValues<F> for AssemblerAir {}
impl<F: Field> PartitionedBaseAir<F> for AssemblerAir {}
impl<F: Field> BaseAir<F> for AssemblerAir {
    fn width(&self) -> usize {
        self.rb()
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(self.prep.matrix())
    }
}

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for AssemblerAir {
    fn eval(&self, builder: &mut AB) {
        let rb = self.rb();
        let prep = builder.preprocessed();
        let p = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = p.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let m = main.row_slice(0).unwrap();
        let m: Vec<AB::Expr> = m.iter().map(|&x| x.into()).collect();
        let bus = LookupBus::new(BYTE_BUS);
        for i in 0..rb {
            let q = ASM_HEAD + ASM_PER_BYTE * i;
            builder.assert_zero(p[q].clone() * (m[i].clone() - p[q + 1].clone()));
            bus.lookup_key(builder, [p[q + 3].clone(), p[q + 4].clone(), m[i].clone()], p[q + 2].clone());
        }
        let limbs = (0..rb / 2).map(|j| m[2 * j].clone() + m[2 * j + 1].clone() * AB::Expr::from_u32(256));
        PermutationCheckBus::new(BLOCK_BUS).send(
            builder,
            [p[1].clone(), p[2].clone(), p[3].clone(), p[4].clone()].into_iter().chain(limbs),
            p[0].clone(),
        );
    }
}
