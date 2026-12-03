//! Keccak sponge AIR, generic in rate: SHA3-512 (rate 72), SHA3-256 / SHAKE256 (136),
//! SHAKE128 (168). One row per Keccak-f permutation.
//!
//! Row kinds (per message = hash instance `inst`, rows numbered by `blk` from 0):
//! * absorb rows (`is_real - is_sq`): receive their block on the BLOCK bus as
//!   `(inst, blk, dom, data_len, block limbs[4 r])` from the assembler; the last absorb row
//!   (`is_pad`) carries pad10*1 with the domain byte `dom` (0x06 SHA3, 0x1F SHAKE);
//! * squeeze rows (`is_sq`): zero block, chain the full state (multi-block XOF output).
//! `is_end` marks the final row of a message (the pad row or the last squeeze row).
//!
//! Every output row (pad or squeeze) provides the OUT lookup key `(inst, blk, rate limbs of post)`
//! with a witness multiplicity `out_mult`; absorb rows must have `out_mult = 0`.
//! The permutation itself is proven by [`crate::keccakf::KeccakfPermAir`] over KECCAK_STATE
//! (`(0, id, pre)`, `(1, id, post)`, unique row-counter ids).
//!
//! Constrained per row: zero state on the first block, chaining `in = previous post` unless a
//! message starts, `pre.rate = in.rate XOR block` bitwise, `pre.cap = in.cap`, the monotone data
//! mask (all ones except on the pad row), padding bytes, zero blocks on squeeze rows, `inst`
//! constant and `blk` incrementing within a message, and the message structure flags.
//!
//! Byte order: block byte `i` is byte `i % 8` (little-endian) of lane `i / 8`; lane `l`'s bit `k`
//! is column `l * 64 + k`; limb `j` (16 bits) of lane `l` is bits `16 j .. 16 j + 15`.

use openvm_stark_backend::{
    interaction::{InteractionBuilder, LookupBus, PermutationCheckBus},
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues},
    p3_field::{PrimeCharacteristicRing, PrimeField64},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir,
};

use crate::{
    bus::{BLOCK_BUS, KECCAK_STATE_BUS, OUT_BUS},
    keccakf::{keccakf_native, STATE_LIMBS},
};

pub const SHA3_DOMAIN: u8 = 0x06;
pub const SHAKE_DOMAIN: u8 = 0x1f;

/// Rates in 64-bit lanes.
pub const RATE_SHA3_512: usize = 9;
pub const RATE_SHA3_256: usize = 17;
pub const RATE_SHAKE256: usize = 17;
pub const RATE_SHAKE128: usize = 21;

/// Column layout of the sponge AIR for a given rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpongeLayout {
    pub rate_lanes: usize,
}

impl SpongeLayout {
    pub const PERM_ID: usize = 0;
    pub const IS_REAL: usize = 1;
    pub const IS_FIRST: usize = 2;
    pub const IS_PAD: usize = 3;
    pub const IS_SQ: usize = 4;
    pub const IS_END: usize = 5;
    pub const INST: usize = 6;
    pub const BLK: usize = 7;
    pub const DOM: usize = 8;
    pub const OUT_MULT: usize = 9;
    pub const DATA: usize = 10;
    pub fn rate_bytes(&self) -> usize {
        8 * self.rate_lanes
    }
    pub fn cap_lanes(&self) -> usize {
        25 - self.rate_lanes
    }
    pub fn block_bits(&self) -> usize {
        Self::DATA + self.rate_bytes()
    }
    pub fn in_rate_bits(&self) -> usize {
        self.block_bits() + 64 * self.rate_lanes
    }
    pub fn in_cap(&self) -> usize {
        self.in_rate_bits() + 64 * self.rate_lanes
    }
    pub fn pre_rate(&self) -> usize {
        self.in_cap() + 4 * self.cap_lanes()
    }
    pub fn post(&self) -> usize {
        self.pre_rate() + 4 * self.rate_lanes
    }
    pub fn width(&self) -> usize {
        self.post() + STATE_LIMBS
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SpongeAir {
    pub layout: SpongeLayout,
    /// First permutation id of this AIR; distinct ranges per sponge AIR because the Keccak-f
    /// bus is shared (equal ids in two AIRs would let post-states be swapped between them).
    pub id_base: u32,
}

impl SpongeAir {
    pub fn new(rate_lanes: usize) -> Self {
        Self { layout: SpongeLayout { rate_lanes }, id_base: crate::program::id_base(rate_lanes) }
    }
}

impl<F> BaseAirWithPublicValues<F> for SpongeAir {}
impl<F> PartitionedBaseAir<F> for SpongeAir {}
impl<F> BaseAir<F> for SpongeAir {
    fn width(&self) -> usize {
        self.layout.width()
    }
}

pub(crate) fn pow2<E: PrimeCharacteristicRing>(k: usize) -> E {
    E::from_u64(1u64 << k)
}

impl<AB: InteractionBuilder> Air<AB> for SpongeAir {
    fn eval(&self, builder: &mut AB) {
        let l = self.layout;
        let r = l.rate_lanes;
        let rb = l.rate_bytes();
        let main = builder.main();
        let (local, next) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &local;
        let next: &[AB::Var] = &next;
        type L = SpongeLayout;

        let one = AB::Expr::ONE;
        let v = |row: &[AB::Var], c: usize| -> AB::Expr { row[c].into() };
        let is_real = v(local, L::IS_REAL);
        let is_first = v(local, L::IS_FIRST);
        let is_pad = v(local, L::IS_PAD);
        let is_sq = v(local, L::IS_SQ);
        let is_end = v(local, L::IS_END);
        let done = is_pad.clone() + is_sq.clone();
        let n_real = v(next, L::IS_REAL);
        let n_first = v(next, L::IS_FIRST);
        let n_sq = v(next, L::IS_SQ);

        // ---- flags (max degree 3; the transition selector counts as one factor) ----
        for c in [L::IS_REAL, L::IS_FIRST, L::IS_PAD, L::IS_SQ, L::IS_END] {
            builder.assert_bool(local[c]);
        }
        builder.when(is_first.clone()).assert_one(is_real.clone());
        builder.when(is_pad.clone()).assert_one(is_real.clone());
        builder.when(is_sq.clone()).assert_one(is_real.clone());
        builder.assert_zero(is_pad.clone() * is_sq.clone());
        builder.assert_zero(is_first.clone() * is_sq.clone());
        builder.assert_zero(is_end.clone() * (one.clone() - done.clone()));
        builder.when_first_row().assert_eq(local[L::PERM_ID], AB::Expr::from_u32(self.id_base));
        builder.when_first_row().assert_eq(is_first.clone(), is_real.clone());
        builder.when(is_first.clone()).assert_zero(local[L::BLK]);
        {
            let mut t = builder.when_transition();
            t.assert_eq(v(next, L::PERM_ID), v(local, L::PERM_ID) + one.clone());
            t.when(n_real.clone()).assert_one(is_real.clone());
            t.assert_zero((is_real.clone() - n_real.clone()) * (one.clone() - is_end.clone()));
            t.assert_zero(n_real.clone() * (n_first.clone() - is_end.clone()));
            // done but not ended -> next is a squeeze row; a squeeze row follows such a row
            t.assert_zero((done.clone() - is_end.clone()) * (one.clone() - n_sq.clone()));
            t.assert_zero(n_sq.clone() * (one.clone() - done.clone() + is_end.clone()));
            // instance constant and block index incrementing within a message
            let cont = one.clone() - n_first.clone();
            t.assert_zero(cont.clone() * (v(next, L::INST) - v(local, L::INST)));
            t.assert_zero(cont * (v(next, L::BLK) - v(local, L::BLK) - one.clone()));
        }

        // ---- booleans ----
        for i in 0..rb {
            builder.assert_bool(local[L::DATA + i]);
        }
        for i in 0..64 * r {
            builder.assert_bool(local[l.block_bits() + i]);
            builder.assert_bool(local[l.in_rate_bits() + i]);
        }
        // squeeze rows absorb nothing; checked per 16-bit limb (bits are boolean, so a limb is
        // zero iff its 16 bits are: one constraint per limb instead of per bit)
        let block_limb = |row: &[AB::Var], limb: usize| -> AB::Expr {
            (0..16).fold(AB::Expr::ZERO, |acc, k| acc + row[l.block_bits() + 16 * limb + k].into() * pow2::<AB::Expr>(k))
        };
        for limb in 0..4 * r {
            builder.assert_zero(is_sq.clone() * block_limb(local, limb));
        }

        // ---- input state: zero on first block, previous post otherwise ----
        let in_rate_limb = |row: &[AB::Var], limb: usize| -> AB::Expr {
            (0..16).fold(AB::Expr::ZERO, |acc, k| {
                acc + row[l.in_rate_bits() + 16 * limb + k].into() * pow2::<AB::Expr>(k)
            })
        };
        for limb in 0..4 * r {
            builder.when(is_first.clone()).assert_zero(in_rate_limb(local, limb));
        }
        for i in 0..4 * l.cap_lanes() {
            builder.when(is_first.clone()).assert_zero(local[l.in_cap() + i]);
        }
        {
            let cont: AB::Expr = one.clone() - n_first.clone();
            for limb in 0..4 * r {
                builder.when_transition().assert_zero(
                    cont.clone() * (in_rate_limb(next, limb) - v(local, l.post() + limb)),
                );
            }
            for i in 0..4 * l.cap_lanes() {
                builder.when_transition().assert_zero(
                    cont.clone() * (v(next, l.in_cap() + i) - v(local, l.post() + 4 * r + i)),
                );
            }
        }

        // ---- absorb: pre.rate = in.rate XOR block ----
        for limb in 0..4 * r {
            let xored = (0..16).fold(AB::Expr::ZERO, |acc, k| {
                let a: AB::Expr = local[l.in_rate_bits() + 16 * limb + k].into();
                let b: AB::Expr = local[l.block_bits() + 16 * limb + k].into();
                acc + (a.clone() + b.clone() - a * b * AB::Expr::TWO) * pow2::<AB::Expr>(k)
            });
            builder.assert_eq(local[l.pre_rate() + limb], xored);
        }

        // ---- data mask and padding (pad10*1 with domain bits) ----
        for i in 0..rb - 1 {
            builder.when(local[L::DATA + i + 1]).assert_one(local[L::DATA + i]);
        }
        for i in 0..rb {
            builder.assert_zero((is_real.clone() - is_pad.clone()) * (one.clone() - v(local, L::DATA + i)));
        }
        builder.when(is_pad.clone()).assert_zero(local[L::DATA + rb - 1]);
        let dom = v(local, L::DOM);
        let block_byte = |i: usize| -> AB::Expr {
            (0..8).fold(AB::Expr::ZERO, |acc, t| {
                acc + local[l.block_bits() + 8 * i + t].into() * pow2::<AB::Expr>(t)
            })
        };
        for i in 0..rb {
            let d = v(local, L::DATA + i);
            let prev = if i == 0 { one.clone() } else { v(local, L::DATA + i - 1) };
            let mut expected = (prev - d.clone()) * dom.clone();
            if i == rb - 1 {
                expected += AB::Expr::from_u8(0x80);
            }
            builder.assert_zero((one.clone() - d) * (block_byte(i) - expected));
        }

        // ---- buses ----
        let id = v(local, L::PERM_ID);
        let pre = (0..STATE_LIMBS).map(|i| -> AB::Expr {
            if i < 4 * r { v(local, l.pre_rate() + i) } else { v(local, l.in_cap() + i - 4 * r) }
        });
        let keccak = PermutationCheckBus::new(KECCAK_STATE_BUS);
        keccak.send(builder, [AB::Expr::ZERO, id.clone()].into_iter().chain(pre), is_real.clone());
        let post = (0..STATE_LIMBS).map(|i| v(local, l.post() + i));
        keccak.send(builder, [AB::Expr::ONE, id].into_iter().chain(post), is_real.clone());

        let data_len = (0..rb).fold(AB::Expr::ZERO, |acc, i| acc + v(local, L::DATA + i));
        let block_limbs = (0..4 * r).map(|limb| {
            (0..16).fold(AB::Expr::ZERO, |acc, k| {
                acc + local[l.block_bits() + 16 * limb + k].into() * pow2::<AB::Expr>(k)
            })
        });
        PermutationCheckBus::new(BLOCK_BUS).receive(
            builder,
            [v(local, L::INST), v(local, L::BLK), dom, data_len].into_iter().chain(block_limbs),
            is_real.clone() - is_sq.clone(),
        );

        builder.assert_zero(v(local, L::OUT_MULT) * (one - done));
        LookupBus::new(OUT_BUS).add_key_with_lookups(
            builder,
            [v(local, L::INST), v(local, L::BLK)]
                .into_iter()
                .chain((0..4 * r).map(|i| v(local, l.post() + i))),
            v(local, L::OUT_MULT),
        );
    }
}

/// Native witness of one sponge row. Tests mutate these to build malicious traces.
#[derive(Clone, Debug)]
pub struct SpongeRow {
    pub inst: u32,
    pub blk: u32,
    pub dom: u8,
    pub is_first: bool,
    pub is_pad: bool,
    pub is_sq: bool,
    pub is_end: bool,
    /// Message bytes in this block (= rate on non-pad rows).
    pub data_len: usize,
    pub block: Vec<u8>,
    pub in_state: [u64; 25],
    pub pre: [u64; 25],
    pub post: [u64; 25],
    pub out_mult: u32,
}

/// Pad a message: blocks of `rate_bytes` with pad10*1 and the domain byte.
pub fn pad_message(msg: &[u8], rate_bytes: usize, domain: u8) -> Vec<u8> {
    let nblocks = msg.len() / rate_bytes + 1;
    let mut padded = msg.to_vec();
    padded.resize(nblocks * rate_bytes, 0);
    padded[msg.len()] ^= domain;
    padded[nblocks * rate_bytes - 1] ^= 0x80;
    padded
}

/// Recompute `pre`/`post` of `rows[from..]` from `in_state`/`block`, chaining within a message.
pub fn recompute_rows(rows: &mut [SpongeRow], from: usize, rate_lanes: usize) {
    for i in from..rows.len() {
        if i > from && !rows[i].is_first {
            rows[i].in_state = rows[i - 1].post;
        }
        let mut pre = rows[i].in_state;
        for lane in 0..rate_lanes {
            pre[lane] ^= u64::from_le_bytes(rows[i].block[8 * lane..8 * lane + 8].try_into().unwrap());
        }
        rows[i].pre = pre;
        rows[i].post = keccakf_native(&pre);
    }
}

/// Absorb one message and squeeze `out_blocks` rate blocks (>= 1). Returns rows and the squeezed
/// output bytes (`out_blocks * rate_bytes`).
pub fn sponge_message(
    layout: SpongeLayout,
    inst: u32,
    domain: u8,
    msg: &[u8],
    out_blocks: usize,
) -> (Vec<SpongeRow>, Vec<u8>) {
    assert!(out_blocks >= 1);
    let rb = layout.rate_bytes();
    let padded = pad_message(msg, rb, domain);
    let nabs = padded.len() / rb;
    let total = nabs + out_blocks - 1;
    let mut rows = Vec::with_capacity(total);
    let mut state = [0u64; 25];
    let mut out = Vec::with_capacity(out_blocks * rb);
    for b in 0..total {
        let is_sq = b >= nabs;
        let block = if is_sq { vec![0; rb] } else { padded[b * rb..(b + 1) * rb].to_vec() };
        let in_state = state;
        let mut pre = in_state;
        for lane in 0..layout.rate_lanes {
            pre[lane] ^= u64::from_le_bytes(block[8 * lane..8 * lane + 8].try_into().unwrap());
        }
        let post = keccakf_native(&pre);
        let is_pad = b + 1 == nabs;
        if is_pad || is_sq {
            for lane in 0..layout.rate_lanes {
                out.extend_from_slice(&post[lane].to_le_bytes());
            }
        }
        rows.push(SpongeRow {
            inst,
            blk: b as u32,
            dom: domain,
            is_first: b == 0,
            is_pad,
            is_sq,
            is_end: b + 1 == total,
            data_len: if is_pad { msg.len() - b * rb } else { rb },
            block,
            in_state,
            pre,
            post,
            out_mult: 0,
        });
        state = post;
    }
    (rows, out)
}

/// Fill the sponge trace (height = next power of two of the row count, at least 1).
pub fn sponge_trace<F: PrimeField64>(layout: SpongeLayout, rows: &[SpongeRow]) -> RowMajorMatrix<F> {
    let w = layout.width();
    let r = layout.rate_lanes;
    let height = rows.len().next_power_of_two().max(1);
    // Padding rows: not real, zero block, input = previous output, output = 0, same instance.
    let mut all = rows.to_vec();
    while all.len() < height {
        let (prev, inst, blk) =
            all.last().map(|r| (r.post, r.inst, r.blk + 1)).unwrap_or(([0; 25], 0, 0));
        all.push(SpongeRow {
            inst,
            blk,
            dom: 0,
            is_first: false,
            is_pad: false,
            is_sq: false,
            is_end: false,
            data_len: layout.rate_bytes(),
            block: vec![0; layout.rate_bytes()],
            in_state: prev,
            pre: prev,
            post: [0; 25],
            out_mult: 0,
        });
    }
    let mut values = F::zero_vec(w * height);
    for (idx, row) in values.chunks_exact_mut(w).enumerate() {
        type L = SpongeLayout;
        let src = &all[idx];
        row[L::PERM_ID] = F::from_u64(idx as u64);
        row[L::IS_REAL] = F::from_bool(idx < rows.len());
        row[L::IS_FIRST] = F::from_bool(src.is_first);
        row[L::IS_PAD] = F::from_bool(src.is_pad);
        row[L::IS_SQ] = F::from_bool(src.is_sq);
        row[L::IS_END] = F::from_bool(src.is_end);
        row[L::INST] = F::from_u32(src.inst);
        row[L::BLK] = F::from_u32(src.blk);
        row[L::DOM] = F::from_u8(src.dom);
        row[L::OUT_MULT] = F::from_u32(src.out_mult);
        for i in 0..layout.rate_bytes() {
            row[L::DATA + i] = F::from_bool(i < src.data_len);
            for t in 0..8 {
                row[layout.block_bits() + 8 * i + t] = F::from_u8((src.block[i] >> t) & 1);
            }
        }
        for lane in 0..r {
            for k in 0..64 {
                row[layout.in_rate_bits() + 64 * lane + k] = F::from_u64((src.in_state[lane] >> k) & 1);
            }
            for j in 0..4 {
                row[layout.pre_rate() + 4 * lane + j] = F::from_u64((src.pre[lane] >> (16 * j)) & 0xffff);
            }
        }
        for lane in r..25 {
            for j in 0..4 {
                row[layout.in_cap() + 4 * (lane - r) + j] =
                    F::from_u64((src.in_state[lane] >> (16 * j)) & 0xffff);
            }
        }
        for lane in 0..25 {
            for j in 0..4 {
                row[layout.post() + 4 * lane + j] = F::from_u64((src.post[lane] >> (16 * j)) & 0xffff);
            }
        }
    }
    RowMajorMatrix::new(values, w)
}

/// Read each message's first output block (`out_bytes` bytes) from a sponge trace: the `post`
/// columns of each real pad row.
pub fn digests_from_trace<F: PrimeField64>(
    layout: SpongeLayout,
    trace: &RowMajorMatrix<F>,
    out_bytes: usize,
) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for i in 0..trace.height() {
        let row = trace.row_slice(i).unwrap();
        if row[SpongeLayout::IS_REAL] == F::ONE && row[SpongeLayout::IS_PAD] == F::ONE {
            let mut bytes = Vec::with_capacity(out_bytes);
            for limb in 0..out_bytes.div_ceil(2) {
                let v = row[layout.post() + limb].as_canonical_u64() as u16;
                bytes.extend_from_slice(&v.to_le_bytes());
            }
            bytes.truncate(out_bytes);
            out.push(bytes);
        }
    }
    out
}
