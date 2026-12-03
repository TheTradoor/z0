//! Bus indices and message layouts (all AIRs of one payment proof share them).
//!
//! | bus | kind | message |
//! |---|---|---|
//! | KECCAK_STATE | permutation | `(0, perm id, pre[100 u16])`, `(1, perm id, post[100 u16])`: sponges -> Keccak-f |
//! | BLOCK | permutation | `(inst, blk, dom, data_len, block[4 r u16])`: assembler -> sponge (absorb rows) |
//! | OUT | lookup | `(inst, blk, post rate[4 r u16])`: sponge pad/squeeze rows -> digest-bytes |
//! | BYTE | lookup | `(obj, offset, byte)`: blob / public / digest-bytes / Merkle -> assembler, Merkle, Eq |
//! | BIT | permutation | `(level, bit)`: Merkle rows -> index comparator (origin tree) |
//! | RANGE | lookup | `(value, bits)`: OpenVM variable range checker |
//! | POLY | permutation | `(poly, stage, index, coeff)`: polynomial producers -> NTT stages -> consumers |
//!
//! Object ids, hash-instance ids and offsets are constants of the payment shape, fixed in the
//! preprocessed traces, so the verifying key pins the wiring. Object id 0 is reserved (never
//! looked up), and every key provider forces multiplicity 0 on its padding rows.

pub const KECCAK_STATE_BUS: u16 = 0;
pub const BLOCK_BUS: u16 = 1;
pub const OUT_BUS: u16 = 2;
pub const BYTE_BUS: u16 = 3;
pub const BIT_BUS: u16 = 4;
/// Range checker (OpenVM `VariableRangeCheckerBus`, `(value, bits)`), see `ntt::range_bus`.
pub const RANGE_BUS: u16 = 5;
/// `(poly, stage, index, coeff)` permutation bus between polynomial AIRs.
pub const POLY_BUS: u16 = 6;
