//! Hiding (salted) Merkle commitments, feature `hiding-merkle`.
//!
//! z0 zero-knowledge hardening, milestone 1. Not a zero-knowledge proof system by itself: openings
//! of committed rows, sumcheck messages, GKR claims and WHIR values still depend on the witness
//! (milestones 3-5).
//!
//! Construction. A commitment to a matrix with `rows_per_query = 2^k` rows per Merkle query is a
//! tree whose bottom digest layer has one digest per *query group* `i in 0..query_stride`, the
//! group being the rows `{ i + t * query_stride : t in 0..2^k }`. Every group gets its own salt
//! `s_i`, drawn from a CSPRNG seeded from the operating system, of `salt_width` elements of the
//! tree's value type (base field for trace commitments, extension field for WHIR codewords), i.e.
//! at least `salt_elems` base-field coefficients. Each row hash becomes
//!
//! ```text
//!   leaf(r) = H( coeffs(row_r) || coeffs(s_{r mod query_stride}) )
//! ```
//!
//! and the tree above the rows is unchanged. When query `i` is opened, the prover reveals the
//! `2^k` rows of group `i` (as before) and `s_i`; the verifier recomputes the leaves with `s_i`.
//! Unopened groups contribute salted digests. The requested coefficient count describes salt
//! representation capacity, not independent information-theoretic entropy: all streams derive
//! from one 256-bit master RNG seed. Any hiding argument therefore also needs the computational
//! security and correlations of this RNG expansion, the actual hash, and all observed openings.
//! Salting alone does not establish joint zero knowledge or a quantum security level.
//!
//! Salts are prover hints: like opened rows they are not absorbed into the Fiat-Shamir transcript
//! (they are bound by the Merkle root). They do not affect soundness; a malicious prover may pick
//! any salt. Public commitments (preprocessed traces, the OpenVM program trace and other cached
//! traces committed through `TraceCommitter::commit`) stay unsalted and deterministic, so pinned
//! program commitments are unchanged; only `TraceCommitter::commit_hiding` (the common main
//! trace) and WHIR codeword commitments are salted.

use p3_field::{ExtensionField, Field, PrimeField64};
use p3_maybe_rayon::prelude::*;
use rand::{rngs::StdRng, RngCore, SeedableRng};

use crate::prover::error::StackedPcsError;

/// Default number of base-field salt coefficients per query group. For BabyBear this is
/// 8 * log2(p) ~ 247 bits of representation capacity. This legacy default is not a
/// justified PQ128 or multi-commitment privacy budget. Experimental PQ configurations pin
/// a separate width; RNG seed entropy and joint-view security remain separate obligations.
pub const DEFAULT_MERKLE_SALT_ELEMS: usize = 8;

/// Query groups filled from one ChaCha stream. Each stream gets a pseudorandom 256-bit seed
/// drawn from the master generator, so groups can be filled in parallel.
const GROUPS_PER_STREAM: usize = 1 << 12;

/// Number of `T` elements needed to carry at least `salt_elems` base-field coefficients.
pub fn salt_width<F: Field, T: ExtensionField<F>>(salt_elems: usize) -> usize {
    salt_elems.div_ceil(T::DIMENSION)
}

/// Samples `num_groups * width` uniformly random `T` elements (row-major, one row per group)
/// from `StdRng` (ChaCha12) streams seeded from the operating system's CSPRNG. Uniformity
/// statements are conditional on the random-byte law; deterministic seed expansion is not
/// independent uniform field entropy across the complete salt vector.
///
/// Invalid dimensions are refused before allocation or entropy acquisition. Storage reservation
/// and OS entropy failures are returned; predictable salts are never used as a fallback.
pub fn sample_salts<F, T>(num_groups: usize, width: usize) -> Result<Vec<T>, StackedPcsError>
where
    F: PrimeField64,
    T: ExtensionField<F>,
{
    if num_groups == 0 {
        return Ok(Vec::new());
    }
    if width == 0 {
        return Err(StackedPcsError::HidingSaltEmpty);
    }
    let count = num_groups
        .checked_mul(width)
        .ok_or(StackedPcsError::HidingSaltSizeOverflow)?;
    let chunk_len = GROUPS_PER_STREAM
        .checked_mul(width)
        .ok_or(StackedPcsError::HidingSaltSizeOverflow)?;
    let num_streams = num_groups.div_ceil(GROUPS_PER_STREAM);
    for bytes in [
        count.checked_mul(core::mem::size_of::<T>()),
        num_streams.checked_mul(core::mem::size_of::<[u8; 32]>()),
    ] {
        if !bytes.is_some_and(|bytes| bytes <= isize::MAX as usize) {
            return Err(StackedPcsError::HidingSaltSizeOverflow);
        }
    }
    let mut seeds = Vec::new();
    seeds
        .try_reserve_exact(num_streams)
        .map_err(|_| StackedPcsError::HidingSaltAllocationFailed)?;
    let mut salts = Vec::new();
    salts
        .try_reserve_exact(count)
        .map_err(|_| StackedPcsError::HidingSaltAllocationFailed)?;
    let mut master = master_rng()?;
    for _ in 0..num_streams {
        let mut seed = [0u8; 32];
        master.fill_bytes(&mut seed);
        seeds.push(seed);
    }
    salts.resize(count, T::ZERO);
    salts
        .par_chunks_mut(chunk_len)
        .zip(seeds.into_par_iter())
        .for_each(|(chunk, seed)| {
            let mut rng = StdRng::from_seed(seed);
            for s in chunk.iter_mut() {
                *s = T::from_basis_coefficients_fn(|_| uniform_element::<F>(&mut rng));
            }
        });
    Ok(salts)
}

fn master_rng() -> Result<StdRng, StackedPcsError> {
    #[cfg(all(feature = "test-utils", feature = "zk"))]
    if let Some(seed) = crate::zk::protocol::test_hooks::salt_seed() {
        return Ok(StdRng::seed_from_u64(seed));
    }
    StdRng::try_from_os_rng().map_err(|_| StackedPcsError::HidingSaltEntropyUnavailable)
}

/// Exactly uniform element of a prime field by rejection sampling on the bit length of `p`.
pub fn uniform_element<F: PrimeField64>(rng: &mut impl RngCore) -> F {
    let p = F::ORDER_U64;
    let bits = u64::BITS - (p - 1).leading_zeros();
    let mask = if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    loop {
        let x = rng.next_u64() & mask;
        if x < p {
            return F::from_u64(x);
        }
    }
}

/// Base-field coefficients of one leaf input: the row followed by the group salt.
pub fn salted_leaf_input<F: Field, T: ExtensionField<F>>(row: &[T], salt: &[T]) -> Vec<F> {
    row.iter()
        .chain(salt.iter())
        .flat_map(|x| x.as_basis_coefficients_slice().iter().copied())
        .collect()
}
