//! z0 fork, feature `pq128`: Poseidon2-BabyBear-24 Merkle hasher of the PQ inner configuration
//! (rate 8, capacity 16, 16-element digests).
//!
//! Lives in the backend (not the SDK) so that prover backends can recognise it by type and use
//! packed (SIMD) implementations of exactly the same function; see `openvm-cpu-backend`.
//!
//! * Leaves: padding-free overwrite sponge with zero IV (identical to Plonky3's
//!   `PaddingFreeSponge<Perm24, 24, 8, 16>`).
//! * Nodes: the same sponge over `left || right` (32 elements, 4 permutations) with the domain
//!   tag `1` in the last capacity element of the initial state.
//!
//! Both are generic over the element type `T` (BabyBear or its packing), so one code path defines
//! the scalar and the packed hash.

use p3_baby_bear::{default_babybear_poseidon2_24, BabyBear, Poseidon2BabyBear};
use p3_field::PrimeCharacteristicRing;
use p3_symmetric::{CryptographicHasher, Permutation, PseudoCompressionFunction};

use crate::hasher::Hasher;

/// Poseidon2 permutation width.
pub const P24_WIDTH: usize = 24;
/// Sponge rate (elements absorbed per permutation).
pub const P24_RATE: usize = 8;
/// Sponge capacity in elements (`16 * log2(p) ~ 495` bits).
pub const P24_CAPACITY: usize = P24_WIDTH - P24_RATE;
/// Digest length in elements (`16 * log2(p) ~ 495` bits).
pub const P24_DIGEST_SIZE: usize = 16;

pub type Perm24 = Poseidon2BabyBear<P24_WIDTH>;
pub type P24Digest = [BabyBear; P24_DIGEST_SIZE];

/// Padding-free overwrite-mode sponge over Poseidon2-BabyBear-24 with a fixed domain tag in the
/// last capacity element of the initial state. Tag 0 is exactly Plonky3's `PaddingFreeSponge`.
#[derive(Clone, Debug)]
pub struct P24Sponge {
    perm: Perm24,
    tag: u32,
}

impl P24Sponge {
    pub const LEAF_TAG: u32 = 0;
    pub const NODE_TAG: u32 = 1;

    pub fn new(perm: Perm24, tag: u32) -> Self {
        Self { perm, tag }
    }

    pub fn perm(&self) -> &Perm24 {
        &self.perm
    }

    /// The sponge over any element type the permutation acts on (scalar or packed).
    #[inline]
    pub fn hash_generic<T, I>(&self, input: I) -> [T; P24_DIGEST_SIZE]
    where
        T: PrimeCharacteristicRing + Copy,
        Perm24: Permutation<[T; P24_WIDTH]>,
        I: IntoIterator<Item = T>,
    {
        let mut state = [T::ZERO; P24_WIDTH];
        state[P24_WIDTH - 1] = T::from_u32(self.tag);
        let mut idx = 0;
        let mut pending = false;
        for x in input {
            state[idx] = x;
            idx += 1;
            pending = true;
            if idx == P24_RATE {
                self.perm.permute_mut(&mut state);
                idx = 0;
                pending = false;
            }
        }
        if pending {
            self.perm.permute_mut(&mut state);
        }
        core::array::from_fn(|i| state[i])
    }

    /// Two digests, absorbed in 4 full rate blocks (no iterator overhead).
    #[inline]
    pub fn hash_pair<T>(&self, left: &[T; P24_DIGEST_SIZE], right: &[T; P24_DIGEST_SIZE]) -> [T; P24_DIGEST_SIZE]
    where
        T: PrimeCharacteristicRing + Copy,
        Perm24: Permutation<[T; P24_WIDTH]>,
    {
        let mut state = [T::ZERO; P24_WIDTH];
        state[P24_WIDTH - 1] = T::from_u32(self.tag);
        for block in [&left[..8], &left[8..], &right[..8], &right[8..]] {
            state[..P24_RATE].copy_from_slice(block);
            self.perm.permute_mut(&mut state);
        }
        core::array::from_fn(|i| state[i])
    }
}

impl CryptographicHasher<BabyBear, P24Digest> for P24Sponge {
    fn hash_iter<I>(&self, input: I) -> P24Digest
    where
        I: IntoIterator<Item = BabyBear>,
    {
        self.hash_generic(input)
    }
}

/// Node compression: the tagged sponge over `left || right` (32 elements, 4 permutations).
#[derive(Clone, Debug)]
pub struct P24SpongeCompress {
    sponge: P24Sponge,
}

impl P24SpongeCompress {
    pub fn new(perm: Perm24) -> Self {
        Self {
            sponge: P24Sponge::new(perm, P24Sponge::NODE_TAG),
        }
    }

    pub fn sponge(&self) -> &P24Sponge {
        &self.sponge
    }
}

impl PseudoCompressionFunction<P24Digest, 2> for P24SpongeCompress {
    fn compress(&self, [left, right]: [P24Digest; 2]) -> P24Digest {
        self.sponge.hash_pair(&left, &right)
    }
}

pub type P24MerkleHasher = Hasher<BabyBear, P24Digest, P24Sponge, P24SpongeCompress>;

pub fn p24_merkle_hasher() -> P24MerkleHasher {
    let perm = default_babybear_poseidon2_24();
    Hasher::new(
        P24Sponge::new(perm.clone(), P24Sponge::LEAF_TAG),
        P24SpongeCompress::new(perm),
    )
}
