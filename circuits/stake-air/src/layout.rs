//! Byte layouts and domain strings of z0-stake (`bond.rs`, `attest.rs`, `transport.rs`),
//! restated here because the crate keeps them private. Every constant is checked against the
//! native code in `tests/layout.rs` (encode with z0-stake, compare offsets / hashes).

/// Bond note opening (`BondNote::private_opening_bytes`): 14 framed fields, 494 bytes.
pub mod bond {
    pub const DOMAIN: &[u8] = b"z0.stake.bond-opening.v1";
    pub const VERSION: u16 = 1;
    /// `(frame offset, value length)` of the 14 fields, in order.
    pub const FIELDS: [(usize, usize); 14] = {
        // The first field is the domain string.
        let lens = [DOMAIN.len(), 2, 32, 4, 32, 8, 64, 64, 64, 64, 8, 8, 32, 32];
        let mut out = [(0usize, 0usize); 14];
        let mut off = 0;
        let mut i = 0;
        while i < 14 {
            out[i] = (off, lens[i]);
            off += 4 + lens[i];
            i += 1;
        }
        out
    };
    const fn val(i: usize) -> usize {
        FIELDS[i].0 + 4
    }
    pub const LEN: usize = FIELDS[13].0 + 4 + 32;
    pub const CHAIN: usize = val(2);
    pub const CREATION_VERSION: usize = val(3);
    pub const ASSET: usize = val(4);
    pub const DENOMINATION: usize = val(5);
    pub const OWNER_BINDING: usize = val(6);
    pub const NF_BINDING: usize = val(7);
    pub const VOTING_BINDING: usize = val(8);
    pub const STAKE_BINDING: usize = val(9);
    pub const ACTIVATION: usize = val(10);
    pub const UNLOCK: usize = val(11);

    /// Constant bytes of a decodable opening: frame lengths, domain, version, native asset.
    pub fn constants() -> Vec<(usize, Vec<u8>)> {
        let mut c: Vec<(usize, Vec<u8>)> = FIELDS.iter().map(|&(off, n)| (off, (n as u32).to_be_bytes().to_vec())).collect();
        c.push((val(0), DOMAIN.to_vec()));
        c.push((val(1), VERSION.to_be_bytes().to_vec()));
        c.push((ASSET, vec![0; 32]));
        c
    }
}

pub const BOND_COMMITMENT_DOMAIN: &[u8] = b"z0.stake.bond-commitment.v1";
pub const BOND_SECRET_BINDING_DOMAIN: &[u8] = b"z0.stake.bond-nullifier-secret-binding.v1";
pub const BOND_NULLIFIER_DOMAIN: &[u8] = b"z0.stake.bond-nullifier.v1";
pub const STAKE_SECRET_BINDING_DOMAIN: &[u8] = b"z0.stake.stake-secret-binding.v1";
pub const VOTE_NULLIFIER_DOMAIN: &[u8] = b"z0.stake.vote-nullifier.v2";
pub const EXIT_TAG_DOMAIN: &[u8] = b"z0.stake.exit-tag.v1";
pub const MASK_DOMAIN: &[u8] = b"z0.stake.equivocation-mask.v1";
pub const CHALLENGE_DOMAIN: &[u8] = b"z0.stake.equivocation-challenge.v1";

pub const ATTESTATION_INPUT_DOMAIN: &[u8] = b"z0.stake.prover-attestation-input.v1";
pub const BOND_EXIT_INPUT_DOMAIN: &[u8] = b"z0.stake.prover-bond-exit-input.v1";
pub const BOND_CREATE_INPUT_DOMAIN: &[u8] = b"z0.stake.prover-bond-create-input.v1";
pub const UNBOND_INPUT_DOMAIN: &[u8] = b"z0.stake.prover-unbond-request-input.v1";
pub const TRANSPORT_STAKE_FORMAT_VERSION: u16 = 1;

/// `verify_authorization` message prefix (z0-crypto `authorization_bytes`).
pub const AUTHORIZATION_DOMAIN: &[u8] = b"z0.crypto.authorization.v1";
pub const AUTH_SUITE_VERSION: u16 = 1;
/// `M' = frame(domain) || frame(suite) || frame(ctx.encode() 80 B) || frame(message 64 B)`.
pub const MPRIME_LEN: usize = 4 + AUTHORIZATION_DOMAIN.len() + 4 + 2 + 4 + 80 + 4 + 64;

pub fn frame(out: &mut Vec<u8>, f: &[u8]) {
    out.extend_from_slice(&(f.len() as u32).to_be_bytes());
    out.extend_from_slice(f);
}

pub fn mprime(ctx: &z0_crypto::Context, message: &[u8; 64]) -> Vec<u8> {
    let mut m = vec![];
    frame(&mut m, AUTHORIZATION_DOMAIN);
    frame(&mut m, &AUTH_SUITE_VERSION.to_be_bytes());
    frame(&mut m, &ctx.encode());
    frame(&mut m, message);
    m
}

/// `hash_fields`: framed SHA3-512 (domain, then each field).
pub fn hash_fields(domain: &[u8], fields: &[&[u8]]) -> [u8; 64] {
    use sha3::{Digest, Sha3_512};
    let mut h = Sha3_512::new();
    h.update((domain.len() as u32).to_be_bytes());
    h.update(domain);
    for f in fields {
        h.update((f.len() as u32).to_be_bytes());
        h.update(f);
    }
    h.finalize().into()
}

/// Strict framed reader (`codec::Reader` of z0-stake).
pub struct Rd<'a>(pub &'a [u8]);
impl<'a> Rd<'a> {
    pub fn field(&mut self) -> Option<&'a [u8]> {
        let n = u32::from_be_bytes(self.0.get(..4)?.try_into().ok()?) as usize;
        let v = self.0.get(4..4 + n)?;
        self.0 = &self.0[4 + n..];
        Some(v)
    }
    pub fn fixed<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.field()?.try_into().ok()
    }
    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.fixed()?))
    }
    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.fixed()?))
    }
    pub fn header(&mut self, domain: &[u8]) -> Option<()> {
        (self.field()? == domain && u16::from_be_bytes(self.fixed()?) == TRANSPORT_STAKE_FORMAT_VERSION).then_some(())
    }
    pub fn path(&mut self, depth: usize) -> Option<(u64, Vec<[u8; 64]>)> {
        let index = self.u64()?;
        let s = self.field()?;
        if s.len() != 64 * depth || index >> depth != 0 {
            return None;
        }
        Some((index, s.chunks(64).map(|c| c.try_into().unwrap()).collect()))
    }
    pub fn done(&self) -> bool {
        self.0.is_empty()
    }
}
