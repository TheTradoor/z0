//! Deterministic key derivation from the 24-word recovery phrase.
//!
//! The phrase encodes 256 bits of entropy `E` ([`crate::mnemonic`], BIP-39 English words and
//! checksum). Every wallet secret is derived from `E` with SHAKE256 under a distinct label:
//!
//! ```text
//! derive(label, n) = SHAKE256( u32be(len D) || D || u32be(len label) || label || E )[..n]
//!                    D = "z0.wallet.recovery-phrase.v1"
//! ML-DSA-87 seed (owner / spend authorization key)   = derive("ml-dsa-87", 32)
//! ML-KEM-1024 seed (d || z, recipient decryption key) = derive("ml-kem-1024", 64)
//! nullifier secret                                    = derive("nullifier-secret", 32)
//! ```
//!
//! The seeds go through the existing constructors (`AuthorizationKey::from_backup_seed`,
//! `RecipientKey::from_backup_seed`, `NullifierSecret::from_backup`), the same ones a sealed
//! backup is restored with. FIPS 204 and FIPS 203 key generation from a seed is deterministic,
//! so the same words always give the same keys and the same z0 address.
//!
//! There is no passphrase extension: the wallet passphrase only encrypts the wallet file, so
//! anyone holding the 24 words holds the wallet.
//!
//! `E` has 256 bits, so a Grover search costs about 2^128 evaluations, matching the PQ128 target
//! of ML-DSA-87 and ML-KEM-1024. The 8-bit checksum only catches typing errors.

use shake::{ExtendableOutput, Shake256, Update, XofReader};
use z0_crypto::{AuthorizationKey, RecipientKey, AUTHORIZATION_SEED_BYTES, RECIPIENT_SEED_BYTES};
use z0_relation::{NullifierSecret, WalletKeys};
use zeroize::Zeroizing;

use crate::mnemonic::ENTROPY_BYTES;
use crate::WalletError;

const DOMAIN: &[u8] = b"z0.wallet.recovery-phrase.v1";

/// SHAKE256 over length-framed fields, `out.len()` bytes.
pub(crate) fn shake_framed(fields: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    for f in fields {
        h.update(&(f.len() as u32).to_be_bytes());
        h.update(f);
    }
    h.finalize_xof().read(out);
}

fn derive<const N: usize>(entropy: &[u8; ENTROPY_BYTES], label: &[u8]) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    // The entropy is the last field; its length is fixed, the frame keeps the encoding uniform.
    shake_framed(&[DOMAIN, label, entropy], out.as_mut_slice());
    out
}

/// The wallet keys of a recovery phrase's entropy.
pub fn keys_from_entropy(entropy: &[u8; ENTROPY_BYTES]) -> Result<WalletKeys, WalletError> {
    let auth = derive::<AUTHORIZATION_SEED_BYTES>(entropy, b"ml-dsa-87");
    let kem = derive::<RECIPIENT_SEED_BYTES>(entropy, b"ml-kem-1024");
    let nf = derive::<32>(entropy, b"nullifier-secret");
    let ke = |e: z0_crypto::Error| WalletError::Keys(format!("key derivation: {e:?}"));
    Ok(WalletKeys::from_parts(
        AuthorizationKey::from_backup_seed(auth).map_err(ke)?,
        RecipientKey::from_backup_seed(kem).map_err(ke)?,
        NullifierSecret::from_backup(nf),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: [u8; 32] = *b"z0-dev\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

    #[test]
    fn phrase_to_keys_is_deterministic() {
        let e = [0x42u8; 32];
        let (a, b) = (keys_from_entropy(&e).unwrap(), keys_from_entropy(&e).unwrap());
        assert_eq!(a.authorization_key().public_key(), b.authorization_key().public_key());
        assert_eq!(a.recipient_key().public_key(), b.recipient_key().public_key());
        assert_eq!(*a.nullifier_secret().export_backup(), *b.nullifier_secret().export_backup());
        assert!(a.recipient_capability(CHAIN).unwrap() == b.recipient_capability(CHAIN).unwrap());
        // One bit of entropy changes every key.
        let mut e2 = e;
        e2[31] ^= 1;
        let c = keys_from_entropy(&e2).unwrap();
        assert_ne!(a.authorization_key().public_key(), c.authorization_key().public_key());
        assert_ne!(a.recipient_key().public_key(), c.recipient_key().public_key());
        assert_ne!(*a.nullifier_secret().export_backup(), *c.nullifier_secret().export_backup());
        // Distinct labels: the three secrets differ from each other.
        let auth = a.authorization_key().export_backup_seed();
        let nf = a.nullifier_secret().export_backup();
        assert_ne!(&auth[..], &nf[..]);
        assert_ne!(&a.recipient_key().export_backup_seed()[..32], &nf[..]);
    }

    /// Pins the derivation: a change to the labels or framing would silently make every
    /// written phrase restore a different (empty) wallet.
    #[test]
    fn derivation_vector() {
        let e = [0u8; 32];
        let nf = derive::<32>(&e, b"nullifier-secret");
        let mut manual = [0u8; 32];
        let mut h = Shake256::default();
        for f in [DOMAIN, b"nullifier-secret".as_slice(), &e] {
            h.update(&(f.len() as u32).to_be_bytes());
            h.update(f);
        }
        h.finalize_xof().read(&mut manual);
        assert_eq!(*nf, manual);
        let k = keys_from_entropy(&e).unwrap();
        assert_eq!(*k.nullifier_secret().export_backup(), manual);
        assert_eq!(*k.authorization_key().export_backup_seed(), *derive::<32>(&e, b"ml-dsa-87"));
    }

    /// The all-zero-entropy phrase ("abandon" x 23, "art") and its addresses on z0-dev, pinned:
    /// a change to the word codec, the labels, the framing or the subaddress derivation shows
    /// up here.
    #[test]
    fn pinned_phrase_vector() {
        let phrase = format!("{} art", ["abandon"; 23].join(" "));
        let e = crate::mnemonic::phrase_to_entropy(&phrase).unwrap();
        assert_eq!(*e, [0u8; 32]);
        let k = keys_from_entropy(&e).unwrap();
        let chain = crate::chain_id_for_network("z0-dev");
        let primary = k.recipient_capability(chain).unwrap().to_bytes();
        assert_eq!(crate::fingerprint(&primary), "z0dev1f6gjseq3\u{2026}un87wpt8");
        let sub1 = crate::subaddress::capability(chain, &k.authorization_key().public_key(), &k.recipient_key().public_key(), k.nullifier_secret(), 1).unwrap();
        assert_eq!(crate::fingerprint(&sub1.to_bytes()), "z0dev1634qmgsg\u{2026}dp34pnd4");
    }
}
