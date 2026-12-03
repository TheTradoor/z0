//! The native AES-256-GCM split equals the aes-gcm 0.11.1 crate.

use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce};
use payment_air::aes::gcm_encrypt;
use rand::{rngs::StdRng, Rng, SeedableRng};

#[test]
fn native_gcm_matches_aes_gcm() {
    let mut rng = StdRng::seed_from_u64(38);
    for (aad_len, pt_len) in [(0, 0), (13, 418), (1789, 418), (16, 32), (5, 1)] {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        rng.fill(&mut key);
        rng.fill(&mut nonce);
        let aad: Vec<u8> = (0..aad_len).map(|_| rng.random()).collect();
        let pt: Vec<u8> = (0..pt_len).map(|_| rng.random()).collect();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let mut buf = pt.clone();
        cipher.encrypt_in_place(&Nonce::from(nonce), &aad, &mut buf).unwrap();
        assert_eq!(gcm_encrypt(&key, &nonce, &aad, &pt), buf, "aad {aad_len} pt {pt_len}");
    }
}
