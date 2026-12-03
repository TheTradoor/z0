//! The native ML-KEM-1024 split equals ml-kem 0.3.3 `encapsulate_deterministic`.

use ml_kem::{EncapsulationKey1024, TryKeyInit};
use payment_air::kem::encaps;
use rand::{rngs::StdRng, Rng, SeedableRng};
use z0_crypto::RecipientKey;

#[test]
fn native_encaps_matches_ml_kem() {
    let mut rng = StdRng::seed_from_u64(203);
    for _ in 0..4 {
        let ek = RecipientKey::generate().unwrap().public_key();
        let mut m = [0u8; 32];
        rng.fill(&mut m);
        let ours = encaps(&ek, &m).expect("sampling");
        assert!(ours.ek_valid);
        let key = EncapsulationKey1024::new_from_slice(&ek).unwrap();
        let (ct, k) = key.encapsulate_deterministic(&m.into());
        assert_eq!(ours.ct, ct.as_slice());
        assert_eq!(&ours.k[..], k.as_slice());
    }
}
