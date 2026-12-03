//! z0 fork, ZK milestone 2: tests of the PQ configurations, the extension fields, the PQ estimator
//! mode and the pinned verifier. Run with
//!   cargo test --release -p openvm-stark-sdk --features pq128 --test pq128
//! and the estimator report with `-- --ignored --nocapture pq128_estimator_report`.
#![cfg(feature = "pq128")]

use num_bigint::BigUint;
use openvm_stark_backend::{
    codec::{Decode, Encode},
    hasher::MerkleHasher,
    keygen::MultiStarkKeygenBuilder,
    p3_field::{
        extension::{BinomiallyExtendable, HasTwoAdicBinomialExtension},
        BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField,
    },
    p3_symmetric::{CryptographicHasher, PaddingFreeSponge},
    proof::Proof,
    soundness::pq::{PqEstimate, PqModel, PqTarget, PqWorkload},
    test_utils::{FibFixture, InteractionsFixture11, TestFixture},
    FiatShamirTranscript, StarkEngine, SystemParams,
};
use openvm_stark_sdk::config::{
    app_params_with_100_bits_security,
    pq::{
        checked_params, estimate, p24_hash_spec, p24_merkle_hasher, p24_perm, pq_app_params,
        pq_recursion_params, pq_root_params, pq_system_params, rom_app_params, sha3_hash_spec,
        Ef10, Ef6, P24Sponge, Perm24, Pq128InnerConfig, Pq128RootConfig, PqConfig, PqCpuEngine,
        PqExpectedAirPublicValues, PqParamSet, PqPublicValuesError, PqRefEngine, PqVerifier,
        PqVerifyError, Rom128InnerConfig, Rom128RootConfig, Sha3MerkleHasher, Shake256Transcript, F,
    },
};
use rand::{rngs::StdRng, Rng, SeedableRng};

const P: u64 = 2013265921;

// ---------------------------------------------------------------------------------------------
// Extension fields
// ---------------------------------------------------------------------------------------------

/// `x^e` for a big exponent, by base-p digits and the Frobenius map: `x^(sum d_i p^i) =
/// prod frob^i(x)^(d_i)`.
fn pow_big<EF: Field + BasedVectorSpace<F>>(x: EF, e: &BigUint, frob: impl Fn(EF, usize) -> EF) -> EF {
    let digits = e.to_radix_le(256);
    let e_digits: Vec<u64> = {
        // re-express in base p
        let mut v = Vec::new();
        let mut n = BigUint::from_bytes_le(&digits);
        let p = BigUint::from(P);
        while n > BigUint::ZERO {
            let d = &n % &p;
            v.push(d.to_u64_digits().first().copied().unwrap_or(0));
            n /= &p;
        }
        v
    };
    let mut acc = EF::ONE;
    for (i, d) in e_digits.into_iter().enumerate() {
        acc *= frob(x, i).exp_u64(d);
    }
    acc
}

fn frob_naive<EF: Field>(x: EF, i: usize) -> EF {
    let mut y = x;
    for _ in 0..i {
        y = y.exp_u64(P);
    }
    y
}

fn check_extension<const D: usize>(w: u32, primes_of_order: &[&str])
where
    F: BinomiallyExtendable<D> + HasTwoAdicBinomialExtension<D>,
{
    type E<const D: usize> = openvm_stark_backend::p3_field::extension::BinomialExtensionField<F, D>;
    // W is the binomial constant, and is neither a square nor (for 5 | D or 3 | D) a 5th/3rd power.
    assert_eq!(<F as BinomiallyExtendable<D>>::W, F::from_u32(w));
    let wf = F::from_u32(w);
    assert_ne!(wf.exp_u64((P - 1) / 2), F::ONE, "W must be a non-square");
    for r in [3u64, 5] {
        if D as u64 % r == 0 {
            assert_ne!(wf.exp_u64((P - 1) / r), F::ONE, "W must not be an r-th power");
        }
    }
    assert_eq!((P - 1) % D as u64, 0);
    assert_eq!(<F as BinomiallyExtendable<D>>::DTH_ROOT, wf.exp_u64((P - 1) / D as u64));

    // X^D = W.
    let x = E::<D>::from_basis_coefficients_fn(|i| if i == 1 { F::ONE } else { F::ZERO });
    assert_eq!(x.exp_u64(D as u64), E::<D>::from(wf));

    // Ring axioms and inverses on random elements (exercises the generic mul/add fallbacks of
    // the vendored p3-monty-31 and p3-field's Frobenius pseudo-inverse).
    let mut rng = StdRng::seed_from_u64(D as u64);
    let rand_e = |rng: &mut StdRng| {
        E::<D>::from_basis_coefficients_fn(|_| F::from_u32(rng.random_range(0..P as u32)))
    };
    for _ in 0..200 {
        let (a, b, c) = (rand_e(&mut rng), rand_e(&mut rng), rand_e(&mut rng));
        assert_eq!((a * b) * c, a * (b * c));
        assert_eq!(a * (b + c), a * b + a * c);
        assert_eq!(a * b, b * a);
        assert_eq!((a - b) + b, a);
        assert_eq!(a.square(), a * a);
        if a != E::<D>::ZERO {
            assert_eq!(a * a.inverse(), E::<D>::ONE);
        }
        // Frobenius is the p-power map.
        assert_eq!(a.exp_u64(P), frob_naive(a, 1));
    }

    // Multiplicative generator: g^((p^D - 1)/q) != 1 for every prime q | p^D - 1.
    let g = E::<D>::GENERATOR;
    let n = BigUint::from(P).pow(D as u32) - 1u32;
    let mut m = n.clone();
    for q in primes_of_order {
        let q: BigUint = q.parse().unwrap();
        assert_eq!(&n % &q, BigUint::ZERO);
        while &m % &q == BigUint::ZERO {
            m /= &q;
        }
        let e = &n / &q;
        assert_ne!(pow_big(g, &e, frob_naive), E::<D>::ONE, "generator has order dividing (p^D-1)/{q}");
    }
    assert_eq!(m, BigUint::from(1u32), "prime list must cover p^D - 1");

    // Two-adic generators: order exactly 2^28 at the top, consistent squares below.
    assert_eq!(<F as HasTwoAdicBinomialExtension<D>>::EXT_TWO_ADICITY, 28);
    let top = E::<D>::two_adic_generator(28);
    assert_eq!(top.exp_power_of_2(28), E::<D>::ONE);
    assert_ne!(top.exp_power_of_2(27), E::<D>::ONE);
    assert_eq!(top.square(), E::<D>::two_adic_generator(27));
}

#[test]
fn babybear10_extension_field() {
    check_extension::<10>(
        11,
        &[
            "2", "3", "5", "11", "31", "941", "26321", "1081891", "32472031",
            "115384818561587951104978331", "144287787771393197906275836256781",
        ],
    );
    assert_eq!(<Ef10 as BasedVectorSpace<F>>::DIMENSION, 10);
}

#[test]
fn babybear6_extension_field() {
    check_extension::<6>(
        22,
        &[
            "2", "3", "5", "7", "13", "31", "1171", "7459", "103237", "345769", "32472031",
            "3939008426310247",
        ],
    );
    assert_eq!(<Ef6 as BasedVectorSpace<F>>::DIMENSION, 6);
}

// ---------------------------------------------------------------------------------------------
// Hashes and transcripts
// ---------------------------------------------------------------------------------------------

#[test]
fn poseidon2_24_leaf_hash_is_padding_free_sponge_and_nodes_are_separated() {
    let perm: Perm24 = p24_perm();
    let mut rng = StdRng::seed_from_u64(1);
    let leaf = P24Sponge::new(perm.clone(), P24Sponge::LEAF_TAG);
    let upstream = PaddingFreeSponge::<Perm24, 24, 8, 16>::new(perm);
    for len in [0usize, 1, 7, 8, 9, 16, 31, 32, 33, 100] {
        let v: Vec<F> = (0..len).map(|_| F::from_u32(rng.random_range(0..P as u32))).collect();
        assert_eq!(leaf.hash_slice(&v), upstream.hash_slice(&v), "len {len}");
    }
    let h = p24_merkle_hasher();
    let l: [F; 16] = core::array::from_fn(|i| F::from_usize(i));
    let r: [F; 16] = core::array::from_fn(|i| F::from_usize(100 + i));
    let concat: Vec<F> = l.iter().chain(r.iter()).copied().collect();
    assert_ne!(h.compress(l, r), h.hash_slice(&concat));
    assert_ne!(h.compress(l, r), h.compress(r, l));
    let spec = p24_hash_spec();
    assert!(spec.merkle_digest_bits > 494.0 && spec.transcript_capacity_bits > 494.0);
}

#[test]
fn sha3_merkle_hasher_domain_separation() {
    let h = Sha3MerkleHasher;
    let a = h.hash_slice(&[F::ONE, F::TWO]);
    assert_eq!(a, h.hash_slice(&[F::ONE, F::TWO]));
    assert_ne!(a, h.hash_slice(&[F::TWO, F::ONE]));
    assert_ne!(a, h.hash_slice(&[F::ONE]));
    let c = h.compress(a, a);
    assert_ne!(c, a);
    assert_eq!(sha3_hash_spec().merkle_digest_bits, 512.0);
}

type RootSc = Pq128RootConfig;

#[test]
fn shake256_transcript_framing_and_sampling() {
    let mut t1 = Shake256Transcript::new();
    let mut t2 = Shake256Transcript::new();
    FiatShamirTranscript::<RootSc>::observe(&mut t1, F::from_u32(5));
    FiatShamirTranscript::<RootSc>::observe(&mut t2, F::from_u32(5));
    let a = FiatShamirTranscript::<RootSc>::sample(&mut t1);
    assert_eq!(a, FiatShamirTranscript::<RootSc>::sample(&mut t2));
    // Consecutive samples differ (stream continues).
    let b = FiatShamirTranscript::<RootSc>::sample(&mut t1);
    assert_ne!(a, b);
    // Different history => different challenge.
    let mut t3 = Shake256Transcript::new();
    FiatShamirTranscript::<RootSc>::observe(&mut t3, F::from_u32(6));
    assert_ne!(a, FiatShamirTranscript::<RootSc>::sample(&mut t3));
    // An observation after sampling changes the next challenge.
    let mut t4 = t1.clone();
    FiatShamirTranscript::<RootSc>::observe(&mut t4, F::ZERO);
    assert_ne!(
        FiatShamirTranscript::<RootSc>::sample(&mut t4),
        FiatShamirTranscript::<RootSc>::sample(&mut t1.clone())
    );
    // Digest framing differs from 16 element observations of the same bytes.
    let mut t5 = Shake256Transcript::new();
    FiatShamirTranscript::<RootSc>::observe_commit(&mut t5, [0u64; 8]);
    let mut t6 = Shake256Transcript::new();
    for _ in 0..16 {
        FiatShamirTranscript::<RootSc>::observe(&mut t6, F::ZERO);
    }
    assert_ne!(
        FiatShamirTranscript::<RootSc>::sample(&mut t5),
        FiatShamirTranscript::<RootSc>::sample(&mut t6)
    );
    // Samples are canonical and spread over the field (coarse bucket check).
    let mut t = Shake256Transcript::new();
    let mut buckets = [0usize; 16];
    for _ in 0..16000 {
        let x = FiatShamirTranscript::<RootSc>::sample(&mut t).as_canonical_u32();
        assert!((x as u64) < P);
        buckets[(x as u64 * 16 / P) as usize] += 1;
    }
    for c in buckets {
        assert!((800..1200).contains(&c), "bucket count {c}");
    }
    // sample_bits works on top of sample.
    let v = FiatShamirTranscript::<RootSc>::sample_bits(&mut t, 20);
    assert!(v < 1 << 20);
}

// ---------------------------------------------------------------------------------------------
// Estimator mode
// ---------------------------------------------------------------------------------------------

#[test]
fn presets_meet_their_targets_without_grinding() {
    for lsh in [12usize, 20, 24] {
        let p = pq_app_params(lsh).expect("app preset");
        assert_eq!(p.logup.pow_bits + p.whir.mu_pow_bits + p.whir.folding_pow_bits + p.whir.query_phase_pow_bits, 0);
        let e = estimate::<Pq128InnerConfig>(&p, PqWorkload::app_family(&p), PqTarget::QROM_128);
        assert!(e.meets_target(), "{e}");
        assert!(e.rbr_bits >= 260.0 && e.security_bits >= 128.0);
        let e = estimate::<Pq128RootConfig>(&p, PqWorkload::app_family(&p), PqTarget::QROM_128);
        assert!(e.meets_target(), "{e}");
    }
    let p = pq_recursion_params(4, 17, 2048).expect("leaf preset");
    assert!(estimate::<Pq128InnerConfig>(&p, PqWorkload::recursion_family(&p), PqTarget::QROM_128).meets_target());
    let p = pq_root_params().expect("root preset");
    assert_eq!(p.log_blowup, 4);
    let e = estimate::<Pq128RootConfig>(&p, PqWorkload::recursion_family(&p), PqTarget::QROM_128);
    assert!(e.meets_target(), "{e}");
    let p = rom_app_params(20).expect("rom preset");
    assert!(estimate::<Rom128InnerConfig>(&p, PqWorkload::app_family(&p), PqTarget::ROM_128).meets_target());
}

#[test]
fn estimator_refuses_parameter_sets_below_target() {
    // Upstream 100-bit app parameters (with 20+15+5 bits of grinding) on BabyBear^10: WHIR far below.
    let p = app_params_with_100_bits_security(20);
    let err = checked_params::<Pq128InnerConfig>(p.clone(), PqWorkload::app_family(&p), PqTarget::QROM_128)
        .unwrap_err();
    assert!(err.failures.iter().any(|f| f.starts_with("whir")), "{:?}", err.failures);
    assert!(err.estimate.ignored_grinding_bits > 0);

    // The BabyBear^6 ROM preset is refused under M-QROM (field too small: every term < 260).
    let p = rom_app_params(20).unwrap();
    let err = checked_params::<Rom128InnerConfig>(p.clone(), PqWorkload::app_family(&p), PqTarget::QROM_128)
        .unwrap_err();
    for term in ["logup", "zerocheck", "whir"] {
        assert!(err.failures.iter().any(|f| f.starts_with(term)), "{term}: {:?}", err.failures);
    }

    // Grinding is not credited: 240-bit queries + 20 bits of query PoW is refused although the
    // upstream calculator (which counts PoW) would reach 260.
    let mut p = pq_system_params(PqTarget::QROM_128, 2, 4, 16, 2048, 3);
    let p_pow = SystemParams::new(2, 4, 16, 2048, 10, 0, 0, p.whir.proximity, 260, p.logup.clone(), 3, 20, 4);
    assert!(p_pow.whir.rounds.iter().zip(&p.whir.rounds).all(|(a, b)| a.num_queries < b.num_queries));
    let e = estimate::<Pq128InnerConfig>(&p_pow, PqWorkload::app_family(&p_pow), PqTarget::QROM_128);
    assert!(!e.meets_target(), "{e}");
    assert_eq!(e.ignored_grinding_bits, 20);

    // A single query fewer in the first round fails the WHIR term.
    p.whir.rounds[0].num_queries -= 3;
    assert!(!estimate::<Pq128InnerConfig>(&p, PqWorkload::app_family(&p), PqTarget::QROM_128).meets_target());

    // Hash bound: a 256-bit Merkle digest is below the QROM bound (n/3 < 128).
    let p = pq_app_params(20).unwrap();
    let mut spec = p24_hash_spec();
    spec.merkle_digest_bits = 256.0;
    let e = PqEstimate::estimate(&p, P as f64, 10, spec, PqWorkload::app_family(&p), PqTarget::QROM_128);
    assert!(e.failures.iter().any(|f| f.starts_with("merkle")), "{e}");
}

/// Prints the estimator output for the presets (the numbers quoted in the M2 status).
#[test]
#[ignore]
fn pq128_estimator_report() {
    let app = pq_app_params(20).unwrap();
    let leaf = pq_recursion_params(4, 17, 2048).unwrap();
    let internal = pq_recursion_params(2, 17, 512).unwrap();
    let root = pq_root_params().unwrap();
    let rom = rom_app_params(20).unwrap();
    let rows: Vec<(&str, PqEstimate)> = vec![
        ("app (inner, P2-24)", estimate::<Pq128InnerConfig>(&app, PqWorkload::app_family(&app), PqTarget::QROM_128)),
        ("leaf (inner, P2-24)", estimate::<Pq128InnerConfig>(&leaf, PqWorkload::recursion_family(&leaf), PqTarget::QROM_128)),
        ("internal (inner, P2-24)", estimate::<Pq128InnerConfig>(&internal, PqWorkload::recursion_family(&internal), PqTarget::QROM_128)),
        ("root (SHA3/SHAKE)", estimate::<Pq128RootConfig>(&root, PqWorkload::recursion_family(&root), PqTarget::QROM_128)),
        ("app, BabyBear^6 (M-ROM)", estimate::<Rom128InnerConfig>(&rom, PqWorkload::app_family(&rom), PqTarget::ROM_128)),
        ("app, BabyBear^6 under M-QROM", estimate::<Rom128InnerConfig>(&rom, PqWorkload::app_family(&rom), PqTarget::QROM_128)),
        ("upstream 100-bit app params on BabyBear^10", {
            let p = app_params_with_100_bits_security(20);
            estimate::<Pq128InnerConfig>(&p, PqWorkload::app_family(&p), PqTarget::QROM_128)
        }),
    ];
    for (name, e) in rows {
        println!("== {name}\n{e}\n");
    }
    let set = PqParamSet {
        config_id: Pq128InnerConfig::CONFIG_ID.into(),
        target: PqTarget::QROM_128,
        params: app,
    };
    println!("app params_id {}", set.params_id());
    assert_eq!(PqTarget::QROM_128.model, PqModel::Qrom);
}

// ---------------------------------------------------------------------------------------------
// End to end with the presets and the pinned verifier
// ---------------------------------------------------------------------------------------------

fn pinned(config_id: &str, params: SystemParams) -> PqParamSet {
    PqParamSet {
        config_id: config_id.into(),
        target: PqTarget::QROM_128,
        params,
    }
}

fn e2e_pinned<E, SC>(params: SystemParams)
where
    SC: PqConfig + openvm_stark_backend::codec::DecodableConfig,
    E: StarkEngine<SC = SC>,
{
    let engine = E::new(params.clone());
    let set = pinned(SC::CONFIG_ID, params.clone());
    for fixture in [0usize, 1] {
        let (vk, proof) = if fixture == 0 {
            FibFixture::new(0, 1, 1 << 10).keygen_and_prove(&engine)
        } else {
            InteractionsFixture11.keygen_and_prove(&engine)
        };
        let verifier = PqVerifier::<SC>::new(set.clone(), vk.clone())
            .expect("locally expected key accepted");
        let est = verifier.verify(&proof).expect("proof verifies under the pinned key");
        assert!(est.meets_target());
        assert_eq!(SC::D_EF, 10);

        // Codec round trip.
        let bytes = proof.encode_to_vec().unwrap();
        let back = Proof::<SC>::decode_from_bytes(&bytes).unwrap();
        verifier.verify(&back).expect("decoded proof verifies");

        // Tampering is rejected.
        let mut bad = proof.clone();
        bad.whir_proof.final_poly[0] += SC::EF::ONE;
        assert!(matches!(verifier.verify(&bad), Err(PqVerifyError::Proof(_))));

        // A vk under different parameters is rejected before verification.
        let mut vk2 = vk.clone();
        vk2.inner.params.whir.rounds[0].num_queries += 1;
        assert!(matches!(
            PqVerifier::<SC>::new(set.clone(), vk2),
            Err(PqVerifyError::ParamsMismatch)
        ));

        // Constructor checks use the actual expected key, not caller-supplied workload bounds.
        let low = pinned(SC::CONFIG_ID, app_params_with_100_bits_security(params.log_stacked_height()));
        let mut low_vk = vk.clone();
        low_vk.inner.params = low.params.clone();
        // keep the key self-consistent (audit ZK-2 check), so the estimator refusal is what fires
        low_vk.pre_hash = openvm_stark_backend::keygen::compute_vk_pre_hash(
            &SC::from_params(low.params.clone()),
            &low_vk.inner,
        );
        assert!(matches!(
            PqVerifier::<SC>::new(low, low_vk),
            Err(PqVerifyError::BelowTarget(_))
        ));
        let other = pinned("babybear^4/poseidon2-16", params.clone());
        assert!(matches!(
            PqVerifier::<SC>::new(other, vk),
            Err(PqVerifyError::ConfigMismatch { .. })
        ));
    }
}

#[test]
fn pq_verifier_rejects_another_program_under_identical_parameters() {
    type SC = Pq128RootConfig;
    let params = pq_app_params(12).unwrap();
    let engine = PqCpuEngine::<SC>::new(params.clone());
    let (expected_vk, expected_proof) = FibFixture::new(0, 1, 1 << 6).keygen_and_prove(&engine);
    let (other_vk, other_proof) = InteractionsFixture11.keygen_and_prove(&engine);
    assert_eq!(expected_vk.inner.params, other_vk.inner.params);

    let verifier = PqVerifier::<SC>::new(pinned(SC::CONFIG_ID, params.clone()), expected_vk.clone())
        .expect("expected program accepted");
    verifier.verify(&expected_proof).expect("expected proof accepted");

    // The second proof is valid under its own key, but cannot change this verifier's program.
    let other_verifier = PqVerifier::<SC>::new(pinned(SC::CONFIG_ID, params), other_vk).unwrap();
    other_verifier.verify(&other_proof).expect("other proof is genuinely valid");
    assert!(verifier.verify(&other_proof).is_err());

    // Mutating a caller's retained key copy cannot change the key owned by the verifier.
    let mut caller_copy = expected_vk;
    caller_copy.inner.params.whir.rounds[0].num_queries += 1;
    assert_ne!(caller_copy.inner.params, verifier.pinned().params);
    verifier.verify(&expected_proof).expect("owned key remains unchanged");
}

#[test]
fn pq_hiding_profile_identity_and_salt_width_are_explicit() {
    let identities = [
        (
            Pq128InnerConfig::CONFIG_ID,
            "babybear^10(x^10-11)/poseidon2-bb24-r8c16-d16",
        ),
        (
            Rom128InnerConfig::CONFIG_ID,
            "babybear^6(x^6-22)/poseidon2-bb24-r8c16-d16",
        ),
        (
            Pq128RootConfig::CONFIG_ID,
            "babybear^10(x^10-11)/sha3-512-merkle/shake256-transcript",
        ),
        (
            Rom128RootConfig::CONFIG_ID,
            "babybear^6(x^6-22)/sha3-512-merkle/shake256-transcript",
        ),
    ];
    for (actual, legacy) in identities {
        #[cfg(feature = "hiding-merkle")]
        assert_eq!(actual, format!("{legacy}/hiding-v2-salt16"));
        #[cfg(not(feature = "hiding-merkle"))]
        assert_eq!(actual, legacy);
    }
    #[cfg(feature = "hiding-merkle")]
    {
        use openvm_stark_backend::StarkProtocolConfig;
        assert_eq!(Pq128InnerConfig::MERKLE_SALT_ELEMS, 16);
        assert_eq!(Pq128RootConfig::MERKLE_SALT_ELEMS, 16);
        assert_eq!(Rom128InnerConfig::MERKLE_SALT_ELEMS, 16);
        assert_eq!(Rom128RootConfig::MERKLE_SALT_ELEMS, 16);
    }
}

/// The expected output is a host literal: F_16 = 987, independently of proof public values.
#[test]
fn pq_verifier_public_values_bind_independent_statement() {
    type SC = Pq128RootConfig;
    let params = pq_app_params(12).unwrap();
    let engine = PqCpuEngine::<SC>::new(params.clone());
    let fixture = FibFixture::new(0, 1, 16);
    let mut builder = MultiStarkKeygenBuilder::<SC>::new(engine.config().clone());
    for air in <FibFixture as TestFixture<SC>>::airs(&fixture) {
        builder.add_required_air(air);
    }
    let pk = builder.generate_pk().unwrap();
    let vk = pk.get_vk();
    let proof = fixture.prove(&engine, &pk);
    let verifier = PqVerifier::<SC>::new(pinned(SC::CONFIG_ID, params), vk).unwrap();
    let expected = vec![PqExpectedAirPublicValues::present(
        0,
        vec![F::ZERO, F::ONE, F::from_u32(987)],
    )];
    assert_eq!(verifier.check_public_values(&proof, &expected), Ok(()));
    verifier
        .verify_with_public_values(&proof, &expected)
        .expect("expected statement verifies");

    let mut wrong = expected.clone();
    wrong[0].public_values.as_mut().unwrap()[2] += F::ONE;
    assert!(matches!(
        verifier.verify_with_public_values(&proof, &wrong),
        Err(PqVerifyError::PublicValues(
            PqPublicValuesError::ValuesMismatch { air_id: 0 }
        ))
    ));

    // This is a genuinely valid proof of a different statement under the identical key.
    // Its independently known F_17 output is 1597, because the initial values are (1, 1).
    let other_proof = FibFixture::new(1, 1, 16).prove(&engine, &pk);
    let other_expected = vec![PqExpectedAirPublicValues::present(
        0,
        vec![F::ONE, F::ONE, F::from_u32(1597)],
    )];
    verifier
        .verify_with_public_values(&other_proof, &other_expected)
        .expect("different statement is valid under its own independently expected values");
    assert!(matches!(
        verifier.verify_with_public_values(&other_proof, &expected),
        Err(PqVerifyError::PublicValues(
            PqPublicValuesError::ValuesMismatch { air_id: 0 }
        ))
    ));

    assert!(matches!(
        verifier.check_public_values(&proof, &[]),
        Err(PqPublicValuesError::AirCount {
            list: "expected claims",
            ..
        })
    ));
    let mut extra = expected.clone();
    extra.push(PqExpectedAirPublicValues::absent(1));
    assert!(matches!(
        verifier.check_public_values(&proof, &extra),
        Err(PqPublicValuesError::AirCount {
            list: "expected claims",
            ..
        })
    ));
    let mut wrong_id = expected.clone();
    wrong_id[0].air_id = 1;
    assert_eq!(
        verifier.check_public_values(&proof, &wrong_id),
        Err(PqPublicValuesError::AirId {
            index: 0,
            actual: 1
        }),
    );

    for extra_value in [false, true] {
        let mut bad_claim = expected.clone();
        let values = bad_claim[0].public_values.as_mut().unwrap();
        if extra_value {
            values.push(F::ZERO);
        } else {
            values.pop();
        }
        assert!(matches!(
            verifier.check_public_values(&proof, &bad_claim),
            Err(PqPublicValuesError::ValueCount {
                list: "expected claim",
                air_id: 0,
                ..
            })
        ));
        let mut bad_proof = proof.clone();
        if extra_value {
            bad_proof.public_values[0].push(F::ZERO);
        } else {
            bad_proof.public_values[0].pop();
        }
        assert!(matches!(
            verifier.check_public_values(&bad_proof, &expected),
            Err(PqPublicValuesError::ValueCount {
                list: "proof",
                air_id: 0,
                ..
            })
        ));
    }
    for extra_air in [false, true] {
        let mut bad_proof = proof.clone();
        if extra_air {
            bad_proof.public_values.push(vec![]);
        } else {
            bad_proof.public_values.pop();
        }
        assert!(matches!(
            verifier.check_public_values(&bad_proof, &expected),
            Err(PqPublicValuesError::AirCount {
                list: "proof public values",
                ..
            })
        ));
        let mut bad_proof = proof.clone();
        if extra_air {
            bad_proof.trace_vdata.push(None);
        } else {
            bad_proof.trace_vdata.pop();
        }
        assert!(matches!(
            verifier.check_public_values(&bad_proof, &expected),
            Err(PqPublicValuesError::AirCount {
                list: "proof trace data",
                ..
            })
        ));
    }

    // A required AIR cannot be omitted even if both proof and application request absence.
    let mut absent = proof.clone();
    absent.trace_vdata[0] = None;
    absent.public_values[0].clear();
    assert_eq!(
        verifier.check_public_values(&absent, &[PqExpectedAirPublicValues::absent(0)]),
        Err(PqPublicValuesError::RequiredAirAbsent { air_id: 0 }),
    );

    // Statement mismatch must be reported before a malformed inner proof is evaluated.
    let mut malformed = proof.clone();
    malformed.whir_proof.final_poly.clear();
    assert!(matches!(
        verifier.verify_with_public_values(&malformed, &wrong),
        Err(PqVerifyError::PublicValues(
            PqPublicValuesError::ValuesMismatch { air_id: 0 }
        ))
    ));
}

#[test]
fn pq_verifier_public_values_enforce_optional_air_slots() {
    type SC = Pq128RootConfig;
    let params = pq_app_params(12).unwrap();
    let engine = PqCpuEngine::<SC>::new(params.clone());
    let fixture = FibFixture::new_with_num_airs(0, 1, 16, 3).with_empty_air_indices(vec![1]);
    let (vk, proof) = fixture.keygen_and_prove(&engine);
    let verifier = PqVerifier::<SC>::new(pinned(SC::CONFIG_ID, params), vk).unwrap();
    let values = vec![F::ZERO, F::ONE, F::from_u32(987)];
    let expected = vec![
        PqExpectedAirPublicValues::present(0, values.clone()),
        PqExpectedAirPublicValues::absent(1),
        PqExpectedAirPublicValues::present(2, values),
    ];
    verifier
        .verify_with_public_values(&proof, &expected)
        .expect("explicit optional absence verifies");

    let mut missing = expected.clone();
    missing.remove(1);
    assert!(matches!(
        verifier.check_public_values(&proof, &missing),
        Err(PqPublicValuesError::AirCount {
            list: "expected claims",
            ..
        })
    ));
    let mut duplicated = expected.clone();
    duplicated[2].air_id = 0;
    assert_eq!(
        verifier.check_public_values(&proof, &duplicated),
        Err(PqPublicValuesError::AirId {
            index: 2,
            actual: 0
        }),
    );
    let mut reordered = expected.clone();
    reordered.swap(0, 2);
    assert_eq!(
        verifier.check_public_values(&proof, &reordered),
        Err(PqPublicValuesError::AirId {
            index: 0,
            actual: 2
        }),
    );
    let mut claimed_present = expected.clone();
    claimed_present[1] = PqExpectedAirPublicValues::present(1, vec![]);
    assert_eq!(
        verifier.check_public_values(&proof, &claimed_present),
        Err(PqPublicValuesError::PresenceMismatch { air_id: 1 }),
    );
    let mut claimed_absent = expected.clone();
    claimed_absent[0] = PqExpectedAirPublicValues::absent(0);
    assert_eq!(
        verifier.check_public_values(&proof, &claimed_absent),
        Err(PqPublicValuesError::PresenceMismatch { air_id: 0 }),
    );

    let mut reordered_proof = proof.clone();
    reordered_proof.trace_vdata.swap(0, 1);
    reordered_proof.public_values.swap(0, 1);
    assert_eq!(
        verifier.check_public_values(&reordered_proof, &expected),
        Err(PqPublicValuesError::PresenceMismatch { air_id: 0 }),
    );
    let mut absent_with_values = proof.clone();
    absent_with_values.public_values[1].push(F::ZERO);
    assert!(matches!(
        verifier.check_public_values(&absent_with_values, &expected),
        Err(PqPublicValuesError::ValueCount {
            list: "proof",
            air_id: 1,
            expected: 0,
            actual: 1
        })
    ));
}

#[test]
fn pq_verifier_public_values_distinguish_present_empty_values() {
    type SC = Pq128RootConfig;
    let params = pq_app_params(12).unwrap();
    let engine = PqCpuEngine::<SC>::new(params.clone());
    let (vk, proof) = InteractionsFixture11.keygen_and_prove(&engine);
    let verifier = PqVerifier::<SC>::new(pinned(SC::CONFIG_ID, params), vk).unwrap();
    // These interaction AIRs independently declare zero public values; both traces are present.
    let expected = vec![
        PqExpectedAirPublicValues::present(0, vec![]),
        PqExpectedAirPublicValues::present(1, vec![]),
    ];
    verifier
        .verify_with_public_values(&proof, &expected)
        .expect("present empty claims verify");
    let mut absent = expected.clone();
    absent[1] = PqExpectedAirPublicValues::absent(1);
    assert_eq!(
        verifier.check_public_values(&proof, &absent),
        Err(PqPublicValuesError::PresenceMismatch { air_id: 1 }),
    );
    let mut duplicated = expected;
    duplicated[1].air_id = 0;
    assert_eq!(
        verifier.check_public_values(&proof, &duplicated),
        Err(PqPublicValuesError::AirId {
            index: 1,
            actual: 0
        }),
    );
}

#[test]
fn pq_inner_preset_end_to_end_cpu_engine() {
    let params = pq_app_params(14).unwrap();
    e2e_pinned::<PqCpuEngine<Pq128InnerConfig>, Pq128InnerConfig>(params);
}

#[test]
fn pq_inner_preset_end_to_end_reference_engine() {
    let params = pq_app_params(12).unwrap();
    e2e_pinned::<PqRefEngine<Pq128InnerConfig>, Pq128InnerConfig>(params);
}

#[test]
fn pq_root_preset_end_to_end_cpu_engine() {
    // App-shaped stacking with the root hash/transcript; the root preset itself (w_stack 18,
    // stacked height 2^20, blowup 4) is exercised by `pq_root_params_prove_fib`.
    let params = pq_app_params(14).unwrap();
    e2e_pinned::<PqCpuEngine<Pq128RootConfig>, Pq128RootConfig>(params);
}

#[test]
fn pq_root_params_prove_fib() {
    let params = pq_root_params().unwrap();
    let engine = PqCpuEngine::<Pq128RootConfig>::new(params.clone());
    let (vk, proof) = FibFixture::new(0, 1, 1 << 12).keygen_and_prove(&engine);
    let verifier = PqVerifier::<Pq128RootConfig>::new(
        pinned(Pq128RootConfig::CONFIG_ID, params.clone()),
        vk,
    )
    .unwrap();
    verifier.verify(&proof).unwrap();
    let q: usize = params.whir.rounds.iter().map(|r| r.num_queries).sum();
    println!(
        "root preset fib proof: {} bytes, WHIR queries {:?} (total {q})",
        proof.encode_to_vec().unwrap().len(),
        params.whir.rounds.iter().map(|r| r.num_queries).collect::<Vec<_>>()
    );
}

#[test]
fn rom_babybear6_end_to_end() {
    let params = rom_app_params(14).unwrap();
    let engine = PqCpuEngine::<Rom128InnerConfig>::new(params.clone());
    let (vk, proof) = FibFixture::new(0, 1, 1 << 10).keygen_and_prove(&engine);
    engine.verify(&vk, &proof).unwrap();
    // Its verifier refuses to pin it as a PQ (M-QROM) parameter set.
    assert!(PqVerifier::<Rom128InnerConfig>::new(
        pinned(Rom128InnerConfig::CONFIG_ID, params.clone()),
        vk.clone()
    )
    .is_err());
    let rom_set = PqParamSet {
        config_id: Rom128InnerConfig::CONFIG_ID.into(),
        target: PqTarget::ROM_128,
        params: params.clone(),
    };
    PqVerifier::<Rom128InnerConfig>::new(rom_set, vk)
        .unwrap()
        .verify(&proof)
        .unwrap();
}

#[test]
fn transcript_binds_the_proof() {
    // The verifier's transcript must start from the configured initial state: any extra
    // observation before verification makes every challenge differ and the proof fail.
    let params = pq_app_params(12).unwrap();
    let inner = PqCpuEngine::<Pq128InnerConfig>::new(params.clone());
    let (vk, proof) = FibFixture::new(0, 1, 1 << 10).keygen_and_prove(&inner);
    let mut ts = openvm_stark_sdk::config::pq::p24_duplex_sponge();
    FiatShamirTranscript::<Pq128InnerConfig>::observe(&mut ts, F::ONE);
    assert!(openvm_stark_backend::verifier::verify(inner.config(), &vk, &proof, &mut ts).is_err());
    let mut ts = openvm_stark_sdk::config::pq::p24_duplex_sponge();
    assert!(openvm_stark_backend::verifier::verify(inner.config(), &vk, &proof, &mut ts).is_ok());

    let root = PqCpuEngine::<Pq128RootConfig>::new(params);
    let (vk, proof) = FibFixture::new(0, 1, 1 << 10).keygen_and_prove(&root);
    let mut ts = Shake256Transcript::new();
    FiatShamirTranscript::<Pq128RootConfig>::observe(&mut ts, F::ONE);
    assert!(openvm_stark_backend::verifier::verify(root.config(), &vk, &proof, &mut ts).is_err());
}

/// Audit findings ZK-1 / ZK-2 (docs/security-audit.md in the z0 project).
#[test]
fn audit_zk1_zero_bit_pow_witness_and_zk2_pre_hash_are_bound() {
    let params = pq_app_params(12).unwrap();
    let engine = PqCpuEngine::<Pq128InnerConfig>::new(params.clone());
    let (vk, proof) = FibFixture::new(0, 1, 1 << 10).keygen_and_prove(&engine);
    // ZK-2: the recomputed pre-hash equals the keygen one; a key with another pre-hash is refused.
    assert_eq!(
        openvm_stark_backend::keygen::compute_vk_pre_hash(engine.config(), &vk.inner),
        vk.pre_hash
    );
    let set = PqParamSet {
        config_id: Pq128InnerConfig::CONFIG_ID.into(),
        target: PqTarget::QROM_128,
        params: params.clone(),
    };
    let mut bad_vk = vk.clone();
    bad_vk.pre_hash[0] += F::ONE;
    assert!(matches!(
        PqVerifier::<Pq128InnerConfig>::new(set.clone(), bad_vk),
        Err(PqVerifyError::PreHashMismatch)
    ));
    let verifier = PqVerifier::<Pq128InnerConfig>::new(set, vk).unwrap();
    verifier.verify(&proof).unwrap();
    // ZK-1: every PoW witness (all 0-bit in the preset) must be the canonical zero.
    let mut bad = proof.clone();
    bad.gkr_proof.logup_pow_witness = F::ONE;
    assert!(verifier.verify(&bad).is_err());
    let mut bad = proof.clone();
    bad.whir_proof.mu_pow_witness = F::ONE;
    assert!(verifier.verify(&bad).is_err());
    let mut bad = proof.clone();
    bad.whir_proof.query_phase_pow_witnesses[0] = F::ONE;
    assert!(verifier.verify(&bad).is_err());
    let mut bad = proof;
    bad.whir_proof.folding_pow_witnesses[0] = F::ONE;
    assert!(verifier.verify(&bad).is_err());
}
