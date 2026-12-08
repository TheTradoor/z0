//! Proof format of the zero-knowledge suite: WHIR geometry of the pinned parameter set, size of a
//! 1x2 payment on the wire, and refusal of changed proofs.
#![cfg(feature = "pqzk")]
#[path = "common/fixture.rs"]
mod fixture;

use fixture::{build, Keys, Opts};
use openvm_stark_backend::{
    codec::{Decode, Encode},
    keygen::types::MultiStarkVerifyingKey,
    p3_field::PrimeCharacteristicRing,
    proof::Proof,
    pruned_paths,
    prover::{AirProvingContext, DeviceDataTransporter, ProvingContext},
    StarkEngine, StarkProtocolConfig,
};
use payment_air::{
    engine,
    payment::{build_payment, setup_airs, KeyMode, Shape},
    suite::{encode_vk, sha3_hex, SuiteVerifier, MANIFEST},
    wire::{self, Prep},
    Engine, EF, F, PARAMS_ID, SC,
};

fn to_wire(e: &Engine, vk: &MultiStarkVerifyingKey<SC>, proof: &Proof<SC>, prep: Option<&Prep>) -> Vec<u8> {
    wire::encode(e, vk, proof, prep).unwrap()
}

fn from_wire(e: &Engine, vk: &MultiStarkVerifyingKey<SC>, bytes: &[u8], pvs: &[Vec<F>], prep: Option<&Prep>) -> Result<(), String> {
    let w = wire::decode(e, bytes, pvs.to_vec(), prep)?;
    wire::verify(e, vk, &w, prep)
}

#[test]
fn fold2_payment_proof_verifies_and_changed_proofs_fail() {
    assert_eq!(PARAMS_ID, "fork-pq128-zk-m5pre-k2-list4");
    let e = engine(20);
    let params = e.config().params().clone();
    let queries: Vec<usize> = params.whir.rounds.iter().map(|r| r.num_queries).collect();
    assert_eq!((params.whir.k, params.log_blowup, queries.as_slice()), (2, 2, &[315usize, 197, 143, 113, 93][..]));
    assert_eq!(params.whir.proximity, openvm_stark_backend::WhirProximityStrategy::ListDecoding { m: 4 });
    assert_eq!(params.log_final_poly_len(), 10);

    let dir = std::env::temp_dir().join(format!("pa2-format-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let keys = Keys::generate(1, 2);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = build(&keys, 61, true, o);
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::D2).unwrap();
    let (pk, vk) = payment_air::keygen(&e, &built.airs);
    let vk_bytes = encode_vk(&vk);
    std::fs::write(dir.join("vk_1x2.bin"), &vk_bytes).unwrap();
    let manifest = format!("1 2 {} vk_1x2.bin\n", sha3_hex(&vk_bytes));
    std::fs::write(dir.join(MANIFEST), &manifest).unwrap();
    let s = SuiteVerifier::load(&dir, &sha3_hex(manifest.as_bytes()), KeyMode::D2, 20).expect("suite loads");
    std::fs::remove_dir_all(&dir).ok();
    let sv = s.shape(Shape::new(1, 2).unwrap()).unwrap();
    let prep = sv.inner.prep.as_ref();
    assert!(prep.is_some(), "the suite rebuilds the preprocessed commitment");

    let t = std::time::Instant::now();
    let d_pk = e.device().transport_pk_to_device(&pk);
    let ctx = ProvingContext::new(built.traces.into_iter().map(|(t, pv)| AirProvingContext::simple(t, pv)).enumerate().collect());
    let proof = e.prove(&d_pk, ctx).expect("proves");
    let prove_s = t.elapsed().as_secs_f64();
    let body = proof.encode_to_vec().unwrap();
    let t = std::time::Instant::now();
    let bytes = sv.encode(&proof).unwrap();
    let encode_s = t.elapsed().as_secs_f64();
    let t = std::time::Instant::now();
    s.verify(&a.fields.statement, &bytes, &a.fields.context).expect("the payment verifies");
    let verify_s = t.elapsed().as_secs_f64();
    let t = std::time::Instant::now();
    e.verify(&vk, &proof).unwrap();
    let engine_verify_s = t.elapsed().as_secs_f64();
    let hasher = e.config().hasher();
    let queries =
        openvm_stark_backend::verifier::verify_queries(e.config(), &vk, &proof, &mut e.initial_transcript()).unwrap();

    let w = &proof.whir_proof;
    let rows: usize = w.initial_round_opened_rows.iter().map(|c| c.len() * c[0].len() * c[0][0].len()).sum();
    eprintln!(
        "1x2 {PARAMS_ID}: {} bytes on the wire ({} with full paths), prove {prove_s:.1} s, encode {encode_s:.2} s,          verify from bytes {verify_s:.2} s (engine alone {engine_verify_s:.2} s), opened rows {rows} elements x 4 bytes, widths {:?}",
        bytes.len(),
        body.len(),
        w.initial_round_opened_rows.iter().map(|c| c[0][0].len()).collect::<Vec<_>>(),
    );
    assert_eq!(w.initial_round_opened_rows[0].len(), 315);
    assert_eq!(w.initial_round_opened_rows[0][0].len(), 4);
    assert_eq!(w.codeword_opened_values.iter().map(Vec::len).collect::<Vec<_>>(), [197, 143, 113, 93]);
    assert!(w.codeword_opened_values.iter().all(|r| r.iter().all(|q| q.len() == 4)));
    // 4,142,309 bytes with folding factor 4, full paths and 4 bytes per field element
    assert!(bytes.len() < 2_000_000, "{} bytes", bytes.len());

    // a changed proof either has no wire encoding or its bytes are refused
    let refused = |p: &Proof<SC>, what: &str| {
        assert!(e.verify(&vk, p).is_err(), "{what}: engine");
        if let Ok(b) = pruned_paths::encode(p, hasher, &queries, prep) {
            assert!(s.verify(&a.fields.statement, &b, &a.fields.context).is_err(), "{what}: wire");
        }
    };
    let mut bad = proof.clone();
    bad.whir_proof.initial_round_opened_rows[0][0][0][0] += F::ONE;
    refused(&bad, "opened row of the common main");
    let mut bad = proof.clone();
    let last = bad.whir_proof.initial_round_opened_rows.len() - 1;
    let q = bad.whir_proof.initial_round_opened_rows[last].len() - 1;
    bad.whir_proof.initial_round_opened_rows[last][q][3][0] += F::ONE;
    refused(&bad, "opened row of the last commitment");
    for round in 0..3 {
        let mut bad = proof.clone();
        bad.whir_proof.codeword_opened_values[round][0][0] += EF::ONE;
        refused(&bad, "codeword value");
        let mut bad = proof.clone();
        let other = bad.whir_proof.codeword_merkle_proofs[round][1][0];
        bad.whir_proof.codeword_merkle_proofs[round][0][0] = other;
        refused(&bad, "codeword Merkle path");
    }
    let mut bad = proof.clone();
    let other = bad.whir_proof.initial_round_merkle_proofs[0][1][0];
    bad.whir_proof.initial_round_merkle_proofs[0][0][0] = other;
    refused(&bad, "initial Merkle path");
    let mut bad = proof.clone();
    bad.whir_proof.final_poly[0] += EF::ONE;
    refused(&bad, "final polynomial");
    let mut bad = proof.clone();
    *bad.whir_proof.ood_values.last_mut().unwrap() += EF::ONE;
    refused(&bad, "out-of-domain value");
    let mut bad = proof.clone();
    bad.batch_constraint_proof.column_openings[0][0][0] += EF::ONE;
    refused(&bad, "column opening");
    // rotations only where read: one more opening, or one fewer, is refused
    let (sent, dropped) = rotations(&vk);
    eprintln!("1x2 rotated openings: {sent} sent, {dropped} not read on the next row and not sent");
    assert!(sent > 0 && dropped > 0);
    let at = |read: bool| {
        let order = trace_order(&vk, &proof);
        order.iter().enumerate().find_map(|(t, &air)| {
            let rot = vk.inner.per_air[air].rot_columns();
            if !vk.inner.per_air[air].params.need_rot {
                return None;
            }
            rot.iter().enumerate().find_map(|(p, cols)| {
                let j = cols.iter().position(|&r| r == read)?;
                Some((t, p, j + cols[..j].iter().filter(|&&r| r).count() + 1))
            })
        })
    };
    let (t, p, i) = at(false).unwrap();
    let mut bad = proof.clone();
    bad.batch_constraint_proof.column_openings[t][p].insert(i, EF::ZERO);
    refused(&bad, "a rotation nothing reads");
    let (t, p, i) = at(true).unwrap();
    let mut bad = proof.clone();
    bad.batch_constraint_proof.column_openings[t][p].remove(i);
    refused(&bad, "a rotation left out");
    let mut bad = proof.clone();
    let r = bad.whir_proof.codeword_opened_values.len() - 1;
    bad.whir_proof.codeword_opened_values[r].pop();
    bad.whir_proof.codeword_merkle_proofs[r].pop();
    bad.whir_proof.codeword_salts[r].pop();
    assert!(
        pruned_paths::encode(&bad, hasher, &queries, prep)
            .map_or(true, |b| s.verify(&a.fields.statement, &b, &a.fields.context).is_err()),
        "one query fewer in the last round"
    );
    // the encoding with full paths is not accepted on the wire
    assert!(s.verify(&a.fields.statement, &body, &a.fields.context).is_err());
    // the same proof with the preprocessed openings in the bytes, and in an earlier revision
    let with_prep = pruned_paths::encode(&proof, hasher, &queries, None).unwrap();
    assert!(with_prep.len() > bytes.len());
    assert!(s.verify(&a.fields.statement, &with_prep, &a.fields.context).is_err());
    let mut old = bytes.clone();
    old[1] = (old[1] & 0xf0) | (pruned_paths::WIRE_REVISION as u8 - 1);
    assert!(s.verify(&a.fields.statement, &old, &a.fields.context).unwrap_err().contains("revision"));
    // rows that are not the key's are not encoded
    let mut bad = proof.clone();
    bad.whir_proof.initial_round_opened_rows[1][0][0][0] += F::ONE;
    assert!(pruned_paths::encode(&bad, hasher, &queries, prep).is_err());
    // round trip: the bytes decode to the proof
    from_wire(&e, &vk, &bytes, &proof.public_values, prep).expect("verifies from bytes");
    let (back, _) = pruned_paths::decode::<SC>(&bytes, proof.public_values.clone(), prep).unwrap();
    assert_eq!(back.public_values, proof.public_values);
    assert_eq!(back.whir_proof.codeword_opened_values, proof.whir_proof.codeword_opened_values);
    assert_eq!(back.whir_proof.initial_round_opened_rows[0], proof.whir_proof.initial_round_opened_rows[0]);
    // other public values
    let mut pvs = proof.public_values.clone();
    pvs.iter_mut().find(|v| !v.is_empty()).unwrap()[0] += F::ONE;
    assert!(from_wire(&e, &vk, &bytes, &pvs, prep).is_err());

    // one flipped bit at 96 places spread over the encoding, and truncation
    for i in 0..96 {
        let mut b = bytes.clone();
        let at = 4 + i * (b.len() - 5) / 95;
        b[at] ^= 1 << (i % 8);
        assert!(s.verify(&a.fields.statement, &b, &a.fields.context).is_err(), "flipped bit at byte {at}");
    }
    assert!(s.verify(&a.fields.statement, &bytes[..bytes.len() - 1], &a.fields.context).is_err());
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(s.verify(&a.fields.statement, &longer, &a.fields.context).is_err());
    assert!(Proof::<SC>::decode_from_bytes(&body).is_ok());
}

/// Size and cost of one shape with note version 3, e.g. `PA2_SHAPE=8x2`.
#[test]
#[ignore]
fn fold2_shape_size() {
    let shape = std::env::var("PA2_SHAPE").unwrap_or_else(|_| "2x2".into());
    let (n_in, n_out) = shape.split_once('x').map(|(i, o)| (i.parse().unwrap(), o.parse().unwrap())).unwrap();
    let e = engine(20);
    let dir = std::env::temp_dir().join(format!("pa2-shape-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let keys = Keys::generate(n_in, n_out);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = fixture::build_v(&keys, 61, true, o, 10_080, fixture::PARENT, 3);
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::D2).unwrap();
    let (pk, vk) = payment_air::keygen(&e, &built.airs);
    let vk_bytes = encode_vk(&vk);
    std::fs::write(dir.join("vk.bin"), &vk_bytes).unwrap();
    let manifest = format!("note 3\n{n_in} {n_out} {} vk.bin\n", sha3_hex(&vk_bytes));
    std::fs::write(dir.join(MANIFEST), &manifest).unwrap();
    let s = SuiteVerifier::load(&dir, &sha3_hex(manifest.as_bytes()), KeyMode::D2, 20).expect("suite loads");
    std::fs::remove_dir_all(&dir).ok();

    let t = std::time::Instant::now();
    let d_pk = e.device().transport_pk_to_device(&pk);
    // the device key holds its own copy: 8x2 does not fit in 14 GB with both
    drop(pk);
    drop(built.airs);
    let ctx = ProvingContext::new(built.traces.into_iter().map(|(t, pv)| AirProvingContext::simple(t, pv)).enumerate().collect());
    let proof = e.prove(&d_pk, ctx).expect("proves");
    let prove_s = t.elapsed().as_secs_f64();
    drop(d_pk);
    let body = proof.encode_to_vec().unwrap();
    let bytes = s.shape(Shape::new(n_in, n_out).unwrap()).unwrap().encode(&proof).unwrap();
    let hwm = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM")).map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")))
        .unwrap_or_default();
    eprintln!("{shape} {PARAMS_ID} v3: {} bytes on the wire ({} with full paths), prove {prove_s:.1} s, {hwm}", bytes.len(), body.len());
    let t = std::time::Instant::now();
    s.verify(&a.fields.statement, &bytes, &a.fields.context).expect("the payment verifies");
    let verify_s = t.elapsed().as_secs_f64();
    let t = std::time::Instant::now();
    e.verify(&vk, &proof).unwrap();
    eprintln!("{shape}: verify from bytes {verify_s:.2} s (engine alone {:.2} s)", t.elapsed().as_secs_f64());
    let mut b = bytes.clone();
    let at = b.len() / 2;
    b[at] ^= 1;
    assert!(s.verify(&a.fields.statement, &b, &a.fields.context).is_err());
}

/// One 1x2 payment under another parameter set, measured from the wire: `PA2_VARIANT` is `h21`
/// (folding factor 2 at stacked height 2^21), `rate8` (folding factor 2 at rate 1/8) or `johnson`
/// (the experimental Johnson preset).
#[test]
#[ignore]
fn fold2_variant_size() {
    use openvm_stark_backend::soundness::pq::{PqEstimate, PqTarget};
    use openvm_stark_sdk::config::pq::{p24_hash_spec, pq_app_params_fold2, pq_app_params_fold2_johnson_m2, whir_round_query_bits};
    let variant = std::env::var("PA2_VARIANT").unwrap_or_else(|_| "h21".into());
    use openvm_stark_backend::WhirProximityStrategy as Px;
    // every round at 261 bits or more (round 0 of the launch set has 260.38)
    let custom = |log_blowup: usize, proximity: Px| {
        let b = pq_app_params_fold2(20).unwrap();
        openvm_stark_backend::SystemParams::new(
            log_blowup,
            b.l_skip,
            b.n_stack,
            b.w_stack,
            10,
            0,
            0,
            proximity,
            261,
            b.logup,
            b.max_constraint_degree,
            0,
            2,
        )
    };
    let params = match variant.as_str() {
        "base" => pq_app_params_fold2(20).unwrap(),
        "launch" => payment_air::params(20),
        "h21" => pq_app_params_fold2(21).unwrap(),
        "johnson" => pq_app_params_fold2_johnson_m2(20).unwrap(),
        "rate8" => custom(3, Px::UniqueDecoding),
        "johnson_r8" => custom(3, Px::SplitUniqueList { m: 2, list_start_round: 1 }),
        "johnson_d" => custom(3, Px::ListDecoding { m: 2 }),
        v => spec_params(v),
    };
    let queries: Vec<usize> = params.whir.rounds.iter().map(|r| r.num_queries).collect();
    let bits = whir_round_query_bits(&params);
    let e: payment_air::Engine = StarkEngine::new(params);
    let keys = Keys::generate(1, 2);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = build(&keys, 61, true, o);
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::D2).unwrap();
    let cells: usize = built.traces.iter().map(|(t, _)| t.values.len().max(t.width << 4)).sum();
    eprintln!("1x2 {variant}: {} AIRs, {cells} main cells", built.airs.len());
    let (pk, vk) = payment_air::keygen(&e, &built.airs);
    let est = PqEstimate::estimate_for_vk(&vk, p24_hash_spec(), PqTarget::QROM_128);
    let t = std::time::Instant::now();
    let d_pk = e.device().transport_pk_to_device(&pk);
    drop(pk);
    let ctx = ProvingContext::new(built.traces.into_iter().map(|(t, pv)| AirProvingContext::simple(t, pv)).enumerate().collect());
    let proof = e.prove(&d_pk, ctx).expect("proves");
    let prove_s = t.elapsed().as_secs_f64();
    drop(d_pk);
    let prep = wire::prep_tree(&e, &vk, &built.airs).unwrap();
    let bytes = to_wire(&e, &vk, &proof, prep.as_ref());
    let pvs = &proof.public_values;
    let t = std::time::Instant::now();
    from_wire(&e, &vk, &bytes, pvs, prep.as_ref()).expect("verifies from bytes");
    let verify_s = t.elapsed().as_secs_f64();
    let hwm = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM")).map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")))
        .unwrap_or_default();
    eprintln!(
        "1x2 {variant}: {} bytes on the wire, prove {prove_s:.1} s, verify from bytes {verify_s:.2} s, {hwm}, queries {queries:?}, \
         round bits {bits:.2?}, rbr {:.2}, security {:.2}, target met {}",
        bytes.len(),
        est.rbr_bits,
        est.security_bits,
        est.meets_target(),
    );
    eprintln!("1x2 {variant} levers: {}", wire_levers(&e, &vk, &proof));
    eprintln!("{}", breakdown(&e, &vk, &proof, bytes.len(), prep.is_some(), &built.airs));
    let mut b = bytes.clone();
    let at = b.len() / 2;
    b[at] ^= 1;
    assert!(from_wire(&e, &vk, &b, pvs, prep.as_ref()).is_err());
}

/// Parameters from a spec `b<log blowup>k<k>h<log height>[u|s<m>|l<m>][g<query pow bits>][f<log final len>]`,
/// e.g. `b2k2h20l4g16`: `u` unique decoding, `s<m>` list decoding from round 1, `l<m>` in every
/// round.
/// Every round gets at least 261 bits including the grinding bits.
fn spec_params(spec: &str) -> openvm_stark_backend::SystemParams {
    use openvm_stark_backend::WhirProximityStrategy as Px;
    let num = |tag: char| -> Option<usize> {
        let at = spec.find(tag)? + 1;
        spec[at..].chars().take_while(char::is_ascii_digit).collect::<String>().parse().ok()
    };
    let px = if let Some(m) = num('s') {
        Px::SplitUniqueList { m, list_start_round: 1 }
    } else if let Some(m) = num('l') {
        Px::ListDecoding { m }
    } else {
        Px::UniqueDecoding
    };
    let h = num('h').unwrap_or(20);
    let b = openvm_stark_sdk::config::pq::pq_app_params_fold2(h).unwrap();
    openvm_stark_backend::SystemParams::new(
        num('b').unwrap_or(2),
        b.l_skip,
        b.n_stack,
        b.w_stack,
        num('f').unwrap_or(10),
        0,
        0,
        px,
        261,
        b.logup,
        b.max_constraint_degree,
        num('g').unwrap_or(0),
        num('k').unwrap_or(2),
    )
}

/// Queries and bits of candidate parameter sets at stacked height 2^20 (no proof): the engine's
/// estimator (list-decoding rounds on the BCHKS25 bound, grinding not credited) and the WHIR
/// query term with the grinding bits added.
#[test]
#[ignore]
fn param_sweep() {
    use openvm_stark_backend::soundness::pq::{PqTarget, PqWorkload};
    use openvm_stark_sdk::config::pq::{estimate, whir_round_query_bits};
    let specs = std::env::var("PA2_SWEEP").unwrap_or_else(|_| {
        let mut v = vec![];
        for b in [2, 3] {
            for k in [2, 3, 4] {
                for px in ["u", "s2", "s4", "s8", "l2", "l3", "l4", "l8"] {
                    for g in [0, 16, 20, 24] {
                        v.push(format!("b{b}k{k}h20{px}g{g}"));
                    }
                }
            }
        }
        v.join(" ")
    });
    for spec in specs.split_whitespace() {
        let p = spec_params(spec);
        let est = estimate::<SC>(&p, PqWorkload::app_family(&p), PqTarget::QROM_128);
        let q: Vec<usize> = p.whir.rounds.iter().map(|r| r.num_queries).collect();
        let g = p.whir.query_phase_pow_bits as f64;
        let bits: Vec<String> = whir_round_query_bits(&p).iter().map(|b| format!("{:.1}", b + g)).collect();
        eprintln!(
            "sweep {spec}: queries {q:?} query bits with grinding [{}] estimator rbr {:.2} whir {:.2} security {:.2} met {}",
            bits.join(", "),
            est.rbr_bits,
            est.whir_bits,
            est.security_bits,
            est.meets_target(),
        );
    }
}

/// Wire bytes of `proof` by part and WHIR round (31-bit packing, so a part is its element count
/// times 31 bits), and the column openings per AIR type.
fn breakdown(
    e: &payment_air::Engine,
    vk: &MultiStarkVerifyingKey<SC>,
    proof: &Proof<SC>,
    total: usize,
    prep: bool,
    airs: &[openvm_stark_backend::AirRef<SC>],
) -> String {
    let queries =
        openvm_stark_backend::verifier::verify_queries(e.config(), vk, proof, &mut e.initial_transcript()).unwrap();
    let sibs = pruned_paths::sent_siblings(proof, e.config().hasher(), &queries, prep).unwrap();
    let b = |elems: usize| elems * 31 / 8;
    let d = 10;
    let w = &proof.whir_proof;
    let order = trace_order(vk, proof);
    let mut prep_vals = 0;
    let mut by_air: std::collections::BTreeMap<String, [usize; 4]> = Default::default();
    for (t, &air) in order.iter().enumerate() {
        let a = &vk.inner.per_air[air];
        let parts = &proof.batch_constraint_proof.column_openings[t];
        if a.preprocessed_data.is_some() {
            prep_vals += parts[1].len();
        }
        let name = airs[air].name();
        let name = name.rsplit("::").next().unwrap_or(&name).to_string();
        let s = by_air.entry(name).or_default();
        s[0] += 1;
        s[1] += a.params.width.common_main + a.params.width.cached_mains.iter().sum::<usize>();
        s[2] += a.params.width.preprocessed.unwrap_or(0);
        s[3] += parts.iter().map(Vec::len).sum::<usize>();
    }
    let openings: usize = proof.batch_constraint_proof.column_openings.iter().flatten().map(Vec::len).sum();
    let mut rows = vec![];
    let mut sum = 0;
    let mut row = |name: String, bytes: usize| {
        sum += bytes;
        rows.push(format!("{name} {bytes}"));
    };
    row(format!("column openings ({openings} values)"), b(openings * d));
    row(format!("  of which preprocessed ({prep_vals} values)"), 0);
    let mut s = sibs.iter();
    let main_rows: usize = w.initial_round_opened_rows.iter().enumerate().filter(|&(c, _)| !(prep && c == 1)).map(|(_, c)| c.iter().flatten().map(Vec::len).sum::<usize>()).sum();
    row(format!("round 0 rows ({} queries)", queries[0].len()), b(main_rows));
    row("round 0 salts".into(), b(w.initial_round_salts.iter().flatten().map(Vec::len).sum()));
    let n0 = w.initial_round_merkle_proofs.len() - usize::from(prep);
    let s0: usize = s.by_ref().take(n0).sum();
    row(format!("round 0 siblings ({s0})"), b(s0 * 16));
    for (r, vals) in w.codeword_opened_values.iter().enumerate() {
        let n: usize = vals.iter().map(Vec::len).sum();
        let salts: usize = w.codeword_salts[r].iter().map(Vec::len).sum();
        let sib = *s.next().unwrap();
        row(format!("round {} values ({} queries)", r + 1, vals.len()), b(n * d));
        row(format!("round {} salts", r + 1), b(salts * d));
        row(format!("round {} siblings ({sib}, depth {})", r + 1, w.codeword_merkle_proofs[r].first().map_or(0, Vec::len)), b(sib * 16));
    }
    row(format!("final polynomial ({})", w.final_poly.len()), b(w.final_poly.len() * d));
    let other = total as i64 - sum as i64;
    rows.push(format!("sumchecks, ood, gkr, zk, header {other}"));
    rows.push(format!("total {total}"));
    let airs: Vec<String> = by_air.iter().map(|(n, s)| format!("{n} x{} main {} prep {} openings {}", s[0], s[1], s[2], s[3])).collect();
    format!("breakdown: {}\nairs: {}", rows.join("; "), airs.join("; "))
}

/// The verifier's AIRs, built without a witness, have the preprocessed traces of a payment's.
#[test]
fn setup_airs_have_the_preprocessed_traces_of_a_payment() {
    for (n_in, n_out, d2, nv) in [(1, 2, true, 3), (2, 2, true, 3), (2, 1, true, 2), (1, 2, false, 2), (3, 2, true, 3)] {
        let keys = Keys::generate(n_in, n_out);
        let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
        let a = fixture::build_v(&keys, 61, d2, o, 10_080, fixture::PARENT, nv);
        let mode = if d2 { KeyMode::D2 } else { KeyMode::V1 };
        let built = build_payment(&a.fields, &a.fields.context, mode).unwrap();
        let setup = setup_airs(mode, Shape::new(n_in, n_out).unwrap(), nv).unwrap();
        assert_eq!(setup.len(), built.airs.len());
        let prep = |airs: &[openvm_stark_backend::AirRef<SC>]| -> Vec<Option<Vec<F>>> {
            airs.iter()
                .map(|a| openvm_stark_backend::p3_air::BaseAir::<F>::preprocessed_trace(a.as_ref()).map(|t| t.values))
                .collect()
        };
        let (x, y) = (prep(&setup), prep(&built.airs));
        assert!(x.iter().any(Option::is_some));
        assert!(x == y, "{n_in}x{n_out} d2 {d2} note {nv}");
    }
}

/// Present AIRs in proof order (by height, then index).
fn trace_order(vk: &MultiStarkVerifyingKey<SC>, proof: &Proof<SC>) -> Vec<usize> {
    let mut order: Vec<usize> = (0..vk.inner.per_air.len()).filter(|&i| proof.trace_vdata[i].is_some()).collect();
    order.sort_by_key(|&i| (std::cmp::Reverse(proof.trace_vdata[i].as_ref().unwrap().log_height), i));
    order
}

/// Rotated openings of a proof under `vk` (every AIR present), and the columns of AIRs with
/// rotations that have none.
fn rotations(vk: &MultiStarkVerifyingKey<SC>) -> (usize, usize) {
    let mut n = (0, 0);
    for a in &vk.inner.per_air {
        if a.params.need_rot {
            for r in a.rot_columns().concat() {
                if r {
                    n.0 += 1;
                } else {
                    n.1 += 1;
                }
            }
        }
    }
    n
}

/// Per AIR, per opening part (common main, preprocessed, cached mains), per column: read on the
/// row, read on the next row, by any constraint or interaction.
fn column_reads(vk: &MultiStarkVerifyingKey<SC>) -> Vec<Vec<Vec<[bool; 2]>>> {
    use openvm_stark_backend::air_builders::symbolic::{symbolic_variable::Entry, SymbolicExpressionNode};
    vk.inner
        .per_air
        .iter()
        .map(|a| {
            let w = &a.params.width;
            let mut main: Vec<Vec<[bool; 2]>> = w.cached_mains.iter().chain([&w.common_main]).map(|&n| vec![[false; 2]; n]).collect();
            let mut prep = vec![[false; 2]; w.preprocessed.unwrap_or(0)];
            for node in &a.symbolic_constraints.constraints.nodes {
                if let SymbolicExpressionNode::Variable(v) = node {
                    match &v.entry {
                        &Entry::Preprocessed { offset } => prep[v.index][offset] = true,
                        &Entry::Main { part_index, offset } => main[part_index][v.index][offset] = true,
                        _ => {}
                    }
                }
            }
            let common = main.pop().unwrap();
            let mut parts = vec![common];
            if w.preprocessed.is_some() {
                parts.push(prep);
            }
            parts.extend(main);
            parts
        })
        .collect()
}

/// Wire bytes of `proof` now and with encodings not made yet, each from a changed copy of the
/// proof: public values off, query indices off, salts of 10 base field elements, the rows of the
/// shared preprocessed commitment taken from the key, plain openings only for columns read on the
/// row. Rotated openings are sent only where read already; their count is reported.
fn wire_levers(e: &payment_air::Engine, vk: &MultiStarkVerifyingKey<SC>, proof: &Proof<SC>) -> String {
    let hasher = e.config().hasher();
    let queries =
        openvm_stark_backend::verifier::verify_queries(e.config(), vk, proof, &mut e.initial_transcript()).unwrap();
    let wire = |p: &Proof<SC>| pruned_paths::encode(p, hasher, &queries, None).unwrap().len() as i64;
    let body = |p: &Proof<SC>| {
        let mut s = p.clone();
        let w = &mut s.whir_proof;
        w.initial_round_merkle_proofs.iter_mut().chain(w.codeword_merkle_proofs.iter_mut()).flatten().for_each(Vec::clear);
        s.encode_to_vec().unwrap().len() as i64
    };
    let indices = 3 * queries.iter().map(Vec::len).sum::<usize>() as i64;
    let salts = |p: &Proof<SC>| {
        let mut s = p.clone();
        s.whir_proof.initial_round_salts.iter_mut().flatten().for_each(|v| v.truncate(10));
        s.whir_proof.codeword_salts.iter_mut().flatten().for_each(|v| v.truncate(1));
        body(p) - body(&s)
    };
    let pv_off = |p: &mut Proof<SC>| p.public_values.iter_mut().for_each(Vec::clear);
    let prep_off = |p: &mut Proof<SC>| {
        let w = &mut p.whir_proof;
        if w.initial_round_opened_rows.len() > 1 {
            w.initial_round_opened_rows.remove(1);
            w.initial_round_merkle_proofs.remove(1);
            if w.initial_round_salts.len() > w.initial_round_opened_rows.len() {
                w.initial_round_salts.remove(1);
            }
        }
    };
    let reads = column_reads(vk);
    let order = trace_order(vk, proof);
    // drops the plain openings of columns not read on the row; returns (dropped, parts left alone)
    let trim = |p: &mut Proof<SC>| {
        let mut n = (0usize, 0usize);
        for (t, &air) in order.iter().enumerate() {
            let rot = vk.inner.per_air[air].rot_columns();
            for ((part, cols), rot) in p.batch_constraint_proof.column_openings[t].iter_mut().zip(&reads[air]).zip(&rot) {
                if part.len() != cols.len() + rot.iter().filter(|&&r| r).count() {
                    n.1 += 1;
                    continue;
                }
                let mut kept = Vec::with_capacity(part.len());
                let mut it = part.iter().copied();
                for (c, &r) in cols.iter().zip(rot) {
                    let v = it.next().unwrap();
                    if c[0] {
                        kept.push(v);
                    } else {
                        n.0 += 1;
                    }
                    if r {
                        kept.push(it.next().unwrap());
                    }
                }
                *part = kept;
            }
        }
        n
    };
    let base = wire(proof);
    let delta = |f: &dyn Fn(&mut Proof<SC>)| {
        let mut p = proof.clone();
        f(&mut p);
        base - wire(&p)
    };
    let (plain_n, odd) = trim(&mut proof.clone());
    let plain = delta(&|p| {
        trim(p);
    });
    let (rot_sent, rot_dropped) = rotations(vk);
    let mut all = proof.clone();
    pv_off(&mut all);
    prep_off(&mut all);
    trim(&mut all);
    let all = wire(&all) - indices - salts(&all);
    let widths: Vec<usize> = proof.whir_proof.initial_round_opened_rows.iter().map(|c| c[0][0].len()).collect();
    let openings: usize = proof.batch_constraint_proof.column_openings.iter().flatten().map(Vec::len).sum();
    let prep_openings: usize = order
        .iter()
        .enumerate()
        .filter(|&(_, &air)| vk.inner.per_air[air].preprocessed_data.is_some())
        .map(|(t, _)| proof.batch_constraint_proof.column_openings[t][1].len())
        .sum();
    format!(
        "base {base}; public values off -{}; query indices off -{indices}; salts of 10 -{}; preprocessed rows from the key -{} \
         (widths {widths:?}); rotated openings {rot_sent} sent, {rot_dropped} not read and not sent ({openings} values); \
         plain openings only where read -{plain} ({plain_n} values, {odd} parts skipped); preprocessed column openings \
         {prep_openings} values; all {all} (-{})",
        delta(&pv_off),
        salts(proof),
        delta(&prep_off),
        base - all,
    )
}
/// One shape through the wallet's prover in two processes, as pa2-prover runs it: `PA2_STAGE=keygen`
/// writes the verifying key, the manifest and the compact proving key, then `PA2_STAGE=prove`
/// proves from that cache and verifies through the suite verifier.
#[test]
#[ignore]
fn fold2_shape_prover() {
    use payment_air::prover::Prover;
    let shape = std::env::var("PA2_SHAPE").unwrap_or_else(|_| "8x2".into());
    let stage = std::env::var("PA2_STAGE").unwrap_or_else(|_| "keygen".into());
    let (n_in, n_out) = shape.split_once('x').map(|(i, o)| (i.parse().unwrap(), o.parse().unwrap())).unwrap();
    let dir = std::env::temp_dir().join(format!("pa2-measure-{shape}"));
    let (keys_dir, cache) = (dir.join("keys"), dir.join("cache"));
    let keys = Keys::generate(n_in, n_out);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = fixture::build_v(&keys, 61, true, o, 10_080, fixture::PARENT, 3);
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::D2).unwrap();
    if stage == "keygen" {
        let cells: usize = built.traces.iter().map(|(t, _)| t.values.len().max(t.width << 4)).sum();
        eprintln!("{shape}: {} AIRs, {cells} main cells", built.airs.len());
        std::fs::create_dir_all(&keys_dir).unwrap();
        let (_, vk) = payment_air::keygen(&engine(20), &built.airs);
        let vk_bytes = encode_vk(&vk);
        std::fs::write(keys_dir.join("vk.bin"), &vk_bytes).unwrap();
        let manifest = format!("note 3\n{n_in} {n_out} {} vk.bin\n", sha3_hex(&vk_bytes));
        std::fs::write(keys_dir.join(MANIFEST), &manifest).unwrap();
    }
    let pin = sha3_hex(&std::fs::read(keys_dir.join(MANIFEST)).unwrap());
    let p = Prover { keys: keys_dir.clone(), manifest_sha3_512: pin.clone(), mode: KeyMode::D2, cache, log_stacked_height: 20 };
    if stage == "keygen" {
        p.proving_key(a.fields.shape(), &built.airs, &mut |_| {}, std::time::Instant::now()).expect("compact key cached");
        return;
    }
    drop(built);
    let seed = std::env::var("PA2_SEED").ok().map(|s| s.parse::<u64>().unwrap());
    openvm_stark_backend::zk::protocol::test_hooks::set_mask_seed(seed);
    // a fixed seed proves a fixed witness: the first seeded run stores its input
    let input = match (seed, std::fs::read(dir.join("input.bin"))) {
        (Some(_), Ok(input)) => input,
        _ => {
            let input = fixture::encode(&a.fields);
            if seed.is_some() {
                std::fs::write(dir.join("input.bin"), &input).unwrap();
            }
            input
        }
    };
    let a_fields = payment_air::payment::parse_transport_input(&input).expect("stored input parses");
    let a = fixture::Fixture { fields: a_fields, ..a };
    let mut phases = vec![];
    let bytes = p.prove(&input, &a.fields.context, &mut |e| phases.push((e.phase, e.elapsed_s))).expect("proves");
    let at = |name: &str| phases.iter().find(|(p, _)| *p == name).map(|(_, s)| *s).unwrap();
    let hwm = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM")).map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")))
        .unwrap_or_default();
    let s = SuiteVerifier::load(&keys_dir, &pin, KeyMode::D2, 20).expect("suite loads");
    let t = std::time::Instant::now();
    s.verify(&a.fields.statement, &bytes, &a.fields.context).expect("the payment verifies");
    eprintln!(
        "{shape} {PARAMS_ID} v3 through the prover: {} bytes, key load {:.1} s, prove {:.1} s, self-check {:.2} s, \
         verify from bytes {:.2} s, {hwm}",
        bytes.len(),
        at("prove"),
        at("verify") - at("prove"),
        at("done") - at("verify"),
        t.elapsed().as_secs_f64(),
    );
    if let Some(seed) = seed {
        use sha3::Digest;
        let d: String = sha3::Sha3_256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
        eprintln!("{shape} seed {seed} proof sha3-256 {d}");
    }
    let vk = &s.shape(Shape::new(n_in, n_out).unwrap()).unwrap().inner.vk;
    let (sent, dropped) = rotations(vk);
    eprintln!("{shape} rotated openings: {sent} sent, {dropped} not read on the next row and not sent");
    {
        use openvm_stark_backend::soundness::pq::{PqEstimate, PqTarget};
        let est = PqEstimate::estimate_for_vk(vk, openvm_stark_sdk::config::pq::p24_hash_spec(), PqTarget::QROM_128);
        let queries: Vec<usize> = vk.inner.params.whir.rounds.iter().map(|r| r.num_queries).collect();
        eprintln!(
            "{shape} {:?}, queries {queries:?}, final 2^{}, rbr {:.2}, security {:.2}, target met {}",
            vk.inner.params.whir.proximity,
            vk.inner.params.log_final_poly_len(),
            est.rbr_bits,
            est.security_bits,
            est.meets_target()
        );
    }
    if std::env::var_os("PA2_KEEP").is_none() {
        std::fs::remove_dir_all(&dir).ok();
    }
}