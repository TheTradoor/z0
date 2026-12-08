//! Context-bound source tests. Execution status is recorded separately.
use super::*;

#[derive(Clone)]
struct Metadata {
    protocol: u32,
    validation: [u8; 32],
    index: u32,
    recipient: [u8; 64],
    kem: [u8; KEM_CIPHERTEXT_BYTES],
}

fn metadata() -> Metadata {
    Metadata {
        protocol: 7,
        validation: [0x31; 32],
        index: 3,
        recipient: [0x51; 64],
        kem: std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(9)),
    }
}

fn context_message(f: &Fixture, m: &Metadata, cm: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(208);
    framed(&mut out, b"z0.lab.relation-lab.output-encryption-context.v1");
    framed(&mut out, &f.fields[..32]);
    framed(&mut out, &m.protocol.to_be_bytes());
    framed(&mut out, &m.validation);
    framed(&mut out, &m.index.to_be_bytes());
    framed(&mut out, cm);
    assert_eq!(out.len(), 208);
    out
}

fn aad_from_tag(f: &Fixture, m: &Metadata, tag: &[u8]) -> [u8; AAD_BYTES] {
    assert_eq!(tag.len(), 32);
    let mut context = Vec::with_capacity(80);
    framed(&mut context, &f.fields[..32]);
    framed(&mut context, &m.protocol.to_be_bytes());
    framed(&mut context, tag);
    let mut out = Vec::with_capacity(AAD_BYTES);
    framed(&mut out, b"z0.lab.crypto-lab.recipient-envelope.v1");
    framed(&mut out, &1u16.to_be_bytes());
    framed(&mut out, &context);
    framed(&mut out, &m.recipient);
    framed(&mut out, &m.kem);
    framed(&mut out, &f.nonce);
    assert_eq!(out.len(), AAD_BYTES);
    out.try_into().unwrap()
}

fn encrypt_with_aad(f: &mut Fixture, aad: [u8; AAD_BYTES]) {
    let r = reference(&f.key, &f.nonce, &aad, &opening(&f.fields));
    f.aad = aad;
    f.ciphertext = r.ciphertext.try_into().unwrap();
    f.tag = r.tag;
    f.checkpoints = r.checkpoints;
}

fn refresh(f: &mut Fixture, m: &Metadata) {
    f.commitment = commitment(&f.fields);
    let digest = word_hash(&context_message(f, m, &f.commitment));
    let aad = aad_from_tag(f, m, &digest[..32]);
    encrypt_with_aad(f, aad);
}

fn assign_bound(c: &Circuit, f: &Fixture, m: &Metadata) -> Vec<u8> {
    c.assign_context(&f.fields, &f.key, &f.nonce, m.protocol, &m.validation,
        m.index, &m.recipient, &m.kem, &f.ciphertext, &f.tag, &f.commitment,
        &f.checkpoints).unwrap()
}

fn accepted(c: &Circuit, f: &Fixture, m: &Metadata) {
    let values = assign_bound(c, f, m);
    good(c, f, &values);
    let context = c.context_binding().unwrap();
    let message = context_message(f, m, &f.commitment);
    assert_eq!(read_bytes(&values, context.preimage_wires()), message);
    assert_eq!(read_bytes(&values, context.digest_wires()), word_hash(&message));
    assert_eq!(read_bytes(&values, c.aad_wires()), f.aad);
}

#[test]
fn canonical_context_and_aad_share_exact_sources() {
    let c = build_context_bound().unwrap();
    let f = fixture();
    let m = metadata();
    accepted(&c, &f, &m);
    assert_eq!(c.gate_count(), 4_777_664);
    assert_eq!(c.input_count(), 38_288);
    assert_eq!(c.public_input_wires().len(), 4_080);
    assert_eq!(c.private_input_wires().len(), 34_208);
    assert_eq!(c.residual_wires().len(), 21_933);
    assert_eq!(std::mem::size_of::<Gate>(), 12);
    assert_eq!(c.gate_count() * std::mem::size_of::<Gate>(), 57_331_968);
    let context = c.context_binding().unwrap();
    assert_eq!(&context.preimage_wires()[144 * 8..], c.commitment_wires());
    assert_eq!(&context.preimage_wires()[56 * 8..88 * 8], &c.private_fields_wires()[..256]);
    assert_eq!(&c.aad_wires()[57 * 8..89 * 8], &c.opening_wires()[49 * 8..81 * 8]);
    assert_eq!(&c.aad_wires()[93 * 8..97 * 8], context.protocol_version_wires());
    assert_eq!(&c.aad_wires()[101 * 8..133 * 8], context.output_tag_wires());
    assert_eq!(&c.aad_wires()[1777 * 8..], c.nonce_wires());
    assert_eq!(&c.residual_wires()[21_904..], &context.output_index_wires()[..29]);
    for (at, length) in [(0usize, 39u32), (43, 2), (49, 80), (53, 32),
        (89, 4), (97, 32), (133, 64), (201, 1568), (1773, 12)]
    {
        assert_eq!(&f.aad[at..at + 4], &length.to_be_bytes());
        for wire in &c.aad_wires()[at * 8..(at + 4) * 8] {
            assert!(c.gates()[wire.index()].constant().is_some());
        }
    }
    assert_eq!(&f.aad[4..43], b"z0.lab.crypto-lab.recipient-envelope.v1");
    assert_eq!(&f.aad[47..49], &1u16.to_be_bytes());
    assert_eq!(&opening(&f.fields)[43..45], &2u16.to_be_bytes());
    assert_eq!(&f.fields[32..36], &1u32.to_be_bytes());
    assert_eq!(&f.aad[93..97], &7u32.to_be_bytes());
}

#[test]
fn context_rejects_stale_metadata_with_recomputed_encryption() {
    let c = build_context_bound().unwrap();
    let original = fixture();
    let original_meta = metadata();
    let old_tag = word_hash(&context_message(&original, &original_meta, &original.commitment));
    for which in 0..3 {
        let mut m = metadata();
        match which {
            0 => m.protocol ^= 2,
            1 => m.validation[31] ^= 1,
            _ => m.index = 6,
        }
        let mut f = fixture();
        refresh(&mut f, &m);
        accepted(&c, &f, &m);
        let forged_aad = aad_from_tag(&f, &m, &old_tag[..32]);
        encrypt_with_aad(&mut f, forged_aad);
        let values = assign_bound(&c, &f, &m);
        assert_eq!(c.check_assignment(&values), Err(Error::Residual));
        drop(values);
        refresh(&mut f, &m);
        accepted(&c, &f, &m);
    }
}

#[test]
fn context_hash_uses_both_halves_of_the_actual_commitment() {
    let c = build_context_bound().unwrap();
    let m = metadata();
    for offset in [0usize, 32, 63] {
        let mut f = fixture();
        let mut forged_cm = f.commitment;
        forged_cm[offset] ^= 1;
        let wrong_tag = word_hash(&context_message(&f, &m, &forged_cm));
        let forged_aad = aad_from_tag(&f, &m, &wrong_tag[..32]);
        encrypt_with_aad(&mut f, forged_aad);
        let values = assign_bound(&c, &f, &m);
        assert_eq!(read_bytes(&values, c.commitment_wires()), f.commitment);
        assert_eq!(c.check_assignment(&values), Err(Error::Residual));
        drop(values);
        refresh(&mut f, &m);
        accepted(&c, &f, &m);
    }
}

#[test]
fn chain_and_nonce_cannot_reuse_old_aad_bytes() {
    let c = build_context_bound().unwrap();
    let m = metadata();
    for change_nonce in [false, true] {
        let mut f = fixture();
        let old_aad = f.aad;
        if change_nonce { f.nonce[11] ^= 1; } else { f.fields[0] ^= 1; }
        refresh(&mut f, &m);
        accepted(&c, &f, &m);
        let mut forged_aad = f.aad;
        if change_nonce { forged_aad[1777..].copy_from_slice(&old_aad[1777..]); }
        else { forged_aad[57..89].copy_from_slice(&old_aad[57..89]); }
        encrypt_with_aad(&mut f, forged_aad);
        assert_eq!(c.check_assignment(&assign_bound(&c, &f, &m)), Err(Error::Residual));
        refresh(&mut f, &m);
        accepted(&c, &f, &m);
    }
}

#[test]
fn output_index_bound_is_part_of_the_relation() {
    let c = build_context_bound().unwrap();
    for index in [0u32, 7, 8, u32::MAX] {
        let mut f = fixture();
        let mut m = metadata();
        m.index = index;
        refresh(&mut f, &m);
        let values = assign_bound(&c, &f, &m);
        assert!(c.residual_wires()[..21_904].iter().all(|wire| values[wire.index()] == 0));
        if index < 8 { drop(values); accepted(&c, &f, &m); }
        else { assert_eq!(c.check_assignment(&values), Err(Error::Residual)); }
    }
}

#[test]
fn recipient_and_kem_inputs_stay_private_and_distinct() {
    let c = build_context_bound().unwrap();
    let context = c.context_binding().unwrap();
    for wires in [context.protocol_version_wires().as_slice(),
        context.validation_tag_wires().as_slice(), context.output_index_wires().as_slice(),
        context.recipient_envelope_digest_wires().as_slice(), context.kem_ciphertext_wires()]
    {
        for wire in wires {
            assert_eq!(c.gates()[wire.index()].visibility(), Some(Visibility::Private));
            assert!(!c.public_input_wires().contains(wire));
        }
    }
    for wire in context.digest_wires() {
        assert_ne!(c.gates()[wire.index()].kind(), Kind::Input);
        assert!(!c.public_input_wires().contains(wire));
    }
    assert_ne!(context.recipient_envelope_digest_wires().as_slice(),
        &c.private_fields_wires()[204 * 8..268 * 8]);
    // These acceptance controls record the remaining provenance gap explicitly.
    for which in 0..3 {
        let mut f = fixture();
        let mut m = metadata();
        match which {
            0 => m.recipient[63] ^= 1,
            1 => m.kem[1567] ^= 1,
            _ => f.key[31] ^= 1,
        }
        refresh(&mut f, &m);
        accepted(&c, &f, &m);
    }
    for wire in c.key_wires() {
        assert_eq!(c.gates()[wire.index()].visibility(), Some(Visibility::Private));
    }
}

#[test]
fn context_assignment_and_graph_corruption_are_rejected() {
    let mut c = build_context_bound().unwrap();
    let f = fixture();
    let m = metadata();
    let mut values = assign_bound(&c, &f, &m);
    assert_eq!(c.check_assignment(&values[..values.len() - 1]), Err(Error::AssignmentLength));
    let at = c.context_binding().unwrap().digest_wires()[511].index();
    let original = values[at];
    values[at] = 2;
    assert_eq!(c.check_assignment(&values), Err(Error::NonBoolean));
    values[at] = original ^ 1;
    assert_eq!(c.check_assignment(&values), Err(Error::GateMismatch));
    values[at] = original;
    let gate = c.gates[at];
    assert!(matches!(gate.kind, Kind::Xor | Kind::And));
    c.gates[at].left = at as u32;
    assert_eq!(c.check_assignment(&values), Err(Error::InvalidGraph));
    c.gates[at] = gate;
    assert_eq!(c.check_assignment(&values), Ok(()));
    assert_eq!(c.assign_context(&f.fields, &f.key, &f.nonce, m.protocol, &m.validation,
        m.index, &m.recipient, &m.kem, &f.ciphertext, &f.tag, &f.commitment,
        &f.checkpoints[..139]), Err(Error::AssignmentLength));
    assert_eq!(c.assign(&f.fields, &f.key, &f.nonce, &f.aad, &f.ciphertext, &f.tag,
        &f.commitment, &f.checkpoints), Err(Error::InvalidGraph));
}

#[test]
fn shared_h_gcm_matches_independent_boundary_references() {
    let key = [0x37; 32];
    let nonce = [0x91; 12];
    for (aad_len, message_len) in [(0usize, 0usize), (1, 1), (17, 33)] {
        let aad: Vec<u8> = (0..aad_len).map(|i| (i as u8).wrapping_mul(5)).collect();
        let message: Vec<u8> = (0..message_len).map(|i| (i as u8).wrapping_mul(13)).collect();
        let reference = reference(&key, &nonce, &aad, &message);
        let c = gcm::build_shared_h(aad_len, message_len).unwrap();
        let values = c.assign(&key, &nonce, &aad, &message, &reference.ciphertext,
            &reference.tag, &reference.checkpoints).unwrap();
        assert_eq!(c.check_assignment(&values), Ok(()));
    }
}
