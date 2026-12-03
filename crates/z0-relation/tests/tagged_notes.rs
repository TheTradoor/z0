//! Version 3 capabilities and notes (the 4-byte subaddress tag).
//!
//! The expected version 3 bytes are built here from the independent version 2 vectors
//! (`testdata/relations/recipient_vectors.csv`, made by a separate Python implementation) by
//! the rule the format states: the same fields, the `v3` domains, version 3, and one more
//! framed field. Hashes are recomputed with SHA-3 directly, not through the crate.

use std::collections::BTreeSet;

use sha3::{Digest, Sha3_512};
use z0_core::Amount;
use z0_crypto::{seal_for_relation, AuthorizationKey, RecipientKey};
use z0_relation::{
    check_payment, key_binding, output_encryption_context, BondPolicy, InputWitness, MerklePath,
    NoteOpening, NoteParameters, NotePolicy, NullifierSecret, OutputWitness, PaymentContext, PaymentOutput,
    PaymentStatement, PaymentWitness, RecipientCapability, RecoveryContext, RelationError,
    NATIVE_ASSET_ID, NO_SUBADDRESS_TAG, TAGGED_CAPABILITY_VERSION, TAGGED_NOTE_VERSION,
    TAGGED_ORDINARY_OPENING_BYTES,
};

const VECTORS: &str = include_str!("../../../testdata/relations/recipient_vectors.csv");

fn bytes(name: &str) -> Vec<u8> {
    let text = VECTORS.lines().skip(1).find_map(|l| l.split_once(',').filter(|(k, _)| *k == name)).unwrap().1;
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn fixed<const N: usize>(name: &str) -> [u8; N] {
    bytes(name).try_into().unwrap()
}

/// Split framed bytes into their fields.
fn fields(mut b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let n = u32::from_be_bytes(b[..4].try_into().unwrap()) as usize;
        out.push(b[4..4 + n].to_vec());
        b = &b[4 + n..];
    }
    out
}

fn framed(fields: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// The version 3 form of version 2 framed bytes: domain `...v3`, version 3, optional extra field.
fn as_v3(v2: &[u8], extra: Option<&[u8]>) -> Vec<u8> {
    let mut f = fields(v2);
    assert_eq!(f[0].last(), Some(&b'2'));
    *f[0].last_mut().unwrap() = b'3';
    assert_eq!(f[1], [0, 2]);
    f[1] = vec![0, 3];
    if let Some(e) = extra {
        f.push(e.to_vec());
    }
    framed(&f)
}

fn sha3_512_framed(domain: &[u8], field: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    for part in [domain, field] {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

struct Vector {
    chain: [u8; 32],
    secret: NullifierSecret,
    v2: RecipientCapability,
    v3: RecipientCapability,
}

fn vector() -> Vector {
    let chain = fixed("chain");
    let secret = NullifierSecret::from_bytes(fixed("nullifier_secret"));
    let v2 = RecipientCapability::new(chain, &bytes("owner_public_key"), &bytes("recipient_public_key"), &secret).unwrap();
    let v3 = RecipientCapability::new_v3(chain, fixed("owner_key_binding"), &bytes("recipient_public_key"), &secret).unwrap();
    Vector { chain, secret, v2, v3 }
}

fn note(v: &Vector, capability: &RecipientCapability, policy: NotePolicy, tag: Option<[u8; 4]>) -> NoteOpening {
    let (asset, amount) = match policy {
        NotePolicy::Payment => ([0xA7; 32], 123456789012345),
        NotePolicy::Bond(_) => ([0; 32], 987654321),
    };
    let p = NoteParameters { chain_id: v.chain, creation_version: 1, asset_id: asset, amount: Amount::from_atomic(amount), serial: fixed("serial"), policy };
    match tag {
        Some(t) => NoteOpening::new_recipient_tagged(p, capability, fixed("blinding"), t).unwrap(),
        None => NoteOpening::new_recipient(p, capability, fixed("blinding")).unwrap(),
    }
}

#[test]
fn version_2_bytes_are_unchanged() {
    let v = vector();
    assert_eq!(v.v2.version(), 2);
    assert_eq!(v.v2.to_bytes(), bytes("capability"));
    let n = note(&v, &v.v2, NotePolicy::Payment, None);
    assert_eq!(n.encoding_version(), 2);
    assert_eq!(n.private_opening_bytes().as_slice(), bytes("payment_opening"));
    assert_eq!(n.private_opening_bytes().len(), 410);
    assert_eq!(n.commitment(), fixed("payment_commitment"));
    assert_eq!(n.nullifier(&v.secret).unwrap(), fixed("payment_nullifier"));
    assert_eq!(n.subaddress_tag(), None);
    // A version 2 capability has no tags.
    let p = NoteParameters { chain_id: v.chain, creation_version: 1, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(1), serial: [0; 32], policy: NotePolicy::Payment };
    assert!(matches!(NoteOpening::new_recipient_tagged(p, &v.v2, [0; 32], [0, 0, 0, 1]), Err(RelationError::UnsupportedEncoding)));
}

#[test]
fn version_3_capability_is_version_2_with_its_own_domain() {
    let v = vector();
    let expected = as_v3(&bytes("capability"), None);
    assert_eq!(v.v3.version(), TAGGED_CAPABILITY_VERSION);
    assert_eq!(v.v3.to_bytes(), expected);
    assert_eq!(expected.len(), bytes("capability").len());
    let decoded = RecipientCapability::from_bytes(&expected, v.chain).unwrap();
    assert!(decoded == v.v3 && decoded != v.v2);
    assert_eq!(decoded.owner_key_binding(), v.v2.owner_key_binding());
    assert_eq!(decoded.encryption_key_binding(), v.v2.encryption_key_binding());
    assert_eq!(decoded.nullifier_secret_binding(), v.v2.nullifier_secret_binding());
    // The owner binding is taken as given: any 64 bytes (the d2 binding on a d2 chain).
    let d2 = RecipientCapability::new_v3(v.chain, [0xD2; 64], &bytes("recipient_public_key"), &v.secret).unwrap();
    assert_eq!(RecipientCapability::from_bytes(&d2.to_bytes(), v.chain).unwrap().owner_key_binding(), [0xD2; 64]);
    // Domain and version must agree, in both directions.
    for (domain, version) in [(b'2', 3u8), (b'3', 2u8)] {
        let mut f = fields(&expected);
        *f[0].last_mut().unwrap() = domain;
        f[1] = vec![0, version];
        assert!(matches!(RecipientCapability::from_bytes(&framed(&f), v.chain), Err(RelationError::UnsupportedEncoding)));
    }
    assert!(matches!(RecipientCapability::from_bytes(&expected, [9; 32]), Err(RelationError::ChainMismatch)));
    for cut in 0..expected.len() {
        assert!(RecipientCapability::from_bytes(&expected[..cut], v.chain).is_err());
    }
    let mut long = expected.clone();
    long.push(0);
    assert!(RecipientCapability::from_bytes(&long, v.chain).is_err());
}

#[test]
fn version_3_opening_is_version_2_plus_the_framed_tag() {
    let v = vector();
    let voter = bytes("voting_public_key");
    for (name, policy) in [("payment", NotePolicy::Payment), ("bond", NotePolicy::Bond(BondPolicy::new(&voter, 5, 7, 20).unwrap()))] {
        for tag in [NO_SUBADDRESS_TAG, [0xDE, 0xAD, 0xBE, 0xEF], [0, 0, 0, 1]] {
            let n = note(&v, &v.v3, policy, Some(tag));
            let expected = as_v3(&bytes(&format!("{name}_opening")), Some(&tag));
            assert_eq!(expected.len(), bytes(&format!("{name}_opening")).len() + 8);
            assert_eq!(n.encoding_version(), TAGGED_NOTE_VERSION);
            assert_eq!(n.private_opening_bytes().as_slice(), expected);
            let commitment = sha3_512_framed(b"z0.relation.note-commitment.v3", &expected);
            assert_eq!(n.commitment(), commitment);
            assert_ne!(n.commitment(), fixed::<64>(&format!("{name}_commitment")));
            assert_eq!(n.subaddress_tag(), (tag != NO_SUBADDRESS_TAG).then_some(tag));
            // The nullifier keeps its domain and hashes the (version 3) commitment.
            let mut h = Sha3_512::new();
            for part in [b"z0.relation.note-nullifier.v2".as_slice(), &v.chain, &fixed::<32>("nullifier_secret"), &commitment] {
                h.update((part.len() as u32).to_be_bytes());
                h.update(part);
            }
            let nullifier: [u8; 64] = h.finalize().into();
            assert_eq!(n.nullifier(&v.secret).unwrap(), nullifier);
            assert_ne!(nullifier, fixed::<64>(&format!("{name}_nullifier")));

            let context = RecoveryContext { chain_id: v.chain, creation_version: 1, expected_commitment: commitment };
            let back = NoteOpening::recover_recipient(&expected, &context, &v.v3, &v.secret).unwrap();
            assert_eq!(back.subaddress_tag(), n.subaddress_tag());
            assert_eq!(back.private_opening_bytes().as_slice(), expected);
            // A note is recovered only with the capability version it was made for.
            assert!(matches!(NoteOpening::recover_recipient(&expected, &context, &v.v2, &v.secret), Err(RelationError::CapabilityMismatch)));
            // Another tag is another commitment.
            let mut other = fields(&expected);
            *other.last_mut().unwrap() = vec![tag[0] ^ 1, tag[1], tag[2], tag[3]];
            assert!(matches!(NoteOpening::recover_recipient(&framed(&other), &context, &v.v3, &v.secret), Err(RelationError::CommitmentMismatch)));
            // No tag, a tag of another length, a second tag: refused.
            let f = fields(&expected);
            let mut bad = vec![framed(&f[..f.len() - 1])];
            for length in [0usize, 3, 5, 8] {
                let mut g = f.clone();
                *g.last_mut().unwrap() = vec![0; length];
                bad.push(framed(&g));
            }
            let mut twice = f.clone();
            twice.push(tag.to_vec());
            bad.push(framed(&twice));
            for b in &bad {
                let c = RecoveryContext { chain_id: v.chain, creation_version: 1, expected_commitment: sha3_512_framed(b"z0.relation.note-commitment.v3", b) };
                assert!(NoteOpening::recover_recipient(b, &c, &v.v3, &v.secret).is_err());
            }
            for cut in 0..expected.len() {
                assert!(NoteOpening::recover_recipient(&expected[..cut], &context, &v.v3, &v.secret).is_err());
            }
        }
    }
    let ordinary = note(&v, &v.v3, NotePolicy::Payment, None);
    assert_eq!(ordinary.private_opening_bytes().len(), TAGGED_ORDINARY_OPENING_BYTES);
    assert_eq!(TAGGED_ORDINARY_OPENING_BYTES, 418);
    assert_eq!(ordinary.subaddress_tag(), None);
    // A version 2 opening under a version 3 capability, and the other way round.
    let old = note(&v, &v.v2, NotePolicy::Payment, None);
    let c = RecoveryContext { chain_id: v.chain, creation_version: 1, expected_commitment: old.commitment() };
    assert!(matches!(NoteOpening::recover_recipient(&old.private_opening_bytes(), &c, &v.v3, &v.secret), Err(RelationError::CapabilityMismatch)));
    // The version 2 prover transport form does not take version 3 notes.
    assert!(ordinary.ordinary_recipient_source().is_err());
    assert!(old.ordinary_recipient_source().is_ok());
}

/// A version 3 note with a tag is created, delivered, recovered with its tag and spent under
/// the native checker (owner binding `SHA3-512(pk)`, the v1 key mode).
#[test]
fn tagged_note_is_paid_recovered_and_spent() {
    const CHAIN: [u8; 32] = [0x11; 32];
    const VALIDATION: [u8; 32] = [0x22; 32];
    let owner = AuthorizationKey::generate().unwrap();
    let kem = RecipientKey::generate().unwrap();
    let secret = NullifierSecret::from_bytes([0xf9; 32]);
    let capability = RecipientCapability::new_v3(CHAIN, key_binding(&owner.public_key()).unwrap(), &kem.public_key(), &secret).unwrap();
    let tag = [1, 2, 3, 4];
    let make = |amount: u64, serial: u8, tag: [u8; 4]| {
        let p = NoteParameters { chain_id: CHAIN, creation_version: 1, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(amount), serial: [serial; 32], policy: NotePolicy::Payment };
        NoteOpening::new_recipient_tagged(p, &capability, [0x44; 32], tag).unwrap()
    };
    let input = make(100, 1, tag);
    let output = make(99, 2, [9, 9, 9, 9]);
    let path = MerklePath::new(5, vec![[0x10; 64], [0x20; 64], [0x30; 64]]).unwrap();
    let anchor = path.root(&CHAIN, &input.commitment());
    let commitment = output.commitment();
    let context = output_encryption_context(CHAIN, 1, VALIDATION, 0, &commitment).unwrap();
    let (envelope, encryption) = seal_for_relation(&kem.public_key(), &context, &output.private_opening_bytes()).unwrap();
    let statement = PaymentStatement {
        chain_id: CHAIN,
        protocol_version: 1,
        validation_tag: VALIDATION,
        anchor,
        input_nullifiers: vec![input.nullifier(&secret).unwrap()],
        outputs: vec![PaymentOutput { commitment, envelope }],
        native_fee: Amount::from_atomic(1),
        attachment: None,
    };
    let signature = owner.sign(&statement.authorization_context().unwrap(), &statement.authorization_message().unwrap()).unwrap();
    let recovered = statement
        .recover_recipient_output(0, VALIDATION, &RecoveryContext { chain_id: CHAIN, creation_version: 1, expected_commitment: commitment }, &kem, &capability, &secret)
        .unwrap();
    assert_eq!(recovered.subaddress_tag(), Some([9, 9, 9, 9]));
    let witness = PaymentWitness {
        inputs: vec![InputWitness { opening: input, nullifier_secret: secret, membership: path, owner_public_key: owner.public_key(), authorization: signature }],
        outputs: vec![OutputWitness { opening: output, recipient_public_key: kem.public_key().to_vec(), encryption }],
    };
    let anchors = BTreeSet::from([anchor]);
    let spent = BTreeSet::new();
    let ctx = PaymentContext { chain_id: CHAIN, protocol_version: 1, validation_tag: VALIDATION, accepted_anchors: &anchors, spent_nullifiers: &spent };
    check_payment(&statement, &witness, &ctx).unwrap();
}
