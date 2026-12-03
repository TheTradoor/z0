//! Registry handle, burn capability and payment attachment formats.
//!
//! The burn capability vectors come from an independent Python implementation
//! (`testdata/burn-capability-vectors.py`, standard library only).

use sha3::{Digest, Sha3_256};
use z0_core::Amount;
use z0_crypto::RecipientKey;
use z0_relation::{
    burn_capability, registry_handle, AttachmentEntry, BurnOpening, NoteOpening, NoteParameters, NotePolicy,
    NullifierSecret, PaymentAttachment, RecipientCapability, RelationError, BURN_OPENING_BYTES, MAX_ATTACHMENT_ENTRIES,
    NATIVE_ASSET_ID, TAGGED_CAPABILITY_VERSION,
};

const CHAIN: [u8; 32] = [0x11; 32];
const BURN_VECTORS: &str = include_str!("../testdata/burn-capability-vectors.csv");

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn kem() -> Vec<u8> {
    RecipientKey::generate().unwrap().public_key().to_vec()
}

fn cap(kem: &[u8], n: u8) -> RecipientCapability {
    RecipientCapability::new_v3(CHAIN, [n; 64], kem, &NullifierSecret::from_bytes([n; 32])).unwrap()
}

fn burn(index: u8, amount: u64) -> BurnOpening {
    BurnOpening { output_index: index, amount, serial: [index; 32], blinding: [0xB0 | index; 32] }
}

#[test]
fn handle_is_sha3_256_of_domain_chain_and_capability() {
    let c = cap(&kem(), 1);
    let bytes = c.to_bytes();
    let mut h = Sha3_256::new();
    h.update([0, 0, 0, 21]);
    h.update(b"z0.registry.handle.v1");
    h.update(CHAIN);
    h.update(&bytes);
    let expected: [u8; 32] = h.finalize().into();
    assert_eq!(registry_handle(&CHAIN, &bytes), expected);
    assert_eq!(c.registry_handle(), expected);
    assert_ne!(registry_handle(&[9; 32], &bytes), expected);
}

#[test]
fn burn_capability_matches_the_independent_derivation() {
    let mut seen = 0;
    for line in BURN_VECTORS.lines().skip(1) {
        let mut parts = line.split(',');
        let (_name, chain, expected) = (parts.next().unwrap(), parts.next().unwrap(), parts.next().unwrap());
        let chain: [u8; 32] = unhex(chain).try_into().unwrap();
        let c = burn_capability(chain);
        assert_eq!(c.to_bytes(), unhex(expected));
        assert_eq!(c.version(), TAGGED_CAPABILITY_VERSION);
        // It is an ordinary capability to every decoder, ML-KEM key check included.
        assert!(RecipientCapability::from_bytes(&c.to_bytes(), chain).unwrap() == c);
        z0_crypto::validate_recipient_key(c.recipient_public_key()).unwrap();
        // A sender can encrypt to it like to any other key.
        let ctx = z0_relation::output_encryption_context(chain, 1, [0; 32], 0, &[0; 64]).unwrap();
        z0_crypto::seal(c.recipient_public_key(), &ctx, &[7u8; 418]).unwrap();
        seen += 1;
    }
    assert_eq!(seen, 3);
    // One per chain, and stable.
    assert!(burn_capability(CHAIN) == burn_capability(CHAIN));
    assert!(burn_capability(CHAIN) != burn_capability([0x12; 32]));
    assert_ne!(burn_capability(CHAIN).owner_key_binding(), burn_capability(CHAIN).nullifier_secret_binding());
}

#[test]
fn burn_opening_is_the_note_to_the_burn_capability() {
    let b = burn(2, 5_000);
    let note = NoteOpening::new_recipient(
        NoteParameters { chain_id: CHAIN, creation_version: 7, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(5_000), serial: b.serial, policy: NotePolicy::Payment },
        &burn_capability(CHAIN),
        b.blinding,
    )
    .unwrap();
    assert_eq!(note.encoding_version(), 3);
    assert_eq!(note.subaddress_tag(), None);
    let c = b.commitment(CHAIN, 7).unwrap();
    assert_eq!(c, note.commitment());
    // Amount, serial, blinding, chain and creation version all enter the commitment; the
    // output index does not (it says where the output is).
    assert_ne!(BurnOpening { amount: 5_001, ..b }.commitment(CHAIN, 7).unwrap(), c);
    assert_ne!(BurnOpening { serial: [9; 32], ..b }.commitment(CHAIN, 7).unwrap(), c);
    assert_ne!(BurnOpening { blinding: [9; 32], ..b }.commitment(CHAIN, 7).unwrap(), c);
    assert_ne!(b.commitment([0x12; 32], 7).unwrap(), c);
    assert_ne!(b.commitment(CHAIN, 8).unwrap(), c);
    assert_eq!(BurnOpening { output_index: 3, ..b }.commitment(CHAIN, 7).unwrap(), c);
    // A note of the same amount to any other capability is another commitment.
    let other = NoteOpening::new_recipient(
        NoteParameters { chain_id: CHAIN, creation_version: 7, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(5_000), serial: b.serial, policy: NotePolicy::Payment },
        &cap(&kem(), 1),
        b.blinding,
    )
    .unwrap();
    assert_ne!(other.commitment(), c);
}

fn wire(entries: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![1u8, entries.len() as u8];
    for (kind, body) in entries {
        out.push(*kind);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
    }
    out
}

fn burn_body(b: &BurnOpening) -> Vec<u8> {
    let mut out = vec![b.output_index];
    out.extend_from_slice(&b.amount.to_be_bytes());
    out.extend_from_slice(&b.serial);
    out.extend_from_slice(&b.blinding);
    assert_eq!(out.len(), BURN_OPENING_BYTES);
    out
}

#[test]
fn attachment_codec_is_exact() {
    let k = kem();
    let (a, b) = (cap(&k, 1), cap(&k, 2));
    let (x, y) = (burn(0, 10), burn(7, u64::MAX));
    let entries = vec![AttachmentEntry::Registration(a.clone()), AttachmentEntry::Burn(x), AttachmentEntry::Registration(b.clone()), AttachmentEntry::Burn(y)];
    let att = PaymentAttachment::new(CHAIN, entries).unwrap();
    let bytes = wire(&[(1, a.to_bytes()), (2, burn_body(&x)), (1, b.to_bytes()), (2, burn_body(&y))]);
    assert_eq!(att.to_bytes(), bytes);
    let back = PaymentAttachment::from_bytes(&bytes, CHAIN).unwrap();
    assert!(back == att);
    assert_eq!(back.entries().len(), 4);
    assert_eq!(back.registration_handles(), vec![a.registry_handle(), b.registry_handle()]);
    assert!(back.registrations().into_iter().eq([&a, &b]));
    assert_eq!(back.burns(), vec![x, y]);

    // Only burns, only registrations.
    let only_burn = PaymentAttachment::new(CHAIN, vec![AttachmentEntry::Burn(x)]).unwrap();
    assert!(only_burn.registrations().is_empty() && only_burn.burns() == vec![x]);
    assert!(PaymentAttachment::from_bytes(&only_burn.to_bytes(), CHAIN).unwrap() == only_burn);

    // Limits.
    let many = |n: usize| (0..n).map(|i| AttachmentEntry::Registration(cap(&k, i as u8))).collect::<Vec<_>>();
    let full = PaymentAttachment::new(CHAIN, many(MAX_ATTACHMENT_ENTRIES)).unwrap();
    assert!(PaymentAttachment::from_bytes(&full.to_bytes(), CHAIN).unwrap() == full);
    assert!(matches!(PaymentAttachment::new(CHAIN, many(MAX_ATTACHMENT_ENTRIES + 1)), Err(RelationError::LimitExceeded)));
    assert!(matches!(PaymentAttachment::new(CHAIN, vec![]), Err(RelationError::LimitExceeded)));

    // Registrations: version 2, another chain, the same capability twice.
    let v2 = RecipientCapability::new(CHAIN, &vec![0u8; z0_crypto::AUTHORIZATION_KEY_BYTES], &k, &NullifierSecret::from_bytes([1; 32])).unwrap();
    assert!(matches!(PaymentAttachment::new(CHAIN, vec![AttachmentEntry::Registration(v2.clone())]), Err(RelationError::UnsupportedEncoding)));
    assert!(matches!(PaymentAttachment::from_bytes(&wire(&[(1, v2.to_bytes())]), CHAIN), Err(RelationError::UnsupportedEncoding)));
    assert!(matches!(PaymentAttachment::new([9; 32], vec![AttachmentEntry::Registration(a.clone())]), Err(RelationError::ChainMismatch)));
    assert!(matches!(PaymentAttachment::from_bytes(&bytes, [9; 32]), Err(RelationError::ChainMismatch)));
    assert!(matches!(
        PaymentAttachment::new(CHAIN, vec![AttachmentEntry::Registration(a.clone()), AttachmentEntry::Registration(a.clone())]),
        Err(RelationError::InvalidEncoding)
    ));
    assert!(matches!(PaymentAttachment::from_bytes(&wire(&[(1, a.to_bytes()), (1, a.to_bytes())]), CHAIN), Err(RelationError::InvalidEncoding)));

    // Burns: zero amount, an output index past the payment limit, one output twice, a body of
    // another length.
    for bad in [burn(0, 0), burn(8, 1), burn(255, 1)] {
        assert!(matches!(PaymentAttachment::new(CHAIN, vec![AttachmentEntry::Burn(bad)]), Err(RelationError::InvalidEncoding)));
        assert!(matches!(PaymentAttachment::from_bytes(&wire(&[(2, burn_body(&bad))]), CHAIN), Err(RelationError::InvalidEncoding)));
    }
    assert!(matches!(
        PaymentAttachment::new(CHAIN, vec![AttachmentEntry::Burn(burn(3, 1)), AttachmentEntry::Burn(BurnOpening { amount: 2, ..burn(3, 1) })]),
        Err(RelationError::InvalidEncoding)
    ));
    for length in [0usize, BURN_OPENING_BYTES - 1, BURN_OPENING_BYTES + 1] {
        assert!(PaymentAttachment::from_bytes(&wire(&[(2, vec![1; length])]), CHAIN).is_err());
    }

    // Framing: version byte, unknown kind, wrong count, every truncation, trailing bytes.
    let mut wrong = bytes.clone();
    wrong[0] = 2;
    assert!(matches!(PaymentAttachment::from_bytes(&wrong, CHAIN), Err(RelationError::UnsupportedEncoding)));
    for kind in [0u8, 3, 255] {
        assert!(matches!(PaymentAttachment::from_bytes(&wire(&[(kind, burn_body(&x))]), CHAIN), Err(RelationError::UnsupportedEncoding)));
    }
    for count in [0u8, 3, 5, 33] {
        let mut wrong = bytes.clone();
        wrong[1] = count;
        assert!(PaymentAttachment::from_bytes(&wrong, CHAIN).is_err());
    }
    for cut in 0..bytes.len() {
        assert!(PaymentAttachment::from_bytes(&bytes[..cut], CHAIN).is_err());
    }
    let mut long = bytes.clone();
    long.push(0);
    assert!(PaymentAttachment::from_bytes(&long, CHAIN).is_err());
    assert!(PaymentAttachment::from_bytes(&[], CHAIN).is_err());
}

/// Statement version 3: the version 1 fields under its own domain, then the attachment as a
/// last framed field. Without an attachment field the statement keeps its original bytes.
#[test]
fn statement_carries_the_attachment_under_the_signature() {
    use z0_relation::{output_encryption_context, PaymentOutput, PaymentStatement, ATTACHED_STATEMENT_VERSION};
    let k = kem();
    let ctx = output_encryption_context(CHAIN, 1, [0x22; 32], 0, &[5; 64]).unwrap();
    let old = PaymentStatement {
        chain_id: CHAIN,
        protocol_version: 1,
        validation_tag: [0x22; 32],
        anchor: [3; 64],
        input_nullifiers: vec![[4; 64]],
        outputs: vec![PaymentOutput { commitment: [5; 64], envelope: z0_crypto::seal(&k, &ctx, &[7u8; 418]).unwrap() }],
        native_fee: Amount::from_atomic(9),
        attachment: None,
    };
    let v1 = old.canonical_bytes().unwrap();
    assert_eq!(&v1[4..36], b"z0.relation.payment-statement.v1".as_slice());
    assert_eq!(&v1[36..42], &[0, 0, 0, 2, 0, 1]);
    assert!(PaymentStatement::from_bytes(&v1).unwrap() == old);

    let att = PaymentAttachment::new(CHAIN, vec![AttachmentEntry::Registration(cap(&k, 1)), AttachmentEntry::Burn(burn(0, 10))]).unwrap().to_bytes();
    let mut digests = vec![old.authorization_message().unwrap()];
    for attachment in [Vec::new(), att.clone()] {
        let st = PaymentStatement { attachment: Some(attachment.clone()), ..old.clone() };
        let bytes = st.canonical_bytes().unwrap();
        // The same bytes with domain v3, version 3 and one more frame.
        let mut expected = v1.clone();
        expected[35] = b'3';
        expected[41] = ATTACHED_STATEMENT_VERSION as u8;
        expected.extend_from_slice(&(attachment.len() as u32).to_be_bytes());
        expected.extend_from_slice(&attachment);
        assert_eq!(bytes, expected);
        let back = PaymentStatement::from_bytes(&bytes).unwrap();
        assert!(back == st && back.attachment == Some(attachment.clone()));
        // The signed digest covers the attachment, and so does the signing context.
        let digest = st.authorization_message().unwrap();
        assert!(!digests.contains(&digest));
        digests.push(digest);
        assert_ne!(st.authorization_context().unwrap().output_tag, old.authorization_context().unwrap().output_tag);
        // Without its last frame, or with a second one, it is not a statement.
        assert!(PaymentStatement::from_bytes(&bytes[..bytes.len() - attachment.len() - 4]).is_err());
        let mut twice = bytes.clone();
        twice.extend_from_slice(&[0, 0, 0, 0]);
        assert!(PaymentStatement::from_bytes(&twice).is_err());
        // Domain and version must agree.
        let mut mixed = bytes.clone();
        mixed[41] = 1;
        assert!(PaymentStatement::from_bytes(&mixed).is_err());
    }
    // A version 1 statement cannot carry a trailing frame, nor claim version 3.
    let mut trailing = v1.clone();
    trailing.extend_from_slice(&[0, 0, 0, 0]);
    assert!(PaymentStatement::from_bytes(&trailing).is_err());
    let mut mixed = v1.clone();
    mixed[41] = 3;
    assert!(PaymentStatement::from_bytes(&mixed).is_err());
    // One changed attachment byte changes the digest.
    let mut other = att.clone();
    *other.last_mut().unwrap() ^= 1;
    let a = PaymentStatement { attachment: Some(att), ..old.clone() }.authorization_message().unwrap();
    let b = PaymentStatement { attachment: Some(other), ..old.clone() }.authorization_message().unwrap();
    assert_ne!(a, b);
}
