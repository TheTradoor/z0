//! Prover transport and kernel tests with real ML-DSA-87, ML-KEM-1024, SHA3 and AES-256-GCM
//! fixtures. Run with `cargo test -p z0-relation --features prover-input --test transport`.
#![cfg(feature = "prover-input")]

use sha3::{Digest, Sha3_512};
use z0_core::Amount;
use z0_crypto::seal_for_relation;
use z0_relation::*;

const CHAIN: ChainId = [0x31; 32];
const TAG: [u8; 32] = [0x42; 32];
const CREATION_TAG: [u8; 32] = [0x53; 32];
const PROTOCOL: u32 = 1;
const REWARD_HEIGHT: u64 = 100;
// Consuming height p + 1 = 10180 gives reward age exactly 10080.
const MATURE_PARENT: u64 = 10_179;

fn framed_hash(domain: &[u8], fields: &[&[u8]]) -> Digest64 {
    let mut hash = Sha3_512::new();
    for field in core::iter::once(domain).chain(fields.iter().copied()) {
        hash.update((field.len() as u32).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

/// Independent origin tree reference using the documented domains.
fn origin_tree(chain: &ChainId, leaves: &[Digest64]) -> (Digest64, Vec<Vec<Digest64>>) {
    let version = ORIGIN_BINDING_VERSION.to_be_bytes();
    let parent = |level: usize, l: &Digest64, r: &Digest64| {
        framed_hash(b"z0.relation.origin-node.v1",
            &[&version, chain, &(level as u16).to_be_bytes(), l, r])
    };
    let mut empty = vec![framed_hash(b"z0.relation.origin-empty.v1", &[&version, chain])];
    for level in 0..ORIGIN_DEPTH {
        let e = empty[level];
        empty.push(parent(level, &e, &e));
    }
    let mut layer: Vec<Digest64> = leaves.to_vec();
    let mut paths = vec![Vec::new(); leaves.len()];
    for level in 0..ORIGIN_DEPTH {
        for (i, path) in paths.iter_mut().enumerate() {
            let position = i >> level;
            let sibling = position ^ 1;
            path.push(*layer.get(sibling).unwrap_or(&empty[level]));
        }
        let mut next = Vec::new();
        for pair in 0..layer.len().div_ceil(2) {
            let l = layer[2 * pair];
            let r = *layer.get(2 * pair + 1).unwrap_or(&empty[level]);
            next.push(parent(level, &l, &r));
        }
        if next.is_empty() {
            next.push(empty[level + 1]);
        }
        layer = next;
    }
    (layer[0], paths)
}

/// Membership tree of the relation-dev Merkle hashing, padded to a power of two.
fn membership_tree(leaves: &[Digest64]) -> (Digest64, Vec<Vec<Digest64>>) {
    let size = leaves.len().next_power_of_two();
    let mut layer: Vec<Digest64> = leaves.to_vec();
    layer.resize(size, merkle_leaf(&CHAIN, &[0xEE; 64]));
    let mut paths = vec![Vec::new(); leaves.len()];
    while layer.len() > 1 {
        for (i, path) in paths.iter_mut().enumerate() {
            let position = i >> path.len();
            path.push(layer[position ^ 1]);
        }
        layer = layer.chunks(2).map(|p| merkle_parent(&CHAIN, &p[0], &p[1])).collect();
    }
    (layer[0], paths)
}

#[derive(Clone, Copy)]
struct InSpec {
    amount: u64,
    reward: bool,
}

/// Mutations applied while constructing a fixture. Each field corrupts one
/// specific relationship; defaults build a valid payment.
#[derive(Default, Clone)]
struct Mutation {
    /// Note version 3: every note is paid to a version 3 capability (418-byte openings).
    tagged: bool,
    /// Only the outputs are version 3 notes (two note versions in one input).
    tagged_outputs_only: bool,
    /// The origin record of input 0 says the other note version.
    origin_other_note_version: bool,
    flip_signature: bool,
    wrong_owner_key: bool,
    wrong_nullifier_secret: bool,
    wrong_membership_sibling: bool,
    wrong_context_anchor: bool,
    wrong_context_chain: bool,
    wrong_context_tag: bool,
    wrong_origin_root: bool,
    origin_for_other_note: bool,
    origin_wrong_creation_protocol: bool,
    wrong_encryption_randomness: bool,
    wrong_recipient_key: bool,
    fee_change_after_signing: bool,
    parent_height: Option<u64>,
    origin_height: Option<u64>,
    sign_only_first: bool,
}

struct Built {
    statement: PaymentStatement,
    context: TransportContext,
    witness: PaymentWitness,
    origins: Vec<TransportOriginWitness>,
}

impl Built {
    fn bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        encode_private_transport_input(&self.statement, &self.context, &self.witness, &self.origins).unwrap()
    }
}

/// The capability a fixture note is paid to: version 2, or version 3 with the owner binding
/// of the native checker (`key_binding`).
fn capability(keys: &WalletKeys, tagged: bool) -> RecipientCapability {
    if !tagged {
        return keys.recipient_capability(CHAIN).unwrap();
    }
    let owner = key_binding(&keys.authorization_key().public_key()).unwrap();
    RecipientCapability::new_v3(CHAIN, owner, &keys.recipient_key().public_key(), keys.nullifier_secret()).unwrap()
}

fn build(inputs: &[InSpec], outputs: &[u64], fee: u64, m: &Mutation) -> Built {
    let owners: Vec<WalletKeys> = (0..2).map(|_| WalletKeys::generate().unwrap()).collect();
    let stranger = WalletKeys::generate().unwrap();
    let mut openings = Vec::new();
    let mut commitments = Vec::new();
    let count = inputs.len();
    for (i, spec) in inputs.iter().take(count).enumerate() {
        let owner = &owners[i % 2];
        let opening = NoteOpening::new_recipient(
            NoteParameters {
                chain_id: CHAIN,
                creation_version: PROTOCOL,
                asset_id: NATIVE_ASSET_ID,
                amount: Amount::from_atomic(spec.amount),
                serial: [i as u8 + 1; 32],
                policy: NotePolicy::Payment,
            },
            &capability(owner, m.tagged),
            [0x70 + i as u8; 32],
        )
        .unwrap();
        commitments.push(opening.commitment());
        openings.push(Some(opening));
    }
    let leaves: Vec<Digest64> = commitments.iter().map(|c| merkle_leaf(&CHAIN, c)).collect();
    let (anchor, mut paths) = membership_tree(&leaves);

    // Origin records for the same notes, appended through the real frontier.
    let mut records = Vec::new();
    for (i, spec) in inputs.iter().take(count).enumerate() {
        let note = if m.origin_for_other_note && i == 0 { [0x99; 64] } else { commitments[i] };
        let protocol = if m.origin_wrong_creation_protocol && i == 0 { PROTOCOL + 1 } else { PROTOCOL };
        let (kind, height) = if spec.reward {
            (OriginKindClaim::Reward, m.origin_height.unwrap_or(REWARD_HEIGHT))
        } else {
            (OriginKindClaim::Ordinary, 50 + i as u64)
        };
        let note_version = if m.tagged != (m.origin_other_note_version && i == 0) { TAGGED_NOTE_VERSION } else { RECIPIENT_NOTE_VERSION };
        records.push(OriginRecord::new(CHAIN, note, note_version, protocol, CREATION_TAG, height, kind));
    }
    let mut frontier = OriginFrontier::new(CHAIN);
    let snapshot = frontier.append_batch(&records).unwrap();
    let origin_leaves: Vec<Digest64> = records.iter().map(|r| r.commitment()).collect();
    let (origin_root, origin_paths) = origin_tree(&CHAIN, &origin_leaves);
    assert_eq!(origin_root, snapshot.root(), "independent origin reference must match the frontier");

    // Outputs to fresh recipients, sealed with the real relation encryption.
    let mut output_items = Vec::new();
    let mut statement_outputs = Vec::new();
    for (j, amount) in outputs.iter().enumerate() {
        let recipient = WalletKeys::generate().unwrap();
        let tagged = m.tagged || m.tagged_outputs_only;
        let parameters = NoteParameters {
            chain_id: CHAIN,
            creation_version: PROTOCOL,
            asset_id: NATIVE_ASSET_ID,
            amount: Amount::from_atomic(*amount),
            serial: [0x40 + j as u8; 32],
            policy: NotePolicy::Payment,
        };
        // On version 3, output 0 goes to a subaddress and the others to the capability itself.
        let opening = if tagged && j == 0 {
            NoteOpening::new_recipient_tagged(parameters, &capability(&recipient, true), [0xA0; 32], [7, 7, 7, 7])
        } else {
            NoteOpening::new_recipient(parameters, &capability(&recipient, tagged), [0xA0 + j as u8; 32])
        }
        .unwrap();
        let commitment = opening.commitment();
        let context = output_encryption_context(CHAIN, PROTOCOL, TAG, j as u32, &commitment).unwrap();
        let (envelope, encryption) =
            seal_for_relation(&recipient.recipient_key().public_key(), &context, &opening.private_opening_bytes())
                .unwrap();
        let encryption = if m.wrong_encryption_randomness && j == 0 {
            let other_ctx = output_encryption_context(CHAIN, PROTOCOL, TAG, j as u32, &commitment).unwrap();
            seal_for_relation(&recipient.recipient_key().public_key(), &other_ctx, &opening.private_opening_bytes())
                .unwrap()
                .1
        } else {
            encryption
        };
        let recipient_public_key = if m.wrong_recipient_key && j == 0 {
            stranger.recipient_key().public_key()
        } else {
            recipient.recipient_key().public_key()
        };
        statement_outputs.push(PaymentOutput { commitment, envelope });
        output_items.push(OutputWitness { opening, recipient_public_key, encryption });
    }

    let nullifiers: Vec<Digest64> = openings
        .iter()
        .enumerate()
        .map(|(i, o)| o.as_ref().unwrap().nullifier(owners[i % 2].nullifier_secret()).unwrap())
        .collect();
    let mut statement = PaymentStatement {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        anchor,
        input_nullifiers: nullifiers,
        outputs: statement_outputs,
        native_fee: Amount::from_atomic(fee),
        // A chain with note version 3 takes the statement form with the attachment field.
        attachment: m.tagged.then(Vec::new),
    };
    let message = statement.authorization_message().unwrap();
    let auth_context = statement.authorization_context().unwrap();
    let signatures: Vec<Vec<u8>> = (0..inputs.len())
        .map(|i| {
            if m.sign_only_first && i > 0 {
                return vec![0u8; 4627];
            }
            owners[(i % count) % 2].authorization_key().sign(&auth_context, &message).unwrap()
        })
        .collect();
    if m.fee_change_after_signing {
        statement.native_fee = Amount::from_atomic(fee + 1);
    }

    let mut input_items = Vec::new();
    let mut origins = Vec::new();
    for i in 0..inputs.len() {
        let k = i % count;
        let owner = &owners[k % 2];
        let opening = openings[k].take().unwrap();
        let mut siblings = paths[k].clone();
        if m.wrong_membership_sibling && i == 0 {
            if let Some(first) = siblings.first_mut() {
                first[0] ^= 1;
            } else {
                siblings.push([0x5A; 64]);
            }
        }
        let secret_owner = if m.wrong_nullifier_secret && i == 0 { &stranger } else { owner };
        let key_owner = if m.wrong_owner_key && i == 0 { &stranger } else { owner };
        let mut authorization = signatures[i].clone();
        if m.flip_signature && i == 0 {
            authorization[10] ^= 0x01;
        }
        input_items.push(InputWitness {
            opening,
            nullifier_secret: NullifierSecret::from_backup(secret_owner.nullifier_secret().export_backup()),
            membership: MerklePath::new(k as u64, siblings).unwrap(),
            owner_public_key: key_owner.authorization_key().public_key(),
            authorization,
        });
        let record = OriginRecord::from_private_record(records[k].private_record().as_ref()).unwrap();
        origins.push(TransportOriginWitness::new(record, k as u64, origin_paths[k].clone()).unwrap());
    }
    paths.clear();
    let mut context = TransportContext {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        anchor,
        origin_count: snapshot.leaf_count(),
        origin_root: snapshot.root(),
        parent_height: m.parent_height.unwrap_or(MATURE_PARENT),
    };
    if m.wrong_context_anchor {
        context.anchor[0] ^= 1;
    }
    if m.wrong_context_chain {
        context.chain_id[0] ^= 1;
    }
    if m.wrong_context_tag {
        context.validation_tag[0] ^= 1;
    }
    if m.wrong_origin_root {
        context.origin_root[0] ^= 1;
    }
    Built { statement, context, witness: PaymentWitness { inputs: input_items, outputs: output_items }, origins }
}

fn one_in_one_out(m: &Mutation) -> Built {
    build(&[InSpec { amount: 100, reward: false }], &[99], 1, m)
}

fn eval(b: &Built) -> Result<TransportCheckerDefinedChecksPassed, TransportError> {
    evaluate_transport_payment(&b.bytes(), &b.context)
}

#[test]
fn maximum_input_bound_is_derived_and_finite() {
    println!("MAX_TRANSPORT_INPUT_BYTES={MAX_TRANSPORT_INPUT_BYTES} TRANSPORT_INPUT_ITEM_MAX={TRANSPORT_INPUT_ITEM_MAX}");
    assert!(MAX_TRANSPORT_INPUT_BYTES > 64 * 1024);
    assert!(MAX_TRANSPORT_INPUT_BYTES < 512 * 1024);
    assert_eq!(TRANSPORT_OUTPUT_ITEM_BYTES, 4 + 410 + 4 + 1568 + 4 + 32);
    assert_eq!(TRANSPORT_OUTPUT_ITEM_MAX, 4 + 418 + 4 + 1568 + 4 + 32);
}

#[test]
fn valid_one_by_one_passes_defined_checks_only() {
    let b = one_in_one_out(&Mutation::default());
    let bytes = b.bytes();
    println!("input_bytes_1x1={}", bytes.len());
    let result = evaluate_transport_payment(&bytes, &b.context).unwrap();
    assert_eq!(result.unresolved_gates(), &TRANSPORT_UNRESOLVED_GATES);
    let output = result.public_output();
    assert!(output.starts_with(&(TRANSPORT_OUTPUT_DOMAIN.len() as u32).to_be_bytes()));
    // The public output must not contain any private opening or secret bytes.
    let opening = b.witness.inputs[0].opening.private_opening_bytes();
    assert!(!contains(output, &opening[192..256]));
    let secret = b.witness.inputs[0].nullifier_secret.export_backup();
    assert!(!contains(output, secret.as_ref()));
    assert!(!contains(output, &b.witness.inputs[0].owner_public_key[..64]));
    assert!(!contains(output, &opening[opening.len() - 37..opening.len() - 5])); // blinding
    let randomness = b.witness.outputs[0].encryption.private_prover_randomness();
    assert!(!contains(output, randomness.as_ref()));
    assert!(!contains(output, &b.witness.inputs[0].authorization[..64]));
    // Deterministic: the same bytes give the same public output.
    assert_eq!(evaluate_transport_payment(&bytes, &b.context).unwrap(), result);
}

#[test]
fn valid_maximum_eight_by_eight_with_mature_rewards() {
    let inputs: Vec<InSpec> = (0..8).map(|i| InSpec { amount: 1_000 + i, reward: i % 3 == 0 }).collect();
    let total: u64 = inputs.iter().map(|s| s.amount).sum();
    let mut outputs: Vec<u64> = (0..7).map(|j| 500 + j).collect();
    let fee = 3;
    outputs.push(total - outputs.iter().sum::<u64>() - fee);
    let b = build(&inputs, &outputs, fee, &Mutation::default());
    let bytes = b.bytes();
    assert!(bytes.len() <= MAX_TRANSPORT_INPUT_BYTES);
    println!("input_bytes_8x8={}", bytes.len());
    evaluate_transport_payment(&bytes, &b.context).unwrap();
}

#[test]
fn reward_maturity_boundaries_follow_original_rule() {
    let reward = |parent: u64, origin: u64| {
        build(&[InSpec { amount: 100, reward: true }], &[99], 1,
            &Mutation { parent_height: Some(parent), origin_height: Some(origin), ..Default::default() })
    };
    assert!(eval(&reward(10_179, 100)).is_ok()); // age exactly 10080
    assert_eq!(eval(&reward(10_178, 100)).unwrap_err(), TransportError::ImmatureReward); // age 10079
    assert_eq!(eval(&reward(99, 100)).unwrap_err(), TransportError::ImmatureReward); // age 0
    assert_eq!(eval(&reward(98, 100)).unwrap_err(),
        TransportError::RewardHeight(z0_core::RewardHeightError::OriginAfterCandidate));
    assert_eq!(eval(&reward(u64::MAX, 100)).unwrap_err(),
        TransportError::RewardHeight(z0_core::RewardHeightError::HeightExhausted));
    assert!(eval(&reward(u64::MAX - 1, u64::MAX - 10_080)).is_ok());
    assert_eq!(eval(&reward(u64::MAX - 1, u64::MAX - 10_079)).unwrap_err(), TransportError::ImmatureReward);
}

#[test]
fn relation_refusals_are_reported() {
    use RelationError as R;
    let case = |m: Mutation| eval(&one_in_one_out(&m)).unwrap_err();
    assert_eq!(case(Mutation { flip_signature: true, ..Default::default() }),
        TransportError::Relation(R::Crypto(z0_crypto::Error::SignatureFailed)));
    assert_eq!(case(Mutation { wrong_owner_key: true, ..Default::default() }), TransportError::Relation(R::OwnerKeyMismatch));
    assert_eq!(case(Mutation { wrong_nullifier_secret: true, ..Default::default() }),
        TransportError::Relation(R::NullifierSecretMismatch));
    let two = build(&[InSpec { amount: 50, reward: false }, InSpec { amount: 50, reward: false }], &[99], 1,
        &Mutation { wrong_membership_sibling: true, ..Default::default() });
    assert_eq!(two.witness.inputs[0].membership.private_prover_view().siblings().len(), 1);
    assert_eq!(eval(&two).unwrap_err(), TransportError::Relation(R::MembershipFailed));
    assert_eq!(case(Mutation { wrong_context_anchor: true, ..Default::default() }), TransportError::Relation(R::UntrustedAnchor));
    assert_eq!(case(Mutation { wrong_context_chain: true, ..Default::default() }), TransportError::Relation(R::ChainMismatch));
    assert_eq!(case(Mutation { wrong_context_tag: true, ..Default::default() }), TransportError::Relation(R::ContextMismatch));
    assert_eq!(case(Mutation { wrong_encryption_randomness: true, ..Default::default() }),
        TransportError::Relation(R::Crypto(z0_crypto::Error::AuthenticationFailed)));
    assert_eq!(case(Mutation { wrong_recipient_key: true, ..Default::default() }),
        TransportError::Relation(R::RecipientKeyMismatch));
    assert_eq!(case(Mutation { fee_change_after_signing: true, ..Default::default() }),
        TransportError::Relation(R::Crypto(z0_crypto::Error::SignatureFailed)));
}

#[test]
fn conservation_and_overflow_are_refused() {
    let b = build(&[InSpec { amount: 100, reward: false }], &[100], 1, &Mutation::default());
    assert_eq!(eval(&b).unwrap_err(), TransportError::Relation(RelationError::ConservationFailed));
    let b = build(&[InSpec { amount: 100, reward: false }], &[u64::MAX], 1, &Mutation::default());
    assert_eq!(eval(&b).unwrap_err(), TransportError::Relation(RelationError::AmountOverflow));
}

#[test]
fn origin_association_and_root_are_enforced() {
    let case = |m: Mutation| eval(&one_in_one_out(&m)).unwrap_err();
    assert_eq!(case(Mutation { origin_for_other_note: true, ..Default::default() }), TransportError::OriginNoteMismatch);
    assert_eq!(case(Mutation { origin_wrong_creation_protocol: true, ..Default::default() }),
        TransportError::OriginNoteMismatch);
    assert_eq!(case(Mutation { wrong_origin_root: true, ..Default::default() }),
        TransportError::Origin(OriginError::InvalidPath));
}

#[test]
fn every_truncation_and_any_trailing_byte_is_refused() {
    let b = one_in_one_out(&Mutation::default());
    let bytes = b.bytes();
    for cut in 0..bytes.len() {
        assert!(decode_transport_payment_input(&bytes[..cut]).is_err(), "prefix {cut} accepted");
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert!(matches!(decode_transport_payment_input(&longer), Err(TransportError::Encoding)));
    let oversized = vec![0u8; MAX_TRANSPORT_INPUT_BYTES + 1];
    assert!(matches!(decode_transport_payment_input(&oversized), Err(TransportError::TooLarge)));
}

#[test]
fn framing_domain_version_and_counts_are_strict() {
    let b = one_in_one_out(&Mutation::default());
    let bytes = b.bytes().to_vec();
    // Domain byte.
    let mut x = bytes.clone();
    x[4] ^= 1;
    assert_eq!(decode_transport_payment_input(&x).err(), Some(TransportError::Encoding));
    // Version.
    let version_at = 4 + TRANSPORT_INPUT_DOMAIN.len() + 4;
    let mut x = bytes.clone();
    x[version_at + 1] ^= 1;
    assert_eq!(decode_transport_payment_input(&x).err(), Some(TransportError::Encoding));
    // Input count changed to 2 while the statement carries 1.
    let statement_len = b.statement.canonical_bytes().unwrap().len();
    let count_at = version_at + 2 + 4 + statement_len
        + (4 + 32) + (4 + 4) + (4 + 32) + (4 + 64) + (4 + 8) + (4 + 64) + (4 + 8);
    assert_eq!(&x[count_at..count_at + 4], &[0, 0, 0, 4]);
    let mut x = bytes.clone();
    x[count_at + 7] = 2;
    assert_eq!(decode_transport_payment_input(&x).err(), Some(TransportError::Encoding));
    let mut x = bytes.clone();
    x[count_at + 7] = 0;
    assert_eq!(decode_transport_payment_input(&x).err(), Some(TransportError::Encoding));
}

#[test]
fn v2_frame_with_other_version_or_policy_is_unsupported() {
    let b = one_in_one_out(&Mutation::default());
    let mut bytes = b.bytes().to_vec();
    let opening = b.witness.inputs[0].opening.private_opening_bytes();
    let at = find(&bytes, &opening).unwrap();
    // Policy byte is the last opening byte: 1 marks a bond, which this form refuses.
    bytes[at + opening.len() - 1] = 1;
    assert_eq!(decode_transport_payment_input(&bytes).err(), Some(TransportError::Relation(RelationError::UnsupportedEncoding)));
    // Note encoding version 1 inside an otherwise valid frame.
    let mut bytes = b.bytes().to_vec();
    bytes[at + 4 + 27 + 4 + 1] = 1; // frame 0: the 27-byte domain; frame 1: the version
    assert_eq!(decode_transport_payment_input(&bytes).err(), Some(TransportError::Relation(RelationError::UnsupportedEncoding)));
}

#[test]
fn real_legacy_and_bond_openings_are_refused() {
    let b = one_in_one_out(&Mutation::default());
    let bytes = b.bytes().to_vec();
    let opening = b.witness.inputs[0].opening.private_opening_bytes();
    let at = find(&bytes, &opening).unwrap();
    let owner = WalletKeys::generate().unwrap();
    let params = |policy| NoteParameters {
        chain_id: CHAIN, creation_version: PROTOCOL, asset_id: NATIVE_ASSET_ID,
        amount: Amount::from_atomic(100), serial: [9; 32], policy,
    };
    let legacy = NoteOpening::new(params(NotePolicy::Payment), &owner.authorization_key().public_key(),
        owner.nullifier_secret(), [3; 32]).unwrap();
    let voter = WalletKeys::generate().unwrap();
    let bond = NoteOpening::new_recipient(
        params(NotePolicy::Bond(BondPolicy::new(&voter.authorization_key().public_key(), 1, 2, 3).unwrap())),
        &owner.recipient_capability(CHAIN).unwrap(), [4; 32]).unwrap();
    for other in [legacy.private_opening_bytes(), bond.private_opening_bytes()] {
        assert_ne!(other.len(), 410);
        let mut x = bytes[..at - 4].to_vec();
        x.extend_from_slice(&(other.len() as u32).to_be_bytes());
        x.extend_from_slice(&other);
        x.extend_from_slice(&bytes[at + opening.len()..]);
        assert_eq!(decode_transport_payment_input(&x).err(), Some(TransportError::Encoding));
    }
}

#[test]
fn context_must_equal_the_expected_node_context() {
    let b = one_in_one_out(&Mutation::default());
    let bytes = b.bytes();
    for change in 0..5 {
        let mut expected = b.context.clone();
        match change {
            0 => expected.anchor[1] ^= 1,
            1 => expected.origin_count += 1,
            2 => expected.origin_root[1] ^= 1,
            3 => expected.parent_height += 1,
            _ => expected.validation_tag[1] ^= 1,
        }
        assert_eq!(evaluate_transport_payment(&bytes, &expected).err(), Some(TransportError::ContextMismatch));
    }
}

#[test]
fn ordinary_origin_after_parent_is_refused() {
    let b = build(&[InSpec { amount: 100, reward: false }], &[99], 1,
        &Mutation { parent_height: Some(49), ..Default::default() });
    assert_eq!(eval(&b).unwrap_err(), TransportError::OriginAfterParent);
}

#[test]
fn maximum_size_buffer_is_not_too_large_and_bound_recomputes() {
    let recomputed = (4 + TRANSPORT_INPUT_DOMAIN.len()) + (4 + 2) + (4 + MAX_STATEMENT_BYTES)
        + (4 + 32) + (4 + 4) + (4 + 32) + (4 + 64) + (4 + 8) + (4 + 64) + (4 + 8)
        + 2 * (4 + 4) + 8 * TRANSPORT_INPUT_ITEM_MAX + 8 * TRANSPORT_OUTPUT_ITEM_MAX;
    assert_eq!(recomputed, MAX_TRANSPORT_INPUT_BYTES);
    let exact = vec![0u8; MAX_TRANSPORT_INPUT_BYTES];
    assert_eq!(decode_transport_payment_input(&exact).err(), Some(TransportError::Encoding));
}

#[test]
fn true_duplicate_note_occurrence_is_refused() {
    // The SAME opening and secret appear twice: splice the first input item.
    let b = one_in_one_out(&Mutation::default());
    let bytes = b.bytes().to_vec();
    let statement = b.statement.canonical_bytes().unwrap();
    let mut dup = PaymentStatement::from_bytes(&statement).unwrap();
    dup.input_nullifiers.push(dup.input_nullifiers[0]);
    let dup_bytes = dup.canonical_bytes().unwrap();
    let s_at = find(&bytes, &statement).unwrap();
    let opening = b.witness.inputs[0].opening.private_opening_bytes();
    let item_start = find(&bytes, &opening).unwrap() - 4;
    let output_opening = b.witness.outputs[0].opening.private_opening_bytes();
    let output_count_at = find(&bytes, &output_opening).unwrap() - 4 - 8;
    let item = &bytes[item_start..output_count_at];
    let mut x = bytes[..s_at - 4].to_vec();
    x.extend_from_slice(&(dup_bytes.len() as u32).to_be_bytes());
    x.extend_from_slice(&dup_bytes);
    x.extend_from_slice(&bytes[s_at + statement.len()..item_start - 4]);
    x.extend_from_slice(&2u32.to_be_bytes());
    x.extend_from_slice(item);
    x.extend_from_slice(item);
    x.extend_from_slice(&bytes[output_count_at..]);
    let input = decode_transport_payment_input(&x).unwrap();
    assert_eq!(check_transport_payment(&input, &b.context).err(),
        Some(TransportError::Relation(RelationError::DuplicateNullifier)));
}

#[test]
fn duplicate_nullifier_in_statement_is_refused() {
    // Statement repeats one nullifier while the witness holds two different notes.
    let b = build(&[InSpec { amount: 50, reward: false }, InSpec { amount: 50, reward: false }], &[99], 1,
        &Mutation::default());
    let bytes = b.bytes().to_vec();
    let statement = &b.statement;
    let mut dup = PaymentStatement::from_bytes(&statement.canonical_bytes().unwrap()).unwrap();
    dup.input_nullifiers[1] = dup.input_nullifiers[0];
    let old = statement.canonical_bytes().unwrap();
    let new = dup.canonical_bytes().unwrap();
    let at = find(&bytes, &old).unwrap();
    let mut x = bytes[..at].to_vec();
    x.extend_from_slice(&new);
    x.extend_from_slice(&bytes[at + old.len()..]);
    assert_eq!(evaluate_transport_payment(&x, &b.context).err(), Some(TransportError::Relation(RelationError::DuplicateNullifier)));
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find(haystack, needle).is_some()
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[test]
fn verifier_reconstructs_public_output_from_public_data_only() {
    let b = one_in_one_out(&Mutation::default());
    let result = evaluate_transport_payment(&b.bytes(), &b.context).unwrap();
    let statement = b.statement.canonical_bytes().unwrap();
    assert_eq!(expected_transport_public_output(&statement, &b.context).unwrap(), result.public_output());
    let mut other = b.context.clone();
    other.parent_height += 1;
    assert_ne!(expected_transport_public_output(&statement, &other).unwrap(), result.public_output());
    let mut longer = statement.clone();
    longer.push(0);
    assert!(expected_transport_public_output(&longer, &b.context).is_err());
}

#[test]
fn version_3_openings_pass_and_note_versions_do_not_mix() {
    let tagged = Mutation { tagged: true, ..Default::default() };
    let spec = [InSpec { amount: 100, reward: false }, InSpec { amount: 50, reward: true }];
    let b = build(&spec, &[120, 29], 1, &tagged);
    for opening in b.witness.inputs.iter().map(|i| &i.opening).chain(b.witness.outputs.iter().map(|o| &o.opening)) {
        assert_eq!(opening.encoding_version(), TAGGED_NOTE_VERSION);
        assert_eq!(opening.private_opening_bytes().len(), 418);
    }
    assert_eq!(b.witness.outputs[0].opening.subaddress_tag(), Some([7, 7, 7, 7]));
    assert_eq!(b.witness.outputs[1].opening.subaddress_tag(), None);
    let bytes = b.bytes();
    assert!(bytes.len() <= MAX_TRANSPORT_INPUT_BYTES);
    eval(&b).unwrap();
    decode_transport_payment_input(&bytes).unwrap();
    assert_eq!(b.statement.attachment, Some(vec![]));

    // The tag is part of the note: another tag is another commitment.
    let opening = b.witness.inputs[0].opening.private_opening_bytes();
    let at = find(&bytes, &opening).unwrap();
    let mut other_tag = bytes.to_vec();
    other_tag[at + opening.len() - 1] ^= 1;
    assert!(evaluate_transport_payment(&other_tag, &b.context).is_err());
    // A version 3 frame under the version 2 domain or version field is unsupported.
    let mut other_domain = bytes.to_vec();
    other_domain[at + 4 + 26] = b'2';
    assert_eq!(decode_transport_payment_input(&other_domain).err(), Some(TransportError::Relation(RelationError::UnsupportedEncoding)));
    let mut other_version = bytes.to_vec();
    other_version[at + 4 + 27 + 4 + 1] = 2;
    assert_eq!(decode_transport_payment_input(&other_version).err(), Some(TransportError::Relation(RelationError::UnsupportedEncoding)));

    // The origin record carries the note version of its note.
    let wrong_record = Mutation { tagged: true, origin_other_note_version: true, ..Default::default() };
    assert_eq!(eval(&one_in_one_out(&wrong_record)).err(), Some(TransportError::OriginNoteMismatch));
    let wrong_record = Mutation { origin_other_note_version: true, ..Default::default() };
    assert_eq!(eval(&one_in_one_out(&wrong_record)).err(), Some(TransportError::OriginNoteMismatch));

    // Version 2 inputs with version 3 outputs: one input carries one note version.
    let mixed = one_in_one_out(&Mutation { tagged_outputs_only: true, ..Default::default() });
    assert_eq!(decode_transport_payment_input(&mixed.bytes()).err(), Some(TransportError::Encoding));
}
