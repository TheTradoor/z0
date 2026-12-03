//! Private prover transport tests: decode, kernel, expected public output, origin and
//! maturity checks, context binding and strict framing.

mod common;

use common::*;
use z0_core::Amount;
use z0_relation::{NoteOpening, OriginFrontier, OriginKindClaim, OriginRecord, RecoveryContext};
use z0_stake::*;

#[test]
fn bond_create_transport_round_trip_and_public_output() {
    let built = create(&CreateSpec::default());
    let bytes = built.bytes();
    assert!(bytes.len() <= MAX_TRANSPORT_BOND_CREATE_INPUT_BYTES);
    let passed = evaluate_transport_bond_create(&bytes, &built.context).unwrap();
    let statement_bytes = built.statement.canonical_bytes().unwrap();
    assert_eq!(
        passed.public_output(),
        expected_transport_bond_create_output(&statement_bytes, &built.context).unwrap()
    );
    assert_eq!(passed.unresolved_gates(), &TRANSPORT_STAKE_UNRESOLVED_GATES);
    let decoded = decode_transport_bond_create_input(&bytes).unwrap();
    assert_eq!(decoded.statement(), &built.statement);
    assert_eq!(decoded.carried_context(), &built.context);
}

#[test]
fn bond_create_transport_checks_origin_and_maturity() {
    // Reward origin 10079 blocks old at the consuming height: immature.
    let immature = create(&CreateSpec {
        reward_origin_height: CREATE_PARENT + 1 - 10_079,
        ..CreateSpec::default()
    });
    assert_eq!(
        evaluate_transport_bond_create(&immature.bytes(), &immature.context).err(),
        Some(TransportStakeError::ImmatureReward)
    );
    let mature = create(&CreateSpec {
        reward_origin_height: CREATE_PARENT + 1 - 10_080,
        ..CreateSpec::default()
    });
    assert!(evaluate_transport_bond_create(&mature.bytes(), &mature.context).is_ok());

    let mut wrong_root = create(&CreateSpec::default());
    wrong_root.context.origin_root[0] ^= 1;
    assert_eq!(
        evaluate_transport_bond_create(&wrong_root.bytes(), &wrong_root.context).err(),
        Some(TransportStakeError::OriginInclusion)
    );
}

#[test]
fn reimplemented_origin_tree_matches_the_original() {
    // The transport recomputes origin inclusion; its root must equal OriginFrontier's.
    let built = create(&CreateSpec::default());
    let records: Vec<OriginRecord> = built
        .witness
        .inputs
        .iter()
        .enumerate()
        .map(|(i, input)| {
            let (height, kind) = if i == 0 { (90, OriginKindClaim::Ordinary) } else { (100, OriginKindClaim::Reward) };
            OriginRecord::new(CHAIN, input.opening.commitment(), input.opening.encoding_version(), PROTOCOL, TAG, height, kind)
        })
        .collect();
    let mut frontier = OriginFrontier::new(CHAIN);
    let snapshot = frontier.append_batch(&records).unwrap();
    assert_eq!(snapshot.root(), built.context.origin_root);
    assert_eq!(snapshot.leaf_count(), built.context.origin_count);
    let (_, paths) = origin_tree(&records.iter().map(OriginRecord::commitment).collect::<Vec<_>>());
    for (i, record) in records.iter().enumerate() {
        record.check_inclusion(&snapshot, i as u64, &paths[i]).unwrap();
    }
}

#[test]
fn transports_refuse_context_mismatch_and_bad_framing() {
    let built = create(&CreateSpec::default());
    let bytes = built.bytes();
    let mut other = built.context.clone();
    other.parent_height += 1;
    assert_eq!(evaluate_transport_bond_create(&bytes, &other).err(), Some(TransportStakeError::ContextMismatch));
    assert_eq!(
        evaluate_transport_bond_create(&bytes[..bytes.len() - 1], &built.context).err(),
        Some(TransportStakeError::Encoding)
    );
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert_eq!(evaluate_transport_bond_create(&trailing, &built.context).err(), Some(TransportStakeError::Encoding));

    let exit = exit(EXIT_EPOCH, &BondSpec::default());
    let bytes = exit.bytes();
    let mut other = exit.context.clone();
    other.anchor[0] ^= 1;
    assert_eq!(evaluate_transport_bond_exit(&bytes, &other).err(), Some(TransportStakeError::ContextMismatch));
    assert_eq!(evaluate_transport_attestation(&bytes, &attest(&AttestSpec::default()).context).err(), Some(TransportStakeError::Encoding));

    let attest = attest(&AttestSpec::default());
    let bytes = attest.bytes();
    let mut other = attest.context.clone();
    other.eligible_weight = Amount::from_atomic(ELIGIBLE + 1);
    assert_eq!(evaluate_transport_attestation(&bytes, &other).err(), Some(TransportStakeError::ContextMismatch));
}

#[test]
fn bond_exit_transport_round_trip_and_epoch_from_parent_height() {
    let built = exit(EXIT_EPOCH, &BondSpec::default());
    let bytes = built.bytes();
    assert!(bytes.len() <= MAX_TRANSPORT_BOND_EXIT_INPUT_BYTES);
    let passed = evaluate_transport_bond_exit(&bytes, &built.context).unwrap();
    assert_eq!(
        passed.public_output(),
        expected_transport_bond_exit_output(&built.statement.canonical_bytes().unwrap(), &built.context).unwrap()
    );
    // Statement says epoch 59 but the parent height puts the consuming block in epoch 58.
    let mut early = exit(EXIT_EPOCH, &BondSpec::default());
    early.context.parent_height -= 1;
    assert_eq!(
        evaluate_transport_bond_exit(&early.bytes(), &early.context).err(),
        Some(TransportStakeError::Stake(StakeError::WrongEpoch))
    );
    let before = exit(EXIT_EPOCH - 1, &BondSpec::default());
    assert_eq!(
        evaluate_transport_bond_exit(&before.bytes(), &before.context).err(),
        Some(TransportStakeError::Stake(StakeError::ExitBeforeUnlock))
    );
}

#[test]
fn attestation_transport_round_trip_and_public_output() {
    let built = attest(&AttestSpec::default());
    let bytes = built.bytes();
    assert!(bytes.len() <= MAX_TRANSPORT_ATTESTATION_INPUT_BYTES);
    let passed = evaluate_transport_attestation(&bytes, &built.context).unwrap();
    let statement_bytes = built.statement.canonical_bytes().unwrap();
    assert_eq!(
        passed.public_output(),
        expected_transport_attestation_output(&statement_bytes, &built.context).unwrap()
    );
    // The three kinds never share a public output for equal bytes.
    assert_ne!(transport_stake_output_digest(passed.public_output()), [0; 64]);
    let early = attest(&AttestSpec { epoch: ACTIVATION - 1, ..AttestSpec::default() });
    assert_eq!(
        evaluate_transport_attestation(&early.bytes(), &early.context).err(),
        Some(TransportStakeError::Stake(StakeError::NotActive))
    );
}

/// On a chain with note version 3 a bond is created from version 3 notes and exits into one.
/// Neither version passes under the other's parameters, and the public output names the version.
#[test]
fn note_version_3_bond_creation_and_exit() {
    use TransportStakeError::{Encoding, Stake};
    let v3 = StakeParams::DEV.with_note_version(3);
    assert!(v3.is_valid() && !StakeParams::DEV.with_note_version(4).is_valid());
    let old = create(&CreateSpec::default());
    let old_exit = exit(EXIT_EPOCH, &BondSpec::default());

    // (Stake statement v3: a note version 3 chain creates open-ended bonds only.)
    let open = || BondSpec { unlock: OPEN_UNLOCK_EPOCH, ..BondSpec::default() };
    with_note_version_3(|| {
        let built = create(&CreateSpec { term: OPEN_TERM_EPOCHS, bond: open(), ..CreateSpec::default() });
        let bytes = built.bytes();
        // Two inputs, each opening 8 bytes longer: the framed 4-byte tag.
        assert_eq!(bytes.len(), old.bytes().len() + 16);
        assert!(bytes.len() <= MAX_TRANSPORT_BOND_CREATE_INPUT_BYTES);
        let passed = evaluate_transport_bond_create_with(&bytes, &built.context, &v3).unwrap();
        let statement = built.statement.canonical_bytes().unwrap();
        assert_eq!(passed.public_output(), expected_transport_bond_create_output_with(&statement, &built.context, &v3).unwrap());
        assert_ne!(passed.public_output(), expected_transport_bond_create_output(&statement, &built.context).unwrap());
        assert_eq!(evaluate_transport_bond_create(&bytes, &built.context).err(), Some(Stake(StakeError::UnsupportedEncoding)));
        // A version 3 opening cut to the version 2 length is not an opening.
        let short = &built.witness.inputs[0].opening.private_opening_bytes()[..410];
        assert!(NoteOpening::recover_recipient(
            short,
            &RecoveryContext { chain_id: CHAIN, creation_version: PROTOCOL, expected_commitment: built.witness.inputs[0].opening.commitment() },
            &built.capabilities[0],
            &nf(0x38),
        )
        .is_err());

        let built = exit(EXIT_EPOCH, &open());
        let bytes = built.bytes();
        assert!(bytes.len() <= MAX_TRANSPORT_BOND_EXIT_INPUT_BYTES);
        let passed = evaluate_transport_bond_exit_with(&bytes, &built.context, &v3).unwrap();
        let statement = built.statement.canonical_bytes().unwrap();
        assert_eq!(passed.public_output(), expected_transport_bond_exit_output_with(&statement, &built.context, &v3).unwrap());
        assert_ne!(passed.public_output(), expected_transport_bond_exit_output(&statement, &built.context).unwrap());
        // The output is a version 3 note: its envelope holds the 8 bytes of the tag field.
        assert_eq!(built.statement.output.envelope.ciphertext.len(), old_exit.statement.output.envelope.ciphertext.len() + 8);
        assert_eq!(evaluate_transport_bond_exit(&bytes, &built.context).err(), Some(Stake(StakeError::UnsupportedEncoding)));
    });

    // Version 2 notes on a version 3 chain, and a version no chain has.
    assert_eq!(evaluate_transport_bond_create_with(&old.bytes(), &old.context, &v3).err(), Some(Stake(StakeError::UnsupportedEncoding)));
    assert_eq!(evaluate_transport_bond_exit_with(&old_exit.bytes(), &old_exit.context, &v3).err(), Some(Stake(StakeError::UnsupportedEncoding)));
    assert_eq!(evaluate_transport_bond_create_with(&old.bytes(), &old.context, &StakeParams::DEV.with_note_version(4)).err(), Some(Encoding));
    assert!(evaluate_transport_bond_create(&old.bytes(), &old.context).is_ok() && evaluate_transport_bond_exit(&old_exit.bytes(), &old_exit.context).is_ok());
}
