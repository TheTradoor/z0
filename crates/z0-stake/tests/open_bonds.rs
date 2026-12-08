//! Stake statement v3 (open-ended bonds): creation with term 0, the attestation's ended-set
//! non-membership, and the unbond request (owner-signed, proven for its epoch).

mod common;

use std::collections::BTreeSet;

use common::*;
use z0_relation::Digest64;
use z0_stake::*;

fn v3() -> StakeParams {
    StakeParams::DEV.with_note_version(3)
}

fn open_spec() -> BondSpec {
    BondSpec { unlock: OPEN_UNLOCK_EPOCH, ..BondSpec::default() }
}

fn tag(b: u8) -> Digest64 {
    let mut t = [b; 64];
    t[63] = 0x5c;
    t
}

/// A v3 attestation of an open bond under the ended set `set` (the bond's own tag must not be in it).
fn attest_v3(set: &EndedSet) -> Attest {
    let mut a = attest(&AttestSpec { bond: open_spec(), ..AttestSpec::default() });
    let end = a.witness.bond.exit_tag(&a.witness.stake_secret).unwrap();
    a.statement.ended_root = Some(set.root(&CHAIN));
    a.witness.ended = Some(set.witness(&CHAIN, &end).expect("not ended"));
    a.sign();
    a
}

#[test]
fn v3_attestation_proves_its_bond_is_not_ended() {
    let set = EndedSet::from_tags([tag(0x10), tag(0x90), tag(0xf0)].iter());
    let a = attest_v3(&set);
    assert!(a.statement.is_v3());
    a.check().expect("valid v3 attestation");
    // The statement round-trips with its root; v2 and v3 encodings differ.
    let bytes = a.statement.canonical_bytes().unwrap();
    assert_eq!(AttestationStatement::from_bytes(&bytes).unwrap(), a.statement);
    let mut v2 = a.statement.clone();
    v2.ended_root = None;
    assert_ne!(v2.canonical_bytes().unwrap()[..40], bytes[..40]);
    // The transport carries the witness; the transport check passes.
    let input = decode_transport_attestation_input(&a.bytes()).unwrap();
    check_transport_attestation(&input, &a.context).expect("transport");

    // An open bond without a root (statement v2) or without a witness: refused.
    let mut no_root = attest_v3(&set);
    no_root.statement.ended_root = None;
    no_root.sign();
    assert_eq!(no_root.check().unwrap_err(), StakeError::EndedProofMissing);
    let mut no_witness = attest_v3(&set);
    no_witness.witness.ended = None;
    assert_eq!(no_witness.check().unwrap_err(), StakeError::EndedProofMissing);

    // The bond's tag joins the set: no witness exists; a neighbour's witness does not cover it.
    let end = a.witness.bond.exit_tag(&a.witness.stake_secret).unwrap();
    let mut ended = set.clone();
    ended.insert(end);
    assert!(ended.witness(&CHAIN, &end).is_none());
    let mut forged = attest_v3(&set);
    forged.statement.ended_root = Some(ended.root(&CHAIN));
    let below = ended.witness(&CHAIN, &tag(0x01)).unwrap();
    forged.witness.ended = Some(below);
    forged.sign();
    assert!(matches!(forged.check().unwrap_err(), StakeError::BondEnded | StakeError::EndedSetWitness));
    // The witness of the old set under the new root.
    let mut stale = attest_v3(&set);
    stale.statement.ended_root = Some(ended.root(&CHAIN));
    stale.sign();
    assert_eq!(stale.check().unwrap_err(), StakeError::EndedSetWitness);
    // A witness for another chain's tree.
    let mut other_chain = attest_v3(&set);
    let w = other_chain.witness.ended.take().unwrap();
    other_chain.witness.ended = Some(EndedWitness { low: w.low, high: w.high, path: w.path });
    other_chain.statement.ended_root = Some(set.root(&[0x5b; 32]));
    other_chain.sign();
    assert_eq!(other_chain.check().unwrap_err(), StakeError::EndedSetWitness);
    // v3 menu: 100 Z0 bonds attest.
    let mut small = attest(&AttestSpec { bond: BondSpec { denomination: DENOMINATIONS_V3[0], ..open_spec() }, ..AttestSpec::default() });
    let end = small.witness.bond.exit_tag(&small.witness.stake_secret).unwrap();
    small.statement.ended_root = Some(set.root(&CHAIN));
    small.witness.ended = set.witness(&CHAIN, &end);
    small.sign();
    small.check().expect("100 Z0 bond attests under v3");
}

struct Unbond {
    statement: UnbondStatement,
    witness: UnbondWitness,
}

fn unbond(spec: &BondSpec, request_epoch: u64) -> Unbond {
    let b = bond(spec);
    let other = bond(&BondSpec { seed: 0x41, secret: 0x42, ..BondSpec::default() });
    let (anchor, mut paths) = membership_tree(&[other.commitment(), b.commitment()]);
    let secret = stake_secret(spec.secret);
    let statement = UnbondStatement {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        anchor,
        end_tag: b.exit_tag(&secret).unwrap(),
        denomination: b.denomination(),
        request_epoch,
        leave_epoch: unbond_leave_epoch(request_epoch, b.activation_epoch()),
    };
    let mut u = Unbond {
        statement,
        witness: UnbondWitness { bond: b, stake_secret: secret, membership: paths.remove(1), owner_public_key: auth(0x10).public_key(), authorization: vec![] },
    };
    u.sign(0x10);
    u
}

impl Unbond {
    fn sign(&mut self, seed: u8) {
        let key = auth(seed);
        self.witness.owner_public_key = key.public_key();
        self.witness.authorization = key.sign(&self.statement.authorization_context().unwrap(), &self.statement.authorization_message().unwrap()).unwrap();
    }
    fn check_with(&self, ended: &BTreeSet<Digest64>, slashed: &BTreeSet<Digest64>) -> Result<(), StakeError> {
        let anchors = BTreeSet::from([self.statement.anchor]);
        check_unbond(
            &self.statement,
            &self.witness,
            &UnbondContext {
                chain_id: CHAIN,
                protocol_version: PROTOCOL,
                validation_tag: TAG,
                request_epoch: self.statement.request_epoch,
                accepted_anchors: &anchors,
                ended_tags: ended,
                slashed_exit_tags: slashed,
                params: v3(),
            },
        )
    }
    fn check(&self) -> Result<(), StakeError> {
        self.check_with(&BTreeSet::new(), &BTreeSet::new())
    }
}

#[test]
fn unbond_request_is_owner_signed_and_epoch_bound() {
    let none = BTreeSet::new();
    let u = unbond(&open_spec(), 40);
    assert_eq!((u.statement.request_epoch, u.statement.leave_epoch), (40, 41));
    u.check().expect("valid request");
    let bytes = u.statement.canonical_bytes().unwrap();
    assert_eq!(UnbondStatement::from_bytes(&bytes).unwrap(), u.statement);

    // The hot voting key cannot unstake; nor can any other key.
    let mut voter = unbond(&open_spec(), 40);
    voter.sign(0x11);
    assert_eq!(voter.check().unwrap_err(), StakeError::OwnerKeyMismatch);
    // A fixed-term bond has no request.
    assert_eq!(unbond(&BondSpec::default(), 40).check().unwrap_err(), StakeError::NotOpenBond);
    // Requested once; a slashed bond cannot request.
    let tag = u.statement.end_tag;
    assert_eq!(u.check_with(&BTreeSet::from([tag]), &none).unwrap_err(), StakeError::BondEnded);
    assert_eq!(u.check_with(&none, &BTreeSet::from([tag])).unwrap_err(), StakeError::Slashed);
    // Leave epoch: E + 1 ..= E + 1 + activation delay, and never before the bond's activation.
    for leave in [40, 44] {
        let mut bad = unbond(&open_spec(), 40);
        bad.statement.leave_epoch = leave;
        bad.sign(0x10);
        assert_eq!(bad.check().unwrap_err(), StakeError::WrongEpoch, "leave {leave}");
    }
    // A request before activation (bond active from 22, requested in 20): leaves at 22.
    let early = unbond(&open_spec(), 20);
    assert_eq!(early.statement.leave_epoch, ACTIVATION);
    early.check().expect("a request before activation");
    let mut too_soon = unbond(&open_spec(), 20);
    too_soon.statement.leave_epoch = 21;
    too_soon.sign(0x10);
    assert_eq!(too_soon.check().unwrap_err(), StakeError::WrongEpoch, "activation after the leave epoch");
    // The claimed denomination is the bond's.
    let mut denom = unbond(&open_spec(), 40);
    denom.statement.denomination = DENOMINATIONS_V3[2];
    denom.sign(0x10);
    assert_eq!(denom.check().unwrap_err(), StakeError::WrongDenomination);
    // Another chain's statement.
    let mut chain = unbond(&open_spec(), 40);
    chain.statement.chain_id[0] ^= 1;
    chain.sign(0x10);
    assert_eq!(chain.check().unwrap_err(), StakeError::ChainMismatch);
}

#[test]
fn unbond_transport_needs_open_bonds() {
    let u = unbond(&open_spec(), 40);
    let ctx = TransportUnbondContext { chain_id: CHAIN, protocol_version: PROTOCOL, validation_tag: TAG, anchor: u.statement.anchor, parent_height: 40 * EPOCH_BLOCKS - 1 };
    let bytes = encode_private_transport_unbond(&u.statement, &ctx, &u.witness).unwrap();
    let input = decode_transport_unbond_input(&bytes).unwrap();
    check_transport_unbond(&input, &ctx, &v3()).expect("v3 chain");
    assert!(matches!(check_transport_unbond(&input, &ctx, &StakeParams::DEV), Err(TransportStakeError::Stake(StakeError::NotOpenBond))));
    // The request epoch is the epoch of the next block.
    let late = TransportUnbondContext { parent_height: 40 * EPOCH_BLOCKS, ..ctx.clone() };
    assert!(check_transport_unbond(&input, &late, &v3()).is_err());
    assert!(evaluate_transport_unbond(&bytes, &ctx, &v3()).is_ok());
}

#[test]
fn creations_follow_the_chain_kind() {
    with_note_version_3(|| {
        let open = create(&CreateSpec { term: OPEN_TERM_EPOCHS, bond: open_spec(), ..CreateSpec::default() });
        assert!(open.statement.is_open());
        assert_eq!(open.statement.unlock_epoch(&v3()).unwrap(), OPEN_UNLOCK_EPOCH);
        evaluate_transport_bond_create_with(&open.bytes(), &open.context, &v3()).expect("open creation on a v3 chain");
        let fixed = create(&CreateSpec::default());
        assert!(matches!(
            evaluate_transport_bond_create_with(&fixed.bytes(), &fixed.context, &v3()),
            Err(TransportStakeError::Stake(StakeError::TermNotInMenu))
        ));
    });
    let open = create(&CreateSpec { term: OPEN_TERM_EPOCHS, bond: open_spec(), ..CreateSpec::default() });
    assert!(matches!(
        evaluate_transport_bond_create_with(&open.bytes(), &open.context, &StakeParams::DEV),
        Err(TransportStakeError::Stake(StakeError::TermNotInMenu))
    ));
}

fn other_binding(pk: &[u8]) -> Digest64 {
    framed_hash(b"z0.test.owner-key-binding", &[pk])
}

#[test]
fn creation_takes_the_owner_binding_of_the_payment_suite() {
    let spec = CreateSpec { term: OPEN_TERM_EPOCHS, bond: open_spec(), ..CreateSpec::default() };
    let open = with_owner_binding(other_binding, || create(&spec));
    let input = decode_transport_bond_create_input(&open.bytes()).unwrap();
    let bound = |pk: &[u8]| -> Result<Digest64, StakeError> { Ok(other_binding(pk)) };
    assert!(matches!(
        check_transport_bond_create_with(&input, &open.context, &v3()),
        Err(TransportStakeError::Stake(StakeError::OwnerKeyMismatch))
    ));
    check_transport_bond_create_bound(&input, &open.context, &v3(), &bound).expect("inputs with the suite binding");

    // The binding still has to be that of the key that signs.
    let mut wrong = with_owner_binding(other_binding, || create(&spec));
    wrong.witness.inputs[1].owner_public_key = auth(0x7f).public_key();
    let input = decode_transport_bond_create_input(&wrong.bytes()).unwrap();
    assert!(matches!(
        check_transport_bond_create_bound(&input, &wrong.context, &v3(), &bound),
        Err(TransportStakeError::Stake(StakeError::OwnerKeyMismatch))
    ));
    let plain = with_note_version_3(|| create(&spec));
    let input = decode_transport_bond_create_input(&plain.bytes()).unwrap();
    assert!(matches!(
        check_transport_bond_create_bound(&input, &plain.context, &v3(), &bound),
        Err(TransportStakeError::Stake(StakeError::OwnerKeyMismatch))
    ));
}
