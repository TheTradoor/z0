//! The restated layouts and formulas of `stake_air::layout` against z0-stake itself.

mod common;

use common::*;
use stake_air::{
    attest::{encode_attestation_input, parse_attestation_input},
    layout::bond,
};
use z0_relation::MerklePath;
use z0_stake::{
    checkpoint_duty_id, encode_private_transport_attestation, evaluate_transport_attestation, AttestationWitness, BondNote, BondParameters,
    StakeSecret, BOND_OPENING_BYTES, DENOMINATIONS,
};
use zeroize::Zeroizing;

fn native_bond(k: &[u8; 32]) -> BondNote {
    BondNote::new(
        BondParameters {
            chain_id: CHAIN,
            creation_version: PROTOCOL,
            denomination: DENOMINATIONS[0],
            activation_epoch: ACTIVATION,
            unlock_epoch: standard_unlock(),
            serial: [0x40; 32],
        },
        &auth(0x10).public_key(),
        &auth(0x11).public_key(),
        &nf(0x12),
        &StakeSecret::from_backup(Zeroizing::new(*k)).unwrap(),
        [0x41; 32],
    )
    .unwrap()
}

#[test]
fn bond_opening_layout_matches_bond_note() {
    assert_eq!(bond::LEN, BOND_OPENING_BYTES);
    let k = k_bytes(0x13);
    let native = native_bond(&k);
    let ours = BondBytes::standard(&k, 0x40);
    assert_eq!(native.private_opening_bytes().as_slice(), ours.bytes().as_slice());
    assert_eq!(native.commitment(), ours.commitment());
    let secret = StakeSecret::from_backup(Zeroizing::new(k)).unwrap();
    let duty = checkpoint_duty_id();
    assert_eq!(secret.vote_nullifier(&CHAIN, 30, &duty), vote_nullifier(&k, 30));
    assert_eq!(secret.equivocation_tag(&CHAIN, 30, &duty, &[0xC0; 64]), equivocation_tag(&k, 30, &[0xC0; 64]));
    assert_eq!(BondNote::from_private_bytes(&ours.bytes()).unwrap().commitment(), native.commitment());
}

#[test]
fn attestation_transport_matches_stake_dev_encoder() {
    let a = attest(&AttestSpec::default());
    let k = a.f.k;
    let witness = AttestationWitness {
        ended: a.f.ended.as_ref().map(|e| z0_stake::EndedWitness {
            low: e.low,
            high: e.high,
            path: MerklePath::new(e.index, e.siblings.clone()).unwrap(),
        }),
        bond: native_bond(&k),
        stake_secret: StakeSecret::from_backup(Zeroizing::new(k)).unwrap(),
        membership: MerklePath::new(a.f.index, a.f.siblings.clone()).unwrap(),
        voting_public_key: a.f.pk.clone(),
        authorization: a.f.sig.clone(),
    };
    let theirs = encode_private_transport_attestation(&a.st, &a.ctx, &witness).unwrap();
    assert_eq!(theirs.as_slice(), a.bytes().as_slice());
    let back = parse_attestation_input(&theirs).unwrap();
    assert_eq!(encode_attestation_input(&back), a.bytes());
    evaluate_transport_attestation(&a.bytes(), &a.ctx).expect("the fixture is a valid attestation");
}
