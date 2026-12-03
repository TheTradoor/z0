//! Synthetic `n_in -> n_out` payment fixtures (1..=8 each) with real ML-DSA-87 / ML-KEM-1024 /
//! AES-256-GCM, depth-32 membership paths under one anchor and a real origin tree, in the PRIVATE
//! PROVER input format of `z0-relation`. The input note openings are encoded here (same
//! 410-byte RecipientV2 layout) so that the owner binding can be either `SHA3-512(pk)` (v1, decided
//! by `check_transport_payment`) or the d2 binding.
//!
//! [`Keys`] are generated once; [`build`] makes the v1 and the d2 variant of the same payment from
//! them (same owners, amounts, paths shape and randomness), so the kernel's verdict on
//! the v1 twin is the oracle for the d2 circuit (the kernel cannot decide v3 notes).
#![allow(dead_code)]

use payment_air::{
    checks::opening,
    mldsa::D2Key,
    payment::{InputFields, TransportFields, OutputFields, DEPTH},
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use sha3::{Digest, Sha3_512};
use z0_core::Amount;
use z0_crypto::seal_for_relation;
use z0_relation::{
    merkle_leaf, merkle_parent, output_encryption_context, TransportContext, MerklePath, NoteOpening, NoteParameters, NotePolicy,
    OriginFrontier, OriginKindClaim, OriginRecord, PaymentOutput, PaymentStatement, RecipientCapability, WalletKeys, NATIVE_ASSET_ID,
};

pub const CHAIN: [u8; 32] = [0x31; 32];
pub const TAG: [u8; 32] = [0x42; 32];
pub const PROTOCOL: u32 = 1;
pub const PARENT: u64 = 10_179;
pub const OTHER_ASSET: [u8; 32] = [0x77; 32];

fn framed(domain: &[u8], fields: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    for f in std::iter::once(domain).chain(fields.iter().copied()) {
        h.update((f.len() as u32).to_be_bytes());
        h.update(f);
    }
    h.finalize().into()
}

fn put(out: &mut Vec<u8>, f: &[u8]) {
    out.extend_from_slice(&(f.len() as u32).to_be_bytes());
    out.extend_from_slice(f);
}

/// RecipientV2 opening bytes.
#[allow(clippy::too_many_arguments)]
pub fn opening_bytes(amount: u64, asset: [u8; 32], owner: &[u8; 64], nf_binding: &[u8; 64], rk_binding: &[u8; 64], serial: [u8; 32], blinding: [u8; 32]) -> Vec<u8> {
    opening_bytes_v(2, [0; 4], amount, asset, owner, nf_binding, rk_binding, serial, blinding)
}

/// Opening bytes of note version `note`: 2 (`tag` unused), or 3 with its subaddress tag.
#[allow(clippy::too_many_arguments)]
pub fn opening_bytes_v(note: u16, tag: [u8; 4], amount: u64, asset: [u8; 32], owner: &[u8; 64], nf_binding: &[u8; 64], rk_binding: &[u8; 64], serial: [u8; 32], blinding: [u8; 32]) -> Vec<u8> {
    let mut b = vec![];
    put(&mut b, if note == 3 { b"z0.relation.note-opening.v3" } else { b"z0.relation.note-opening.v2" });
    put(&mut b, &note.to_be_bytes());
    put(&mut b, &CHAIN);
    put(&mut b, &PROTOCOL.to_be_bytes());
    put(&mut b, &asset);
    put(&mut b, &amount.to_be_bytes());
    put(&mut b, owner);
    put(&mut b, nf_binding);
    put(&mut b, rk_binding);
    put(&mut b, &serial);
    put(&mut b, &blinding);
    put(&mut b, &[0]);
    if note == 3 {
        put(&mut b, &tag);
    }
    assert_eq!(b.len(), opening::len(note));
    b
}

/// Re-encode fields (the layout of `encode_private_transport_input`).
pub fn encode(f: &TransportFields) -> Vec<u8> {
    let mut b = vec![];
    put(&mut b, b"z0.relation.prover-payment-input.v1");
    put(&mut b, &1u16.to_be_bytes());
    put(&mut b, &f.statement);
    let c = &f.context;
    put(&mut b, &c.chain_id);
    put(&mut b, &c.protocol_version.to_be_bytes());
    put(&mut b, &c.validation_tag);
    put(&mut b, &c.anchor);
    put(&mut b, &c.origin_count.to_be_bytes());
    put(&mut b, &c.origin_root);
    put(&mut b, &c.parent_height.to_be_bytes());
    put(&mut b, &(f.inputs.len() as u32).to_be_bytes());
    for i in &f.inputs {
        put(&mut b, &i.opening);
        put(&mut b, &i.secret);
        put(&mut b, &i.index.to_be_bytes());
        put(&mut b, &i.siblings.concat());
        put(&mut b, &i.pk);
        put(&mut b, &i.sig);
        put(&mut b, &i.record);
        put(&mut b, &i.origin_index.to_be_bytes());
        put(&mut b, &i.origin_siblings.concat());
    }
    put(&mut b, &(f.outputs.len() as u32).to_be_bytes());
    for o in &f.outputs {
        put(&mut b, &o.opening);
        put(&mut b, &o.ek);
        put(&mut b, &o.m);
    }
    b
}

fn origin_tree(records: &[OriginRecord], index: usize) -> (Vec<[u8; 64]>, [u8; 64], u64) {
    let version = 1u16.to_be_bytes();
    let parent = |level: usize, l: &[u8; 64], r: &[u8; 64]| framed(b"z0.relation.origin-node.v1", &[&version, &CHAIN, &(level as u16).to_be_bytes(), l, r]);
    let mut empty = vec![framed(b"z0.relation.origin-empty.v1", &[&version, &CHAIN])];
    for l in 0..DEPTH {
        let e = empty[l];
        empty.push(parent(l, &e, &e));
    }
    let mut layer: Vec<[u8; 64]> = records.iter().map(|r| r.commitment()).collect();
    let mut path = vec![];
    let mut cur = index;
    for l in 0..DEPTH {
        path.push(*layer.get(cur ^ 1).unwrap_or(&empty[l]));
        layer = layer.chunks(2).map(|c| parent(l, &c[0], c.get(1).unwrap_or(&empty[l]))).collect();
        cur >>= 1;
    }
    let mut frontier = OriginFrontier::new(CHAIN);
    let mut snap = frontier.snapshot();
    for chunk in records.chunks(4) {
        snap = frontier.append_batch(chunk).unwrap();
    }
    assert_eq!(snap.root(), layer[0], "independent origin path agrees with OriginFrontier");
    (path, snap.root(), snap.leaf_count())
}

/// Long-lived keys of one payment: owners (one per input) and recipients (one per output).
pub struct Keys {
    pub owners: Vec<WalletKeys>,
    pub recipients: Vec<WalletKeys>,
}

impl Keys {
    pub fn generate(n_in: usize, n_out: usize) -> Self {
        Self {
            owners: (0..n_in).map(|_| WalletKeys::generate().unwrap()).collect(),
            recipients: (0..n_out).map(|_| WalletKeys::generate().unwrap()).collect(),
        }
    }
}

/// Options of a fixture.
#[derive(Clone, Copy, Debug)]
pub struct Opts {
    /// input 0's origin is a block reward of age exactly the maturity (10,080 blocks at PARENT)
    pub reward: bool,
    pub fee: u64,
    /// odd inputs and odd outputs carry `OTHER_ASSET` (needs >= 2 inputs and >= 2 outputs)
    pub multi_asset: bool,
    /// added to output 0 amount after balancing (nonzero: conservation fails, all else valid)
    pub skew: u64,
}

pub struct Fixture {
    pub fields: TransportFields,
    pub owner_pk: Vec<u8>,
}

/// A valid `keys.owners.len() -> keys.recipients.len()` payment. `d2` = the input notes bind the
/// d2 owner binding (v3 notes; only the d2 circuit accepts them).
pub fn build(keys: &Keys, seed: u64, d2: bool, o: Opts) -> Fixture {
    build_m(keys, seed, d2, o, 10_080, PARENT)
}

/// [`build`] for a suite whose reward maturity is `maturity` blocks, at parent height `parent`
/// (the reward origin of `o.reward` is then exactly `maturity` blocks old).
#[allow(dead_code)]
pub fn build_m(keys: &Keys, seed: u64, d2: bool, o: Opts, maturity: u64, parent: u64) -> Fixture {
    build_v(keys, seed, d2, o, maturity, parent, 2)
}

/// An output note of the fixture: on version 3, output 0 goes to a subaddress.
fn output_note(nv: u16, j: usize, p: NoteParameters, capability: &RecipientCapability, blinding: [u8; 32]) -> NoteOpening {
    if nv == 3 && j == 0 {
        NoteOpening::new_recipient_tagged(p, capability, blinding, [1, 2, 3, 4]).unwrap()
    } else {
        NoteOpening::new_recipient(p, capability, blinding).unwrap()
    }
}

/// [`build_m`] with notes of version `nv` (2 or 3). Version 2 is the fixture of [`build_m`],
/// byte for byte. Version 3: 418-byte openings (input 0 and output 0 carry a subaddress tag, the
/// others the zero tag), origin records of note version 3, and a statement with the attachment
/// field (empty).
#[allow(dead_code)]
pub fn build_v(keys: &Keys, seed: u64, d2: bool, o: Opts, maturity: u64, parent: u64, nv: u16) -> Fixture {
    assert!(nv == 2 || nv == 3);
    let commitment_domain: &[u8] = if nv == 3 { b"z0.relation.note-commitment.v3" } else { b"z0.relation.note-commitment.v2" };
    let mut rng = StdRng::seed_from_u64(seed);
    let (n_in, n_out) = (keys.owners.len(), keys.recipients.len());
    assert!(!o.multi_asset || (n_in >= 2 && n_out >= 2));
    let asset_in = |u: usize| if o.multi_asset && u % 2 == 1 { OTHER_ASSET } else { NATIVE_ASSET_ID };
    let asset_out = |j: usize| if o.multi_asset && j % 2 == 1 { OTHER_ASSET } else { NATIVE_ASSET_ID };

    // ---- input notes ----
    let mut ops = vec![];
    let mut commits = vec![];
    let mut amounts_in = vec![];
    let mut pks = vec![];
    let mut secrets = vec![];
    for (u, owner) in keys.owners.iter().enumerate() {
        let pk = owner.authorization_key().public_key();
        let secret = owner.nullifier_secret().export_backup();
        let owner_binding: [u8; 64] = if d2 { D2Key::from_pk(&pk).binding() } else { Sha3_512::digest(&pk).into() };
        let nf_binding = framed(b"z0.relation.nullifier-secret-binding.v2", &[&CHAIN, secret.as_ref()]);
        let rk_binding = [0x5a; 64]; // the input note's recipient binding is not checked when spending
        let amount = 1_000 + rng.random_range(0..1000u64);
        let op = opening_bytes_v(nv, if u == 0 { [0xa1, 0xb2, 0xc3, 0xd4] } else { [0; 4] }, amount, asset_in(u), &owner_binding, &nf_binding, &rk_binding, [1 + u as u8; 32], rng.random());
        commits.push(framed(commitment_domain, &[&op]));
        ops.push(op);
        amounts_in.push(amount);
        pks.push(pk);
        secrets.push(secret);
    }
    // ---- membership: the inputs are leaves base..base+n_in of one depth-32 tree ----
    let base = (rng.random::<u32>() as u64) & !7;
    let mut leaves: Vec<[u8; 64]> = (0..8)
        .map(|_| {
            let mut a = [0u8; 64];
            rng.fill(&mut a[..]);
            a
        })
        .collect();
    for u in 0..n_in {
        leaves[u] = merkle_leaf(&CHAIN, &commits[u]);
    }
    let upper: Vec<[u8; 64]> = (3..DEPTH)
        .map(|_| {
            let mut a = [0u8; 64];
            rng.fill(&mut a[..]);
            a
        })
        .collect();
    let mut layers = vec![leaves.clone()];
    for l in 0..3 {
        let next: Vec<[u8; 64]> = layers[l].chunks(2).map(|c| merkle_parent(&CHAIN, &c[0], &c[1])).collect();
        layers.push(next);
    }
    let paths: Vec<(u64, Vec<[u8; 64]>)> = (0..n_in)
        .map(|u| {
            let mut sibs = vec![];
            for l in 0..3 {
                sibs.push(layers[l][(u >> l) ^ 1]);
            }
            sibs.extend(upper.iter().copied());
            (base + u as u64, sibs)
        })
        .collect();
    let anchor = MerklePath::new(paths[0].0, paths[0].1.clone()).unwrap().root(&CHAIN, &commits[0]);
    for u in 0..n_in {
        assert_eq!(MerklePath::new(paths[u].0, paths[u].1.clone()).unwrap().root(&CHAIN, &commits[u]), anchor);
    }
    // ---- origin tree: a filler record, then the inputs' records, then another filler ----
    let mut records: Vec<OriginRecord> = vec![OriginRecord::new(CHAIN, [9; 64], 2, 1, [0x53; 32], 7, OriginKindClaim::Ordinary)];
    for u in 0..n_in {
        let (h, kind) = if o.reward && u == 0 { (parent + 1 - maturity, OriginKindClaim::Reward) } else { (parent - 100 - u as u64, OriginKindClaim::Ordinary) };
        records.push(OriginRecord::new(CHAIN, commits[u], nv, PROTOCOL, [0x53; 32], h, kind));
    }
    records.push(OriginRecord::new(CHAIN, [8; 64], 2, 1, [0x53; 32], 9, OriginKindClaim::Ordinary));
    let opaths: Vec<_> = (0..n_in).map(|u| origin_tree(&records, 1 + u)).collect();
    let (origin_root, origin_count) = (opaths[0].1, opaths[0].2);

    // ---- outputs: per asset, split the asset's input total (native: minus the fee) ----
    let mut totals = std::collections::BTreeMap::new();
    for u in 0..n_in {
        *totals.entry(asset_in(u)).or_insert(0u64) += amounts_in[u];
    }
    *totals.get_mut(&NATIVE_ASSET_ID).expect("a native input") -= o.fee;
    let mut amounts_out = vec![0u64; n_out];
    for (&asset, &total) in &totals {
        let js: Vec<usize> = (0..n_out).filter(|&j| asset_out(j) == asset).collect();
        assert!(!js.is_empty(), "every input asset has an output");
        let mut left = total;
        for (k, &j) in js.iter().enumerate() {
            let a = if k + 1 == js.len() { left } else { rng.random_range(0..=left / 2) };
            amounts_out[j] = a;
            left -= a;
        }
    }
    amounts_out[0] += o.skew;
    let mut outputs = vec![];
    let mut outs = vec![];
    for (j, recipient) in keys.recipients.iter().enumerate() {
        // the output's owner binding is not checked when paying: any 64 bytes on version 3
        let capability = if nv == 3 {
            RecipientCapability::new_v3(CHAIN, [0x6b; 64], &recipient.recipient_key().public_key(), recipient.nullifier_secret()).unwrap()
        } else {
            recipient.recipient_capability(CHAIN).unwrap()
        };
        let note = output_note(
            nv,
            j,
            NoteParameters { chain_id: CHAIN, creation_version: PROTOCOL, asset_id: asset_out(j), amount: Amount::from_atomic(amounts_out[j]), serial: [0x40 + j as u8; 32], policy: NotePolicy::Payment },
            &capability,
            rng.random(),
        );
        let commitment = note.commitment();
        let ctx = output_encryption_context(CHAIN, PROTOCOL, TAG, j as u32, &commitment).unwrap();
        let ek = recipient.recipient_key().public_key();
        let (envelope, enc) = seal_for_relation(&ek, &ctx, &note.private_opening_bytes()).unwrap();
        outputs.push(PaymentOutput { commitment, envelope });
        outs.push(OutputFields { opening: note.private_opening_bytes().to_vec(), ek, m: *enc.private_prover_randomness() });
    }
    let nullifiers: Vec<[u8; 64]> =
        (0..n_in).map(|u| framed(b"z0.relation.note-nullifier.v2", &[&CHAIN, secrets[u].as_ref(), &commits[u]])).collect();
    let statement = PaymentStatement {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        anchor,
        input_nullifiers: nullifiers,
        outputs,
        native_fee: Amount::from_atomic(o.fee),
        attachment: (nv == 3).then(Vec::new),
    };
    let message = statement.authorization_message().unwrap();
    let auth = statement.authorization_context().unwrap();
    let context = TransportContext { chain_id: CHAIN, protocol_version: PROTOCOL, validation_tag: TAG, anchor, origin_count, origin_root, parent_height: parent };
    let inputs = (0..n_in)
        .map(|u| InputFields {
            opening: ops[u].clone(),
            secret: secrets[u].to_vec(),
            index: paths[u].0,
            siblings: paths[u].1.clone(),
            pk: pks[u].clone(),
            sig: keys.owners[u].authorization_key().sign(&auth, &message).unwrap(),
            record: records[1 + u].private_record().to_vec(),
            origin_index: 1 + u as u64,
            origin_siblings: opaths[u].0.clone(),
        })
        .collect();
    let fields = TransportFields { statement: statement.canonical_bytes().unwrap(), context, inputs, outputs: outs };
    Fixture { fields, owner_pk: pks[0].clone() }
}

/// A valid 1 -> 2 payment (the M7 fixture).
pub fn make(seed: u64, d2: bool, reward: bool, fee: u64) -> Fixture {
    build(&Keys::generate(1, 2), seed, d2, Opts { reward, fee, multi_asset: false, skew: 0 })
}
