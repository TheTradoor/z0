//! The unbond request of an open-ended bond (stake statement v3) as ONE proof, differential
//! against `evaluate_transport_unbond` (z0-stake). Note version 3 only (`STAKE_NOTE=3`): a chain
//! with fixed-term bonds has no unbond request, which the first test checks under note version 2.

mod common;

use common::*;
use stake_air::{
    field::Fe,
    layout::{self, hash_fields},
    prove::{decode_proof, encode_proof, Keys},
    unbond::{build_unbond_with, encode_unbond_input, parse_unbond_input, UnbondFields, UnbondVerifier},
};
use z0_relation::MerklePath;
use z0_stake::{
    encode_private_transport_unbond, evaluate_transport_unbond, unbond_leave_epoch, BondNote, StakeSecret, TransportUnbondContext, UnbondStatement, UnbondWitness,
    DENOMINATIONS, OPEN_UNLOCK_EPOCH,
};
use zeroize::Zeroizing;

const REQUEST_EPOCH: u64 = 40;
const INDEX: u64 = 0x0246_8ace;

#[derive(Clone)]
struct Unbond {
    st: UnbondStatement,
    f: UnbondFields,
    ctx: TransportUnbondContext,
    signer: u8,
}

impl Unbond {
    fn resign(&mut self) {
        self.f.statement = self.st.canonical_bytes().unwrap();
        let key = auth(self.signer);
        self.f.pk = key.public_key();
        self.f.sig = key.sign(&self.st.authorization_context().unwrap(), &self.st.authorization_message().unwrap()).unwrap();
    }
    fn bytes(&self) -> Vec<u8> {
        encode_unbond_input(&self.f)
    }
}

fn open_bond(k: &[u8; 32]) -> BondBytes {
    let mut b = BondBytes::standard(k, 0x40);
    b.unlock = OPEN_UNLOCK_EPOCH;
    b
}

/// A request of bond `b` (stake secret `k`) proven for `epoch`, signed by the owner `auth(0x10)`.
fn make(epoch: u64, b: &BondBytes, k: [u8; 32]) -> Unbond {
    let (anchor, sibs) = tree32(&CHAIN, &b.commitment(), INDEX, 0x55);
    let st = UnbondStatement {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        anchor,
        end_tag: hash_fields(layout::EXIT_TAG_DOMAIN, &[&CHAIN, &k]),
        denomination: b.denomination,
        request_epoch: epoch,
        leave_epoch: unbond_leave_epoch(epoch, b.activation),
    };
    let ctx = TransportUnbondContext { chain_id: CHAIN, protocol_version: PROTOCOL, validation_tag: TAG, anchor, parent_height: epoch * stake_params().epoch_blocks - 1 };
    let f = UnbondFields { statement: vec![], context: ctx.clone(), bond: b.bytes(), k, index: INDEX, siblings: sibs, pk: vec![], sig: vec![] };
    let mut u = Unbond { st, f, ctx, signer: 0x10 };
    u.resign();
    u
}

fn standard() -> Unbond {
    let k = k_bytes(0x13);
    make(REQUEST_EPOCH, &open_bond(&k), k)
}

fn edit(base: &Unbond, f: impl FnOnce(&mut Unbond)) -> Unbond {
    let mut u = base.clone();
    f(&mut u);
    u
}

fn set_ctx(u: &mut Unbond, f: impl Fn(&mut TransportUnbondContext)) {
    f(&mut u.ctx);
    f(&mut u.f.context);
}

struct Harness {
    keys: Keys,
    v: UnbondVerifier,
    agree: usize,
    accepted: usize,
}

impl Harness {
    fn new() -> Self {
        let u = standard();
        let setup = build_unbond_with(&u.f, &u.ctx, &stake_params()).expect("setup build");
        let t = std::time::Instant::now();
        let keys = Keys::new(&setup.airs);
        eprintln!("keygen {:.1} s, {} AIRs, {} main cells", t.elapsed().as_secs_f64(), setup.airs.len(), setup.cells());
        let inner = keys.shape_verifier(stake_air::engine(20), &setup.program, setup.airs.len() - setup.n_program_airs);
        Self { keys, v: UnbondVerifier { inner, ids: setup.ids.clone(), params: stake_params() }, agree: 0, accepted: 0 }
    }

    fn circuit(&self, bytes: &[u8], ctx: &TransportUnbondContext) -> (Result<(), String>, Option<Vec<u8>>) {
        let Some(f) = parse_unbond_input(bytes) else { return (Err("parse".into()), None) };
        let built = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build_unbond_with(&f, ctx, &stake_params()))) {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => return (Err(e), None),
            Err(_) => return (Err("witness generation panicked".into()), None),
        };
        let t = std::time::Instant::now();
        let proof = match self.keys.prove(built.traces) {
            Ok(p) => p,
            Err(e) => return (Err(e), None),
        };
        let pt = t.elapsed().as_secs_f64();
        let bytes = encode_proof(&proof);
        let r = self.v.verify(&proof, &f.statement, ctx).map_err(|e| format!("{e:?}"));
        eprintln!("  prove {pt:.2} s, proof {} bytes", bytes.len());
        (r, Some(bytes))
    }

    fn case(&mut self, label: &str, u: &Unbond) -> Option<Vec<u8>> {
        let bytes = u.bytes();
        let oracle = evaluate_transport_unbond(&bytes, &u.ctx, &stake_params());
        let (circuit, proof) = self.circuit(&bytes, &u.ctx);
        eprintln!("CASE {label}: oracle {:?} | circuit {:?}", oracle.as_ref().map(|_| "accept"), circuit.as_ref().map(|_| "accept"));
        assert_eq!(oracle.is_ok(), circuit.is_ok(), "{label}: oracle and circuit disagree");
        self.agree += 1;
        self.accepted += oracle.is_ok() as usize;
        proof
    }
}

#[test]
fn unbond_transport_matches_the_native_encoder() {
    let u = standard();
    if !open_bonds() {
        // A fixed-term chain: no unbond request, in either relation.
        assert!(evaluate_transport_unbond(&u.bytes(), &u.ctx, &stake_params()).is_err());
        assert!(build_unbond_with(&u.f, &u.ctx, &stake_params()).is_err());
        return;
    }
    let k = u.f.k;
    let w = UnbondWitness {
        bond: BondNote::from_private_bytes(&u.f.bond).unwrap(),
        stake_secret: StakeSecret::from_backup(Zeroizing::new(k)).unwrap(),
        membership: MerklePath::new(u.f.index, u.f.siblings.clone()).unwrap(),
        owner_public_key: u.f.pk.clone(),
        authorization: u.f.sig.clone(),
    };
    let theirs = encode_private_transport_unbond(&u.st, &u.ctx, &w).unwrap();
    assert_eq!(theirs.as_slice(), u.bytes().as_slice());
    evaluate_transport_unbond(&u.bytes(), &u.ctx, &stake_params()).expect("valid unbond fixture");
    assert!(evaluate_transport_unbond(&u.bytes(), &u.ctx, &other_note_params()).is_err(), "no request on a fixed-term chain");
}

#[test]
fn setup_airs_have_the_preprocessed_traces_of_an_unbond() {
    if !open_bonds() {
        return;
    }
    let u = standard();
    let built = build_unbond_with(&u.f, &u.ctx, &stake_params()).expect("build");
    let setup = stake_air::unbond::setup_airs();
    assert_eq!(setup.len(), built.airs.len());
    assert!(preprocessed(&setup) == preprocessed(&built.airs));
}

#[test]
fn unbond_differential() {
    if !open_bonds() {
        eprintln!("unbond_differential: STAKE_NOTE=3 only (stake statement v3)");
        return;
    }
    let mut h = Harness::new();
    let base = standard();
    let ok = h.case("valid request in epoch 40 (leaves at 41)", &base).expect("valid proof");
    let k = base.f.k;
    h.case("valid request before activation (epoch 20, leaves at 22)", &make(20, &open_bond(&k), k));
    let mut b10 = open_bond(&k);
    b10.denomination = DENOMINATIONS[1];
    h.case("valid 10k bond", &make(REQUEST_EPOCH, &b10, k));

    // Verifier-only refusals on the valid proof.
    let proof = decode_proof(&ok).unwrap();
    let mut p2 = 0;
    fn refuse<E: std::fmt::Debug>(label: &str, r: Result<(), E>) {
        eprintln!("CASE {label}: oracle n/a | verifier {:?}", r.as_ref().map(|_| "accept"));
        assert!(r.is_err(), "{label} must be refused");
    }
    let other = make(41, &open_bond(&k), k);
    refuse("other statement (epoch 41)", h.v.verify(&proof, &other.f.statement, &other.ctx));
    for (label, ch) in [
        ("context anchor", Box::new(|c: &mut TransportUnbondContext| c.anchor[0] ^= 1) as Box<dyn Fn(&mut TransportUnbondContext)>),
        ("context validation tag", Box::new(|c| c.validation_tag[3] ^= 1)),
        ("context protocol version", Box::new(|c| c.protocol_version = 2)),
        ("context parent height in another epoch", Box::new(|c| c.parent_height += stake_params().epoch_blocks)),
        ("context chain", Box::new(|c| c.chain_id[0] ^= 1)),
    ] {
        let mut c = base.ctx.clone();
        ch(&mut c);
        refuse(label, h.v.verify(&proof, &base.f.statement, &c));
        p2 += 1;
    }
    let mut s = base.f.statement.clone();
    let at = s.len() / 2;
    s[at] ^= 1;
    refuse("flipped statement byte", h.v.verify(&proof, &s, &base.ctx));
    for at in [8usize, ok.len() / 2, ok.len() - 9] {
        let mut b = ok.clone();
        b[at] ^= 1;
        let r = decode_proof(&b).map_err(|e| format!("{e}")).and_then(|p| h.v.verify(&p, &base.f.statement, &base.ctx).map_err(|e| format!("{e:?}")));
        refuse(&format!("proof byte flip at {at}"), r);
        p2 += 1;
    }
    let mine = std::mem::replace(&mut h.v.params, other_note_params());
    refuse("valid proof, verifier of a fixed-term chain (note version 2)", h.v.verify(&proof, &base.f.statement, &base.ctx));
    h.v.params = other_params();
    refuse("valid proof, verifier with the other profile's epoch length", h.v.verify(&proof, &base.f.statement, &base.ctx));
    h.v.params = mine;
    p2 += 3;

    let mut cases: Vec<(String, Unbond)> = vec![];
    let mut push = |l: &str, u: Unbond| cases.push((l.to_string(), u));
    push("signed by the voting key (re-signed)", edit(&base, |u| {
        u.signer = 0x11;
        u.resign()
    }));
    push("signature byte", edit(&base, |u| u.f.sig[10] ^= 1));
    push("fixed-term bond (unlock 52)", {
        let mut b = BondBytes::standard(&k, 0x40);
        b.unlock = UNLOCK;
        make(REQUEST_EPOCH, &b, k)
    });
    for leave in [REQUEST_EPOCH, REQUEST_EPOCH + 4] {
        push(&format!("leave epoch {leave} out of range (re-signed)"), edit(&base, |u| {
            u.st.leave_epoch = leave;
            u.resign()
        }));
    }
    push("leave epoch before activation (request 20, leave 21, re-signed)", {
        let mut u = make(20, &open_bond(&k), k);
        u.st.leave_epoch = 21;
        u.resign();
        u
    });
    push("request epoch 39 in epoch 40 (re-signed)", edit(&base, |u| {
        u.st.request_epoch = REQUEST_EPOCH - 1;
        u.st.leave_epoch = REQUEST_EPOCH;
        u.resign()
    }));
    push("wrong secret k byte", edit(&base, |u| u.f.k[7] ^= 1));
    let k2 = k_bytes(0x77);
    push("end tag of another k (re-signed)", edit(&base, |u| {
        u.st.end_tag = hash_fields(layout::EXIT_TAG_DOMAIN, &[&CHAIN, &k2]);
        u.resign()
    }));
    push("wrong secret k', consistent end tag (re-signed)", edit(&base, |u| {
        u.f.k = k2;
        u.st.end_tag = hash_fields(layout::EXIT_TAG_DOMAIN, &[&CHAIN, &k2]);
        u.resign()
    }));
    let mut knc = Fe::p_minus_1_bytes();
    let mut carry = 4u16;
    for i in (0..32).rev() {
        let v = knc[i] as u16 + carry;
        knc[i] = v as u8;
        carry = v >> 8;
    }
    push("non-canonical k = p + 3 (consistent)", make(REQUEST_EPOCH, &open_bond(&knc), knc));
    push("statement denomination 10k (re-signed)", edit(&base, |u| {
        u.st.denomination = DENOMINATIONS[1];
        u.resign()
    }));
    push("membership sibling byte", edit(&base, |u| u.f.siblings[30][1] ^= 1));
    push("membership index bit", edit(&base, |u| u.f.index ^= 1));
    push("bond opening blinding byte", edit(&base, |u| u.f.bond[stake_air::layout::bond::LEN - 1] ^= 1));
    for (label, change) in [
        ("bond creation version 2", Box::new(|b: &mut BondBytes| b.creation_version = 2) as Box<dyn Fn(&mut BondBytes)>),
        ("bond voting key = owner key", Box::new(|b| b.voting_binding = b.owner_binding)),
        ("bond with another chain", Box::new(|b| b.chain = [0x5b; 32])),
        ("bond denomination 500 Z0 (not in the menu)", Box::new(|b| b.denomination = z0_core::Amount::from_atomic(500 * COIN))),
    ] {
        let mut b = open_bond(&k);
        change(&mut b);
        push(label, make(REQUEST_EPOCH, &b, k));
    }
    push("carried context differs", edit(&base, |u| u.f.context.parent_height -= 1));
    push("context in epoch 41 (consistent, statement for 40)", edit(&base, |u| set_ctx(u, |c| c.parent_height += stake_params().epoch_blocks)));
    for (label, u) in &cases {
        h.case(label, u);
    }
    eprintln!("SUMMARY unbond request: {} differential cases agree ({} accepted), {} verifier-only refusals", h.agree, h.accepted, p2 + 2);
    assert_eq!(h.accepted, 3);
}

#[test]
fn write_bench_fixture() {
    // Stake statement v3 only: the fixture sits with the other version 3 fixtures.
    if open_bonds() {
        std::fs::create_dir_all("bench/fixtures/note3").unwrap();
        std::fs::write("bench/fixtures/note3/unbond.bin", standard().bytes()).unwrap();
    }
}
