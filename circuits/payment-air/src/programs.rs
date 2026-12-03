//! Concrete fixed-shape programs: plain hashing (tests/bench), the membership path and the
//! origin path of z0-relation, with the exact domain strings and framing of the Rust code
//! (`merkle.rs` `merkle_leaf`/`merkle_parent`; `origin.rs` `OriginRecord::commitment`/`parent`).

use crate::program::{ObjId, Program, Seg, Witness};
use crate::sponge::{RATE_SHA3_512, SHA3_DOMAIN};

pub const MERKLE_LEAF_DOMAIN: &[u8] = b"z0.relation.merkle-leaf.v1";
pub const MERKLE_NODE_DOMAIN: &[u8] = b"z0.relation.merkle-node.v1";
pub const ORIGIN_NODE_DOMAIN: &[u8] = b"z0.relation.origin-node.v1";
pub const ORIGIN_BINDING_VERSION: u16 = 1;
pub const ORIGIN_RECORD_BYTES: usize = crate::checks::record::LEN;

/// One hash instance per message (all messages private blobs).
pub fn hash_messages(rate_lanes: usize, domain: u8, lens: &[usize], out_blocks: usize) -> (Program, Vec<ObjId>, Vec<ObjId>) {
    let mut p = Program::new();
    let mut ins = vec![];
    let mut outs = vec![];
    for &n in lens {
        let o = p.blob(n);
        let seg = p.whole(o);
        outs.push(p.hash(rate_lanes, domain, vec![seg], out_blocks));
        ins.push(o);
    }
    (p, ins, outs)
}

pub struct MembershipIds {
    pub chain: ObjId,
    pub commitment: ObjId,
    pub siblings: Vec<ObjId>,
    pub anchor: ObjId,
    pub root: ObjId,
}

/// `MerklePath::root(chain, commitment) == anchor` at fixed depth.
pub fn membership(depth: usize) -> (Program, MembershipIds) {
    let mut p = Program::new();
    let chain = p.public(32);
    let commitment = p.blob(64);
    let anchor = p.public(64);
    let segs = p.framed(MERKLE_LEAF_DOMAIN, &[p.whole(chain), p.whole(commitment)]);
    let mut cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, segs, 1);
    let mut siblings = vec![];
    for level in 0..depth {
        let sib = p.blob(64);
        siblings.push(sib);
        let node = p.merkle_level(cur, sib, level as u32, false);
        let segs = p.framed(MERKLE_NODE_DOMAIN, &[p.whole(chain), Seg::Obj(node, 0, 64), Seg::Obj(node, 64, 64)]);
        cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, segs, 1);
    }
    p.assert_eq(cur, 0, anchor, 0, 64);
    (p, MembershipIds { chain, commitment, siblings, anchor, root: cur })
}

pub fn membership_witness(ids: &MembershipIds, chain: [u8; 32], commitment: [u8; 64], index: u64, siblings: &[[u8; 64]], anchor: [u8; 64]) -> Witness {
    let mut w = Witness::default();
    w.bytes.insert(ids.chain, chain.to_vec());
    w.bytes.insert(ids.commitment, commitment.to_vec());
    w.bytes.insert(ids.anchor, anchor.to_vec());
    for (o, s) in ids.siblings.iter().zip(siblings) {
        w.bytes.insert(*o, s.to_vec());
    }
    w.bits = (0..siblings.len()).map(|l| (index >> l) & 1 == 1).collect();
    w
}

pub struct OriginIds {
    pub chain: ObjId,
    pub record: ObjId,
    pub siblings: Vec<ObjId>,
    pub root_pub: ObjId,
    pub root: ObjId,
}

/// `OriginRecord::check_inclusion`: `SHA3-512(record)`, 32 `parent(chain, level, l, r)`
/// levels, root = public origin root, index < public count.
pub fn origin(depth: usize) -> (Program, OriginIds) {
    let mut p = Program::new();
    let chain = p.public(32);
    let record = p.blob(ORIGIN_RECORD_BYTES);
    let root_pub = p.public(64);
    let seg = p.whole(record);
    let mut cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, vec![seg], 1);
    let mut siblings = vec![];
    for level in 0..depth {
        let sib = p.blob(64);
        siblings.push(sib);
        let node = p.merkle_level(cur, sib, level as u32, true);
        let segs = p.framed(
            ORIGIN_NODE_DOMAIN,
            &[
                Seg::Const(ORIGIN_BINDING_VERSION.to_be_bytes().to_vec()),
                p.whole(chain),
                Seg::Const((level as u16).to_be_bytes().to_vec()),
                Seg::Obj(node, 0, 64),
                Seg::Obj(node, 64, 64),
            ],
        );
        cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, segs, 1);
    }
    p.assert_eq(cur, 0, root_pub, 0, 64);
    p.index_cmp = true;
    (p, OriginIds { chain, record, siblings, root_pub, root: cur })
}

pub fn origin_witness(ids: &OriginIds, chain: [u8; 32], record: &[u8], index: u64, count: u64, siblings: &[[u8; 64]], root: [u8; 64]) -> Witness {
    let mut w = Witness::default();
    w.bytes.insert(ids.chain, chain.to_vec());
    w.bytes.insert(ids.record, record.to_vec());
    w.bytes.insert(ids.root_pub, root.to_vec());
    for (o, s) in ids.siblings.iter().zip(siblings) {
        w.bytes.insert(*o, s.to_vec());
    }
    w.bits = (0..siblings.len()).map(|l| (index >> l) & 1 == 1).collect();
    w.count = Some(count);
    w
}
