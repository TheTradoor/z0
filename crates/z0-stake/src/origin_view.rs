//! Origin record view and origin-tree inclusion for bond creation inputs.
//!
//! The payment transport checks that each input's origin record describes the same note,
//! is included in the expected origin tree, and (for reward-class origins) is at least 10080
//! blocks old. `z0-relation` keeps the record accessors and the snapshot constructor
//! crate-private, and it must stay unchanged, so this module parses the record's documented
//! private encoding and recomputes the documented origin-tree hash. The tests cross-check
//! both against `OriginRecord::check_inclusion` over an `OriginFrontier` snapshot.

use z0_relation::{
    ChainId, Digest64, OriginRecord, ORIGIN_BINDING_VERSION, ORIGIN_CAPACITY, ORIGIN_DEPTH,
};

use crate::{codec::Reader, hash_fields, StakeError};

const LEAF_DOMAIN: &[u8] = b"z0.relation.origin-leaf.v1";
const NODE_DOMAIN: &[u8] = b"z0.relation.origin-node.v1";

/// Parsed claims of one origin record. Claims, not authenticated history.
pub(crate) struct OriginView {
    pub(crate) chain_id: ChainId,
    pub(crate) note: Digest64,
    pub(crate) note_version: u16,
    pub(crate) creation_protocol: u32,
    pub(crate) height: u64,
    pub(crate) reward: bool,
}

pub(crate) fn origin_view(record: &OriginRecord) -> Result<OriginView, StakeError> {
    let bytes = record.private_record();
    let mut reader = Reader::new(bytes.as_ref());
    if reader.field()? != LEAF_DOMAIN || reader.u16()? != ORIGIN_BINDING_VERSION {
        return Err(StakeError::UnsupportedEncoding);
    }
    let chain_id = reader.fixed()?;
    let note = reader.fixed()?;
    let note_version = reader.u16()?;
    let creation_protocol = reader.u32()?;
    reader.skip(32)?; // creating validation tag: a claim the origin tree vouches for
    let height = reader.u64()?;
    let reward = match reader.fixed::<1>()? {
        [0] => false,
        [1] => true,
        _ => return Err(StakeError::UnsupportedEncoding),
    };
    reader.finish()?;
    Ok(OriginView {
        chain_id,
        note,
        note_version,
        creation_protocol,
        height,
        reward,
    })
}

/// Inclusion of `record` at `index` in an origin tree with `count` leaves and `root`.
pub(crate) fn origin_included(
    record: &OriginRecord,
    chain: &ChainId,
    count: u64,
    root: &Digest64,
    index: u64,
    siblings: &[Digest64],
) -> bool {
    if siblings.len() != ORIGIN_DEPTH || count > ORIGIN_CAPACITY || index >= count {
        return false;
    }
    let mut value = record.commitment();
    for (level, sibling) in siblings.iter().enumerate() {
        value = if (index >> level) & 1 == 0 {
            origin_parent(chain, level, &value, sibling)
        } else {
            origin_parent(chain, level, sibling, &value)
        };
    }
    value == *root
}

fn origin_parent(chain: &ChainId, level: usize, left: &Digest64, right: &Digest64) -> Digest64 {
    hash_fields(
        NODE_DOMAIN,
        &[
            &ORIGIN_BINDING_VERSION.to_be_bytes(),
            chain,
            &(level as u16).to_be_bytes(),
            left,
            right,
        ],
    )
}
