//! Read-only view of an ordinary `z0_relation::NoteOpening`.
//!
//! `z0-relation` keeps the opening fields crate-private and must stay byte-for-byte
//! unchanged (it is compiled into the pinned payment guest). Its explicit private export
//! `private_opening_bytes` has a fixed canonical layout, so this module parses that layout
//! instead of adding accessors there. The parse runs inside the same private boundary as
//! the opening and never leaves secret bytes in an unprotected allocation: the bytes stay in
//! the `Zeroizing` buffer returned by the export.

use z0_core::Amount;
use z0_relation::{AssetId, ChainId, Digest64, NoteOpening};

use crate::{codec::Reader, StakeError};

const LEGACY_OPENING_DOMAIN: &[u8] = b"z0.relation.note-opening.v1";
const RECIPIENT_OPENING_DOMAIN: &[u8] = b"z0.relation.note-opening.v2";
const TAGGED_OPENING_DOMAIN: &[u8] = b"z0.relation.note-opening.v3";
/// RecipientV2 commitment domain, used only to name the expected commitment when the
/// transport hands raw opening bytes to `NoteOpening::recover_recipient`, which recomputes
/// and compares it with the original code.
pub(crate) const RECIPIENT_COMMITMENT_DOMAIN: &[u8] = b"z0.relation.note-commitment.v2";
/// The same for a version 3 opening.
pub(crate) const TAGGED_COMMITMENT_DOMAIN: &[u8] = b"z0.relation.note-commitment.v3";

/// The fields of an input note that the bond creation relation reads.
pub(crate) struct InputView {
    pub(crate) chain_id: ChainId,
    pub(crate) creation_version: u32,
    pub(crate) asset_id: AssetId,
    pub(crate) amount: Amount,
    pub(crate) owner_key_binding: Digest64,
    /// True only for `NotePolicy::Payment`.
    pub(crate) ordinary: bool,
    /// The opening's encoding version: 1 (legacy), 2 or 3.
    pub(crate) note_version: u16,
}

pub(crate) fn input_view(opening: &NoteOpening) -> Result<InputView, StakeError> {
    parse_opening(&opening.private_opening_bytes())
}

/// Parse the canonical private opening layout (legacy v1, RecipientV2 or RecipientV3: the
/// version 2 fields under the version 3 domain, then the 4-byte subaddress tag).
pub(crate) fn parse_opening(bytes: &[u8]) -> Result<InputView, StakeError> {
    let mut reader = Reader::new(bytes);
    let domain = reader.field()?;
    let version = reader.u16()?;
    let legacy = match (domain, version) {
        (LEGACY_OPENING_DOMAIN, 1) => true,
        (RECIPIENT_OPENING_DOMAIN, 2) | (TAGGED_OPENING_DOMAIN, 3) => false,
        _ => return Err(StakeError::UnsupportedEncoding),
    };
    let chain_id = reader.fixed()?;
    let creation_version = reader.u32()?;
    let asset_id = reader.fixed()?;
    let amount = Amount::from_atomic(reader.u64()?);
    let owner_key_binding = reader.fixed()?;
    // Nullifier secret binding, then the legacy secret or the recipient key binding, then
    // serial and blinding. Skipped in place: no secret is copied out of the buffer.
    reader.skip(64)?;
    reader.skip(if legacy { 32 } else { 64 })?;
    reader.skip(32)?;
    reader.skip(32)?;
    let ordinary = match reader.fixed::<1>()? {
        [0] => true,
        [1] => {
            // Bond policy fields of the legacy dev bond form. Read only to reach EOF.
            reader.skip(64)?;
            for _ in 0..3 {
                reader.skip(8)?;
            }
            false
        }
        _ => return Err(StakeError::UnsupportedEncoding),
    };
    if version == 3 {
        // The subaddress tag: any value is a valid note, the relation does not read it.
        reader.skip_field(4)?;
    }
    reader.finish()?;
    Ok(InputView {
        chain_id,
        creation_version,
        asset_id,
        amount,
        owner_key_binding,
        ordinary,
        note_version: version,
    })
}
