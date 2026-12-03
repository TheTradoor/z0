//! Local JSON RPC for pools (HTTP POST, `Authorization: Bearer <token>`).
//!
//! Request:  {"method": "...", "params": {...}}
//! Response: {"result": ...} or {"error": "..."}
//!
//! Methods:
//! * `getinfo` -> network, `version` (crate version plus `git describe` of the build when
//!   known), `profile` (main | test | dev), chain_id, protocol_version, height,
//!   tip, per-family block counts (`family_blocks`, named in the same order by `family_names`),
//!   `peers` ({count, inbound, outbound}, null without a P2P network), genesis time
//! * `getpeerinfo` -> `{p2p, count, inbound, outbound, peers: [{direction, address?}]}`: only an
//!   outbound peer's configured address is shown, never an inbound peer's
//! * `getblockcount` -> best-chain height (number)
//! * `getblocks` {from: height, count: 1..=500 (default 100)} -> read-only, for wallets:
//!   `{tip_height, tip, blocks: [{height, id, parent, family, time, reward_outputs: [hex],
//!   reward_openings: [hex], payments}]}` for best-chain blocks `from..` (clipped at the tip;
//!   empty when `from` is above it). Height 0 is genesis (no rewards, `family` null). `id` and
//!   `parent` are 64-byte block ids in hex; `payments` is the number of payment transactions.
//!   With `statements: true` each block also has `payment_statements: [hex]` (canonical
//!   statements, block order; at most 16 MiB of statements per answer, at least one block;
//!   `more: true` when cut short). Every answer is also bounded by the stored bytes it reads
//!   (256 MiB here, 32 MiB on the public RPC) and its own size, again with `more: true`; the
//!   blocks are read and decoded after the node lock is released.
//! * Wallet witness methods (read-only; see `witness` and docs/payments.md "Send"). They tell
//!   the node which note the wallet is about to spend: use them only against your OWN node.
//!   - `getanchors` {count?: 1..=1024 (16), reference_height?: (tip)} -> `{tip_height,
//!     finalized_height, reference_height, anchor_window, payment_window, anchors: [{height,
//!     root, note_count}]}`: final note roots usable by a payment proven at that reference and
//!     mined on top of the tip, newest first.
//!   - `getnotepath` {commitment, anchor_height} -> `{leaf_index, anchor_height, anchor,
//!     note_count, siblings: [32 hex]}`.
//!   - `getoriginpath` {commitment, reference_height?} -> `{index, height, kind:
//!     "reward"|"ordinary", note_version, creation_protocol, validation_tag, reference_height,
//!     origin_count, origin_root, siblings: [32 hex]}` (the origin record's public fields and
//!     its path in the origin snapshot at r).
//!   - `getpaymentcontext` {anchor | anchor_height, reference_height?} -> `{context: {chain_id,
//!     protocol_version, validation_tag, anchor, origin_count, origin_root, parent_height},
//!     tip_height, valid_until_height}`: exactly `Ledger::context_at(anchor, r)`, refused unless
//!     r is in the payment window and the anchor is eligible for it at the tip.
//!   - `getspendwitness` {commitments: [hex] (1..=8), anchor_height?, reference_height?} -> all
//!     of the above in one consistent answer: `{tip_height, reference_height,
//!     valid_until_height, anchor_height, context, inputs: [{commitment, note_path, origin}]}`.
//!     Defaults: r = tip, anchor = the newest eligible one.
//!   - `isspent` {nullifiers: [hex] (1..=64)} -> `{tip_height, spent: [bool], pending: [bool]}`.
//! * `getblocktemplate` {family: "sha256d"|"qpow", payout} -> height, header_hex, body_hex,
//!   commitment_hex (the seal commitment), target_hex (big-endian). `payout` is a hex
//!   `RecipientCapability` (e.g. `z0-wallet address --hex`) or, on dev networks, a label.
//!   Parent anchoring (docs/parent-anchoring.md): optional `anchors` [{kind: "parent" |
//!   "cochild", chain: registry id}] declares the anchors the seal will carry; the answer adds
//!   `relay_hex` (the relay batches bound into the header, which the seal's anchor section must
//!   carry verbatim) and `anchors` (the declarations). `seal_hex` of `submitblock` is then the
//!   anchored block seal (`z0_mining::BlockSeal`).
//! * `submitparentheaders` {chain, headers_hex: [hex]} -> {accepted, refused: [reason]}: the
//!   node's anchor-chain header feed (raw relay encoding: 80 bytes, plus the Dogecoin AuxPoW).
//! * `getanchorstate` -> {enabled, required_from, next_height, chains: [{id, name, ticker,
//!   families, parent, cochild_aux_chain_id, active, implemented, tip_hash (display order),
//!   tip_height, tip_time, next_bits, freshness_n, max_tip_age, treasury_script_hex,
//!   pooled_headers}]}.
//! * `submitblock` {header_hex, seal_hex, body_hex} -> "extended" | "side_branch" |
//!   "reorganized" | "reorg_rejected: ..."
//! * `submitpayment` {statement_hex, proof_hex, reference_height?} -> `{id, reference_height,
//!   valid_until_height}`, or `{"error": "refused: <reason>"}`. `reference_height` (default: the
//!   tip) is the height whose context the proof was made against. Admission against the tip
//!   (docs/payments.md): size bounds, canonical statement, chain/protocol/tag, nullifiers not
//!   spent or pending, reference in the payment window, anchor eligible, proof verified against
//!   the context the ledger derives at the reference height. The payment can be mined in blocks
//!   up to `valid_until_height`; it stays in the mempool across new tips until then.
//!   "payments are not enabled on this node" without a configured verifier.
//! * `getmempool` -> `{count, bytes, ids: [hex], entries: [{id, reference_height}]}` (template
//!   order: fee descending, then arrival)
//!
//! * Staking (P4, S1; refused unless the node runs a stake verifier, see `staking`):
//!   - `getstakinginfo` -> `{enabled, height, epoch, epoch_blocks, next_height, attestation_window:
//!     {epoch, first_height, last_height}, checkpoint_id, snapshot_anchor, eligible_weight,
//!     next_epoch_eligible_weight, attestation_context (null outside the window: the exact
//!     context an attestation in the next block is verified against), open_epochs: [{epoch,
//!     budget, claimed, unclaimed}], reserved_staking, total_issued, bonds, slashed, tallies:
//!     [{epoch, count, weight, eligible_weight}], pool}`. Tallies are information only (S1: no
//!     finality). Epochs follow the emission profile (`epoch_blocks`: 1440 dev, 2880 main).
//!   - `getepochinfo` {epoch? (default: the next block's)} -> `{epoch, epoch_blocks, first_height,
//!     last_height, attestation_window, current, checkpoint_id, snapshot_anchor,
//!     eligible_weight, tally: {count, weight}, participation_ppm}` for any epoch up to the
//!     next block's + 1. The bond registry only grows, so past eligible weights are exact.
//!   - `getbond` {commitment} -> the public registry entry `{commitment, denomination,
//!     term_epochs, creation_epoch, activation_epoch, unlock_epoch, exit_epoch, height, status}`
//!     (status: pending | active | locked | exitable, by the next block's epoch).
//!   - `getbonds` {from?, count? (<= 1000)} -> `{total, from, bonds: [getbond entries], slashed:
//!     [exit tags]}`: the whole public registry (wallets re-find their bonds after a restore).
//!   - `getvote` {vote_nullifier} -> the accepted attestation `{epoch, denomination, checkpoint_id,
//!     claim_amount, claim_commitment, height}` on the best chain, or null.
//!   - `submitbond` {statement_hex, proof_hex, reference_height}, `submitexit` (same),
//!     `submitattestation` {statement_hex, proof_hex}, `submitevidence` {statement_hex,
//!     proof_hex} (framed pair) or {first_statement_hex, first_proof_hex, second_statement_hex,
//!     second_proof_hex} -> `{id, kind, epoch, claim_amount, fee}` or `{"error": "refused: ..."}`.
//!     Admission runs the full ledger check against the next block, proof included. Admitted
//!     transactions are relayed to peers (P5): attestations and bond operations along the
//!     Dandelion stem, evidence fluffed at once (`p2p`).
//!
//! * `reconsiderblock` {block: hex} or {all: true} -> `{cleared}`: operator tool. Forgets the
//!   invalid mark of one block (or of all), so it is validated again when a peer offers it
//!   (docs/payments.md "Depth finality: risk and recovery"). It does not move finality.
//! * Finality (S2a; docs/finality-design.md section 5.4). Refused (`finality is not configured`) on a
//!   network.json without `finality`, except `getfinality`:
//!   - `getfinality` -> `{enabled, active, params, tip_height, mode: "checkpoint"|"depth",
//!     justified_slot, justified_height, final_slot, checkpoint_final_height, depth_final_height,
//!     finalized_height, period, period_keys, denominator, vote_target, registration: [{period,
//!     duty_id, first_height, last_height, registered}], vote_pool}`. `vote_target` is the link an
//!     honest voter signs now (`{sig_suite, period, source_slot, source_id, target_slot,
//!     target_id, link_hex, message_hex}`) or null; `registration` lists the key periods the
//!     next block may carry session-key registrations for (attestations with that `duty_id`),
//!     with `deadline_height`: the last block that can include one proven with the current
//!     epoch's attestation context.
//!   - `getcheckpoint` {slot? (default: the latest final)} -> `{slot, height, block_id,
//!     checkpoint_id, justified, justified_by_height, final, links: [{source_slot, target_slot,
//!     period, weight, count, denominator, quorum}]}`: the certificate is the chain's vote
//!     batches; these are their tallies.
//!   - `getvotekeys` {period? (default: the next block's), public_keys?: bool} -> `{period,
//!     denominator, keys: [{index, key_id, denomination, height, ejected, public_key?}]}`.
//!   - `getvotetarget` -> the `vote_target` of `getfinality` (or null).
//!   - `submitvote` {link_hex, key_index, signature_hex} or {statement_hex} (a kind 5 batch) ->
//!     `{key_index, id, weight}` (or `{votes: [...]}` for several). Admission:
//!     `Ledger::check_vote` against the next block. Relayed as single-vote kind 5 stake
//!     transactions on the Dandelion stem with a short embargo (`votes`).
//!   - `submitvoteevidence` {statement_hex, proof_hex?} -> as `submitevidence`; fluffed at once.
//!   - Every stake submit takes an optional `proof_suite` (absent = 1). `getstakesuites` ->
//!     `{next_height, suites: [{suite, name, kind, manifest_sha3_512, params_id,
//!     protocol_version, activation_height, sunset_height, active_next}]}` (suites >= 2).
//!
//! Requests are capped at 64 MiB, or 1.5 GiB on a node with payments enabled (hex proofs).
//!
//! Public light-wallet RPC (`z0d --public-rpc <addr:port>`, off by default; `public_rpc`): a
//! second listener without a token for wallets that have no node of their own. It answers
//! exactly as this RPC, but only for the methods of `public_rpc::PUBLIC_METHODS`: `getinfo`
//! (with `peers` null), `getblockcount`, `getpaymentsuites`, `getstakesuites`,
//! `getstakinginfo`, `getblocks`, the wallet witness methods (`getanchors`, `getnotepath`,
//! `getoriginpath`, `getpaymentcontext`, `getspendwitness`, `isspent`), `resolveaddress`,
//! `getregistrybucket`, `gettxstatus`, `getbond`, `getbonds` and `submitpayment` (relayed on
//! the Dandelion stem as from this RPC). Every other method (templates, block and header
//! submission, peers, mempool listing, stake and vote submission, finality, anchoring) answers
//! `{"error": "method not available on the public RPC"}`. Limits per client (IPv4 address or
//! IPv6 /64): requests in flight, a token bucket with per-method costs, plus a global bucket,
//! bounded headers, bodies, answers and read/write times; `429`/`503` with `Retry-After` when
//! refused. Plain HTTP: run it on loopback behind a TLS proxy (nginx, caddy) with
//! `--public-rpc-trust-proxy` (docs/deployment.md, "Public light-wallet RPC"). Fee: there is no
//! fee method; wallets use the standard fee tiers (`z0_wallet::FEE_TIERS`).

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use z0_ledger::stake::{frame_pair, ATTESTATION_START_OFFSET};
use z0_ledger::finality::{VoteBatch, VoteLink};
use z0_ledger::{decode_block_body, StakeKind, StakeTx};
use z0_mining::header::ChildHeader;
use z0_mining::parents::ProofFamily;
use z0_mining::Submitted;

use crate::node::{submit_payment, Node, NodeError};
use crate::store::BlockRef;
use crate::staking::StakeRefusal;
use crate::p2p::Network;
use crate::store::StoredBlock;
use crate::witness::{eligible_anchors, payment_context, NotePath, OriginPath};

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// `git describe` of the checkout this z0d was built from (build.rs), if there was one.
pub const GIT_DESCRIBE: Option<&str> = option_env!("Z0D_GIT_DESCRIBE");

/// The z0d build: the crate version, plus `git describe` in parentheses when known.
pub fn version() -> String {
    match GIT_DESCRIBE {
        Some(d) => format!("{} ({d})", env!("CARGO_PKG_VERSION")),
        None => env!("CARGO_PKG_VERSION").to_string(),
    }
}

fn family(s: &str) -> Option<ProofFamily> {
    match s {
        "sha256d" => Some(ProofFamily::Sha256dAuxPow),
        "qpow" => Some(ProofFamily::QuantusQpow),
        "scrypt" => Some(ProofFamily::ScryptAuxPow),
        _ => None,
    }
}

fn hex_param(p: &Value, k: &str) -> Result<Vec<u8>, String> {
    hex::decode(p.get(k).and_then(Value::as_str).ok_or(format!("missing {k}"))?).map_err(|_| format!("{k}: bad hex"))
}

/// Most blocks one `getblocks` call returns.
pub const MAX_GETBLOCKS: u64 = 500;

fn family_name(f: ProofFamily) -> &'static str {
    match f {
        ProofFamily::Sha256dAuxPow => "sha256d",
        ProofFamily::QuantusQpow => "qpow",
        ProofFamily::ScryptAuxPow => "scrypt",
    }
}

/// Most statement bytes one `getblocks {statements: true}` answer carries (always at least one
/// block; `more: true` when the budget cut it short).
pub const MAX_GETBLOCKS_STATEMENT_BYTES: usize = 16 * 1024 * 1024;
/// Most commitments / nullifiers one witness or spent-check call takes.
pub const MAX_WITNESS_ITEMS: usize = z0_relation::MAX_PAYMENT_ITEMS;
pub const MAX_ISSPENT: usize = 64;
/// Most anchors `getanchors` lists.
pub const MAX_ANCHORS: u64 = 1024;

/// Bounds of one `getblocks` answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetBlocksLimits {
    /// Most blocks per answer; a larger `count` is clipped (`more: true`), not refused.
    pub max_count: u64,
    /// Most stored block bytes read and decoded per answer (always at least one block).
    pub max_stored_bytes: usize,
    /// Most answer bytes (estimated before encoding; always at least one block).
    pub max_answer_bytes: usize,
}

/// The local RPC's `getblocks` bounds.
pub const LOCAL_GETBLOCKS: GetBlocksLimits = GetBlocksLimits { max_count: MAX_GETBLOCKS, max_stored_bytes: 256 << 20, max_answer_bytes: 64 << 20 };

/// Answer bytes of one block apart from statements (ids, header fields and framing, reward
/// outputs and openings in hex, each opening counted at its largest expanded size).
fn block_answer_bytes(outputs: usize, openings: usize) -> usize {
    1024 + outputs * (2 * 64 + 4) + openings * (2 * z0_ledger::issuance::MAX_REWARD_OPENING_BYTES + 4)
}

/// One decoded block, before its reward openings are expanded.
struct Decoded {
    height: u64,
    id: z0_ledger::BlockId,
    parent: [u8; 64],
    family: u8,
    time: u64,
    reward_outputs: Vec<[u8; 64]>,
    reward_openings: Vec<Vec<u8>>,
    payments: usize,
    stake: usize,
    statements: Option<(Vec<String>, Vec<Value>)>,
}

/// `getblocks` {from, count, statements} within `limits`: best-chain blocks `from..from+count`
/// (clipped at the tip) in the `getblocks` shape. With `statements`, each block also carries
/// `payment_statements` (canonical statement hex, block order), bounded by
/// `MAX_GETBLOCKS_STATEMENT_BYTES` per answer.
///
/// The node lock is held only to find where the blocks are stored and, briefly, to expand the
/// reward openings; the blocks are read and decoded without it, and the answer stops as soon
/// as a budget is spent (`more: true`). Returns the answer and the stored bytes read.
pub fn get_blocks_limited(node: &Mutex<Node>, params: &Value, limits: GetBlocksLimits) -> Result<(Value, usize), String> {
    let from = match params.get("from") {
        None => 0,
        Some(v) => v.as_u64().ok_or("from must be a height")?,
    };
    let count = match params.get("count") {
        None => 100,
        Some(v) => v.as_u64().filter(|c| (1..=MAX_GETBLOCKS).contains(c)).ok_or(format!("count must be 1..={MAX_GETBLOCKS}"))?,
    };
    let statements = params.get("statements").and_then(Value::as_bool).unwrap_or(false);
    let clipped = count > limits.max_count;
    let count = count.min(limits.max_count.max(1));
    // 1. Under the lock: the tip, genesis (small) and where each block is stored.
    let (tip_height, tip, genesis, families, entries, cut, reader) = {
        let n = node.lock().unwrap();
        let ledger = n.chain().ledger();
        let tip_height = n.height();
        let end = from.saturating_add(count - 1).min(tip_height);
        let genesis = (from == 0).then(|| {
            json!({
                "height": 0,
                "id": hex::encode(ledger.genesis_id()),
                "parent": hex::encode([0u8; 64]),
                "family": Value::Null,
                "time": n.params().genesis_time,
                // Emission v2: the premine note (empty on dev).
                "reward_outputs": ledger.genesis_body().reward_outputs.iter().map(hex::encode).collect::<Vec<_>>(),
                "reward_openings": full_reward_openings(ledger, &ledger.genesis_body().reward_openings),
                "payments": 0,
                "payment_statements": [],
            })
        });
        let families: Vec<&'static str> = n.chain().work_params().families.iter().map(|f| family_name(f.family)).collect();
        let mut entries: Vec<(u64, z0_ledger::BlockId, BlockRef)> = Vec::new();
        let (mut stored, mut cut) = (0usize, false);
        for h in from.max(1)..=end {
            let Some((id, r)) = n.best_ref_at(h) else { break };
            if !entries.is_empty() && stored + r.len as usize > limits.max_stored_bytes {
                cut = true;
                break;
            }
            stored += r.len as usize;
            entries.push((h, id, r));
        }
        (tip_height, ledger.tip_id(), genesis, families, entries, cut, n.block_reader())
    };
    // 2. Without the lock: read and decode, stopping when the answer budget is spent.
    let mut more = cut || (clipped && from.saturating_add(count) <= tip_height);
    let genesis_bytes = genesis.as_ref().map_or(0, |g| g.to_string().len());
    let (mut answer_bytes, mut statement_bytes, mut stored_read) = (genesis_bytes, 0usize, 0usize);
    let mut decoded: Vec<Decoded> = Vec::new();
    for (height, id, r) in entries {
        let Ok(stored) = reader.read(r) else { break };
        stored_read += r.len as usize;
        let (Some(header), Some((body, stake))) = (ChildHeader::from_bytes(&stored.header), decode_block_body(&stored.body)) else { break };
        drop(stored);
        let mut size = block_answer_bytes(body.reward_outputs.len(), body.reward_openings.len());
        let statements = if statements {
            let s: usize = body.payments.iter().map(|p| p.statement.len()).sum();
            let k: usize = stake.iter().map(|t| t.statement.len() + 32).sum();
            if !decoded.is_empty() && statement_bytes + s > MAX_GETBLOCKS_STATEMENT_BYTES {
                more = true;
                break;
            }
            statement_bytes += s;
            size += 2 * (s + k) + 8 * body.payments.len();
            Some((
                body.payments.iter().map(|p| hex::encode(&p.statement)).collect(),
                stake.iter().map(|t| json!({"kind": t.kind.name(), "statement": hex::encode(&t.statement)})).collect(),
            ))
        } else {
            None
        };
        if (!decoded.is_empty() || genesis.is_some()) && answer_bytes + size > limits.max_answer_bytes {
            more = true;
            break;
        }
        answer_bytes += size;
        decoded.push(Decoded {
            height,
            id,
            parent: header.parent,
            family: header.family,
            time: header.time,
            reward_outputs: body.reward_outputs,
            reward_openings: body.reward_openings,
            payments: body.payments.len(),
            stake: stake.len(),
            statements,
        });
    }
    // 3. Under the lock, briefly: compact reward openings expanded (registered handles).
    let openings: Vec<Vec<String>> = {
        let n = node.lock().unwrap();
        decoded.iter().map(|d| full_reward_openings(n.chain().ledger(), &d.reward_openings)).collect()
    };
    let mut blocks: Vec<Value> = genesis.into_iter().collect();
    for (d, reward_openings) in decoded.into_iter().zip(openings) {
        let mut b = json!({
            "height": d.height,
            "id": hex::encode(d.id),
            "parent": hex::encode(d.parent),
            "family": families.get(d.family as usize),
            "time": d.time,
            "reward_outputs": d.reward_outputs.iter().map(hex::encode).collect::<Vec<_>>(),
            "reward_openings": reward_openings,
            "payments": d.payments,
            "stake": d.stake,
        });
        if let Some((payment_statements, stake_statements)) = d.statements {
            b["payment_statements"] = json!(payment_statements);
            b["stake_statements"] = json!(stake_statements);
        }
        blocks.push(b);
    }
    Ok((json!({ "tip_height": tip_height, "tip": hex::encode(tip), "blocks": blocks, "more": more }), stored_read))
}

fn hex64_value(v: &Value, what: &str) -> Result<[u8; 64], String> {
    v.as_str()
        .and_then(|s| hex::decode(s).ok())
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("{what}: expected 64-byte hex"))
}

fn height_param(p: &Value, k: &str) -> Result<Option<u64>, String> {
    match p.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| format!("{k} must be a height")),
    }
}

fn hex64_list(p: &Value, k: &str, max: usize) -> Result<Vec<[u8; 64]>, String> {
    let list = p.get(k).and_then(Value::as_array).ok_or_else(|| format!("missing {k} (array)"))?;
    if list.is_empty() || list.len() > max {
        return Err(format!("{k}: 1..={max} entries"));
    }
    list.iter().map(|v| hex64_value(v, k)).collect()
}

/// Whether the node runs a `z0-dev...` network (payout names exist only there).
fn n_is_dev(node: &Mutex<Node>) -> bool {
    node.lock().unwrap().params().is_dev()
}

fn context_json(c: &z0_relation::TransportContext) -> Value {
    json!({
        "chain_id": hex::encode(c.chain_id),
        "protocol_version": c.protocol_version,
        "validation_tag": hex::encode(c.validation_tag),
        "anchor": hex::encode(c.anchor),
        "origin_count": c.origin_count,
        "origin_root": hex::encode(c.origin_root),
        "parent_height": c.parent_height,
    })
}

fn note_path_json(p: &NotePath) -> Value {
    json!({
        "leaf_index": p.leaf_index,
        "anchor_height": p.anchor_height,
        "anchor": hex::encode(p.anchor),
        "note_count": p.note_count,
        "siblings": p.siblings.iter().map(hex::encode).collect::<Vec<_>>(),
    })
}

fn origin_path_json(p: &OriginPath) -> Value {
    json!({
        "index": p.index,
        "height": p.leaf.height,
        "kind": if p.leaf.reward { "reward" } else { "ordinary" },
        "note_version": p.note_version,
        "creation_protocol": p.leaf.creation_protocol,
        "validation_tag": hex::encode(p.validation_tag),
        "reference_height": p.reference_height,
        "origin_count": p.origin_count,
        "origin_root": hex::encode(p.origin_root),
        "siblings": p.siblings.iter().map(hex::encode).collect::<Vec<_>>(),
    })
}

/// The read-only wallet witness methods (`getanchors`, `getnotepath`, `getoriginpath`,
/// `getpaymentcontext`, `getspendwitness`, `isspent`). `None` for other methods.
fn witness_method(n: &Node, method: &str, p: &Value) -> Option<Result<Value, String>> {
    let ledger = n.chain().ledger();
    let tip = ledger.tip_height();
    let window = ledger.params().payment_window;
    let r = (|| -> Result<Value, String> {
        match method {
            "getanchors" => {
                let count = match p.get("count") {
                    None => 16,
                    Some(v) => v.as_u64().filter(|c| (1..=MAX_ANCHORS).contains(c)).ok_or(format!("count must be 1..={MAX_ANCHORS}"))?,
                };
                let reference = height_param(p, "reference_height")?.unwrap_or(tip);
                let list = eligible_anchors(ledger, n.leaves()?, reference, count as usize);
                Ok(json!({
                    "tip_height": tip,
                    "finalized_height": ledger.finalized_height(),
                    "reference_height": reference,
                    "anchor_window": ledger.params().anchor_window,
                    "payment_window": window,
                    "anchors": list.iter().map(|a| json!({"height": a.height, "root": hex::encode(a.root), "note_count": a.note_count})).collect::<Vec<_>>(),
                }))
            }
            "getnotepath" => {
                let c = hex64_value(p.get("commitment").unwrap_or(&Value::Null), "commitment")?;
                let h = height_param(p, "anchor_height")?.ok_or("missing anchor_height")?;
                Ok(note_path_json(&n.leaves()?.note_path(ledger, &c, h)?))
            }
            "getoriginpath" => {
                let c = hex64_value(p.get("commitment").unwrap_or(&Value::Null), "commitment")?;
                let r = height_param(p, "reference_height")?.unwrap_or(tip);
                Ok(origin_path_json(&n.leaves()?.origin_path(ledger, &c, r)?))
            }
            "getpaymentcontext" => {
                let reference = height_param(p, "reference_height")?.unwrap_or(tip);
                let anchor = match (p.get("anchor"), height_param(p, "anchor_height")?) {
                    (Some(a), None) => hex64_value(a, "anchor")?,
                    (None, Some(h)) => ledger.note_root_at(h).ok_or("anchor height above the tip")?,
                    _ => return Err("give exactly one of anchor (hex) or anchor_height".into()),
                };
                let c = payment_context(ledger, anchor, reference)?;
                Ok(json!({"context": context_json(&c), "tip_height": tip, "valid_until_height": reference + window + 1}))
            }
            "getspendwitness" => {
                let commitments = hex64_list(p, "commitments", MAX_WITNESS_ITEMS)?;
                let reference = height_param(p, "reference_height")?.unwrap_or(tip);
                let leaves = n.leaves()?;
                let anchor_height = match height_param(p, "anchor_height")? {
                    Some(h) => h,
                    None => eligible_anchors(ledger, leaves, reference, 1).first().map(|a| a.height).ok_or("no eligible anchor at the tip")?,
                };
                let anchor = ledger.note_root_at(anchor_height).ok_or("anchor height above the tip")?;
                let context = payment_context(ledger, anchor, reference)?;
                let inputs = commitments
                    .iter()
                    .map(|c| {
                        let note = leaves.note_path(ledger, c, anchor_height)?;
                        let origin = leaves.origin_path(ledger, c, reference)?;
                        Ok(json!({"commitment": hex::encode(c), "note_path": note_path_json(&note), "origin": origin_path_json(&origin)}))
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                Ok(json!({
                    "tip_height": tip,
                    "reference_height": reference,
                    "valid_until_height": reference + window + 1,
                    "anchor_height": anchor_height,
                    "context": context_json(&context),
                    "inputs": inputs,
                }))
            }
            "isspent" => {
                let nullifiers = hex64_list(p, "nullifiers", MAX_ISSPENT)?;
                Ok(json!({
                    "tip_height": tip,
                    "spent": nullifiers.iter().map(|x| ledger.is_spent(x)).collect::<Vec<_>>(),
                    "pending": nullifiers.iter().map(|x| n.mempool().spends(x)).collect::<Vec<_>>(),
                }))
            }
            _ => Err(String::new()),
        }
    })();
    match r {
        Err(e) if e.is_empty() => None,
        other => Some(other),
    }
}

fn amount_json(a: z0_ledger::z0_core::Amount) -> Value {
    json!(a.atomic())
}

/// `getstakinginfo`. Epochs follow the chain's emission profile (`Ledger::stake_epoch_blocks`).
fn staking_info(n: &Node) -> Value {
    let l = n.chain().ledger();
    let height = n.height();
    let next = height + 1;
    let blocks = l.stake_epoch_blocks();
    let epoch = l.stake_epoch_of(next);
    let (first, last) = (epoch * blocks + ATTESTATION_START_OFFSET, (epoch + 1) * blocks - 1);
    let supply = l.epoch_supply();
    let context = l.attestation_context().map(|c| {
        json!({
            "chain_id": hex::encode(c.chain_id),
            "protocol_version": c.protocol_version,
            "validation_tag": hex::encode(c.validation_tag),
            "snapshot_anchor": hex::encode(c.snapshot_anchor),
            "epoch": c.epoch,
            "checkpoint_id": hex::encode(c.checkpoint_id),
            "reward_budget": amount_json(c.reward_budget),
            "eligible_weight": amount_json(c.eligible_weight),
            // stake statement v3: the ended-set root the attestation names (null: v2)
            "ended_root": l.stake_params().open_bonds().then(|| hex::encode(l.ended_root(c.epoch))),
        })
    });
    let open = l.stake_params().open_bonds();
    json!({
        "enabled": n.stake_enabled(),
        "verifier": n.stake_verifier_name(),
        "height": height,
        "epoch": l.stake_epoch_of(height),
        "epoch_blocks": blocks,
        "next_height": next,
        "attestation_window": {"epoch": epoch, "first_height": first, "last_height": last},
        "checkpoint_id": l.checkpoint_id(epoch).map(hex::encode),
        "snapshot_anchor": l.snapshot_anchor(epoch).map(hex::encode),
        "eligible_weight": l.eligible_weight(epoch),
        "next_epoch_eligible_weight": l.eligible_weight(epoch + 1),
        "attestation_context": context,
        "open_epochs": supply.open_epochs().map(|e| json!({
            "epoch": e.epoch(),
            "budget": amount_json(e.budget()),
            "claimed": amount_json(e.claimed()),
            "unclaimed": amount_json(e.unclaimed()),
        })).collect::<Vec<_>>(),
        "reserved_staking": amount_json(supply.reserved_staking()),
        "total_issued": l.total_issued(),
        "bonds": l.bonds().len(),
        "slashed": l.slashes().len(),
        // Stake statement v3 (open-ended bonds): unbond requests, the ended set of the next
        // block's epoch, and the request totals per epoch.
        "open_bonds": open,
        "unlock_lag_epochs": z0_stake::UNLOCK_LAG_EPOCHS,
        "unbond_requests": l.unbonds().len(),
        "ended_count": l.ended_tags(epoch).len(),
        "ended_root": open.then(|| hex::encode(l.ended_root(epoch))),
        "unbond_totals": unbond_totals_json(l),
        // `eligible_weight`: W_elig of that epoch (the registry only grows, so it is exact for
        // past epochs too).
        "tallies": l.tallies().iter().map(|(e, t)| json!({"epoch": e, "count": t.count, "weight": t.weight, "eligible_weight": l.eligible_weight(*e)})).collect::<Vec<_>>(),
        "pool": n.stake_pool().len(),
    })
}

/// `getepochinfo` {epoch? (default: the next block's)}: one staking epoch's heights, checkpoint,
/// eligible weight and attestation tally. Epochs after the next block's epoch + 1 are refused
/// (their eligible weight is not fixed yet).
fn epoch_info(n: &Node, p: &Value) -> Result<Value, String> {
    let l = n.chain().ledger();
    let blocks = l.stake_epoch_blocks();
    let current = l.stake_epoch_of(n.height() + 1);
    let epoch = height_param(p, "epoch")?.unwrap_or(current);
    if epoch > current + 1 {
        return Err(format!("epoch {epoch} is after the next epoch ({})", current + 1));
    }
    let tally = l.tally(epoch);
    let weight = l.eligible_weight(epoch);
    Ok(json!({
        "epoch": epoch,
        "epoch_blocks": blocks,
        "first_height": epoch * blocks,
        "last_height": (epoch + 1) * blocks - 1,
        "attestation_window": {"first_height": epoch * blocks + ATTESTATION_START_OFFSET, "last_height": (epoch + 1) * blocks - 1},
        "current": epoch == current,
        "checkpoint_id": l.checkpoint_id(epoch).map(hex::encode),
        "snapshot_anchor": l.snapshot_anchor(epoch).map(hex::encode),
        "eligible_weight": weight,
        "tally": {"count": tally.count, "weight": tally.weight},
        "participation_ppm": (weight > 0).then(|| u128::from(tally.weight) * 1_000_000 / u128::from(weight)).map(|x| x as u64),
    }))
}

fn bond_json(n: &Node, p: &Value) -> Result<Value, String> {
    let c = hex64_value(p.get("commitment").unwrap_or(&Value::Null), "commitment")?;
    let b = n.chain().ledger().bond(&c).ok_or("unknown bond commitment on the best chain")?;
    Ok(bond_record_json(b, n.chain().ledger().stake_epoch_of(n.height() + 1)))
}

/// A registry entry. An open-ended bond (stake statement v3) has no unlock or exit epoch in the
/// registry (`unlock_epoch` and `exit_epoch` are null, `open` true): its end is its owner's
/// unbond request, which names only the end tag, so the registry entry stays `active`.
fn bond_record_json(b: &z0_ledger::stake::BondRecord, epoch: u64) -> Value {
    let open = b.unlock_epoch == z0_stake::OPEN_UNLOCK_EPOCH;
    let status = if epoch < b.activation_epoch {
        "pending"
    } else if epoch < b.unlock_epoch {
        "active"
    } else if epoch < b.exit_epoch() {
        "locked"
    } else {
        "exitable"
    };
    json!({
        "commitment": hex::encode(b.commitment),
        "denomination": b.denomination,
        "term_epochs": b.term_epochs,
        "open": open,
        "creation_epoch": b.creation_epoch,
        "activation_epoch": b.activation_epoch,
        "unlock_epoch": (!open).then_some(b.unlock_epoch),
        "exit_epoch": (!open).then(|| b.exit_epoch()),
        "height": b.height,
        "status": status,
    })
}

fn unbond_totals_json(l: &z0_ledger::Ledger) -> Value {
    json!(l
        .unbond_totals()
        .iter()
        .map(|(e, n, w)| json!({"epoch": e, "count": n, "weight": w, "leaves_epoch": e + 1, "exit_epoch": e + 1 + z0_stake::UNLOCK_LAG_EPOCHS}))
        .collect::<Vec<_>>())
}

fn unbond_record_json(l: &z0_ledger::Ledger, u: &z0_ledger::UnbondRecord) -> Value {
    json!({
        "end_tag": hex::encode(u.end_tag),
        "denomination": u.denomination,
        "request_epoch": u.request_epoch,
        "leave_epoch": u.leave_epoch,
        "exit_epoch": u.exit_epoch(),
        "height": u.height,
        "exited": l.is_exited(&u.end_tag),
    })
}

/// `getunbond` {end_tag}: the unbond request of an end tag (a bond's exit tag) on the best
/// chain, or null; with `slashed`.
fn unbond_json(n: &Node, p: &Value) -> Result<Value, String> {
    let tag = hex64_value(p.get("end_tag").unwrap_or(&Value::Null), "end_tag")?;
    let l = n.chain().ledger();
    Ok(match l.unbond_request(&tag) {
        None => json!({"end_tag": hex::encode(tag), "requested": false, "slashed": l.is_slashed(&tag)}),
        Some(u) => {
            let mut v = unbond_record_json(l, u);
            v["requested"] = json!(true);
            v["slashed"] = json!(l.is_slashed(&tag));
            v
        }
    })
}

/// `getendedset` {epoch?}: the ended set of `epoch` (default: the next block's), sorted, and its
/// root: what an attestation or registration of that epoch proves non-membership in. Epochs
/// after the next block's epoch + 1 are refused (requests of the epochs before may still come).
fn ended_set_json(n: &Node, p: &Value) -> Result<Value, String> {
    let l = n.chain().ledger();
    if !l.stake_params().open_bonds() {
        return Err("this chain has no open-ended bonds (stake statement v3)".into());
    }
    let current = l.stake_epoch_of(n.height() + 1);
    let epoch = height_param(p, "epoch")?.unwrap_or(current);
    if epoch > current + 1 {
        return Err(format!("epoch {epoch} is after the next epoch ({})", current + 1));
    }
    let tags = l.ended_tags(epoch);
    Ok(json!({
        "epoch": epoch,
        "final": epoch <= current,
        "root": hex::encode(l.ended_root(epoch)),
        "count": tags.len(),
        "tags": tags.iter().map(hex::encode).collect::<Vec<_>>(),
    }))
}

/// `getunbonds` {from?, count?}: the unbond requests in block order, `count` <= 1000.
fn unbonds_json(n: &Node, p: &Value) -> Result<Value, String> {
    let l = n.chain().ledger();
    let from = height_param(p, "from")?.unwrap_or(0) as usize;
    let count = height_param(p, "count")?.unwrap_or(1000).clamp(1, 1000) as usize;
    let all = l.unbonds();
    let list: Vec<Value> = all.iter().skip(from).take(count).map(|u| unbond_record_json(l, u)).collect();
    Ok(json!({"total": all.len(), "from": from, "unbonds": list, "totals": unbond_totals_json(l)}))
}

/// `getbonds` {from?, count?}: the public registry in creation order, `count` <= 1000.
fn bonds_json(n: &Node, p: &Value) -> Result<Value, String> {
    let from = height_param(p, "from")?.unwrap_or(0) as usize;
    let count = height_param(p, "count")?.unwrap_or(1000).clamp(1, 1000) as usize;
    let all = n.chain().ledger().bonds();
    let epoch = n.chain().ledger().stake_epoch_of(n.height() + 1);
    let list: Vec<Value> = all.iter().skip(from).take(count).map(|b| bond_record_json(b, epoch)).collect();
    Ok(json!({
        "total": all.len(),
        "from": from,
        "bonds": list,
        "slashed": n.chain().ledger().slashes().iter().map(|s| hex::encode(s.exit_tag)).collect::<Vec<_>>(),
        "unbond_requests": n.chain().ledger().unbonds().len(),
        "unbond_totals": unbond_totals_json(n.chain().ledger()),
    }))
}

/// `getvote` {vote_nullifier}: the accepted attestation on the best chain, or null.
fn vote_json(n: &Node, p: &Value) -> Result<Value, String> {
    let v = hex64_value(p.get("vote_nullifier").unwrap_or(&Value::Null), "vote_nullifier")?;
    Ok(match n.chain().ledger().vote(&v) {
        None => Value::Null,
        Some(r) => json!({
            "epoch": r.epoch,
            "denomination": r.denomination,
            "checkpoint_id": hex::encode(r.checkpoint_id),
            "claim_amount": r.claim_amount,
            "claim_commitment": hex::encode(r.claim_commitment),
            "height": r.height,
        }),
    })
}

/// `submitbond` / `submitexit` / `submitattestation` / `submitevidence`. With a network, the
/// admitted transaction is relayed (`Network::announce_stake`: stem, or fluff for evidence).
fn submit_stake(node: &Mutex<Node>, kind: StakeKind, p: &Value, net: Option<&Network>) -> Result<Value, String> {
    let (statement, proof) = match (kind, p.get("statement_hex")) {
        (StakeKind::Evidence, None) => (
            frame_pair(&hex_param(p, "first_statement_hex")?, &hex_param(p, "second_statement_hex")?),
            frame_pair(&hex_param(p, "first_proof_hex")?, &hex_param(p, "second_proof_hex")?),
        ),
        (StakeKind::RegistryUpdate, _) => (hex_param(p, "update_hex")?, vec![]),
        _ => (hex_param(p, "statement_hex")?, hex_param(p, "proof_hex")?),
    };
    let reference_height = match kind {
        StakeKind::BondCreate | StakeKind::BondExit | StakeKind::Unbond => height_param(p, "reference_height")?.ok_or("missing reference_height")?,
        _ => 0,
    };
    // Stake proof suite (AG-1): absent = suite 1 (`staking_proofs` / dev-native).
    let proof_suite = match p.get("proof_suite") {
        None | Some(Value::Null) => z0_ledger::DEFAULT_STAKE_PROOF_SUITE,
        Some(v) => v.as_u64().and_then(|s| u16::try_from(s).ok()).ok_or("proof_suite must be a suite id")?,
    };
    let tx = StakeTx { kind, statement, proof, reference_height, proof_suite };
    // The proof is verified without the node lock.
    let (id, s) = crate::node::submit_stake(node, tx.clone()).map_err(|e| format!("refused: {e}"))?;
    if let Some(net) = net {
        net.announce_stake(id, &tx);
    }
    Ok(json!({"id": hex::encode(id), "kind": kind.name(), "epoch": s.epoch, "claim_amount": s.claim_amount, "fee": s.fee}))
}

/// `getinfo` `peers`: connection counts.
fn peer_counts(net: &Network) -> Value {
    let peers = net.peers();
    let outbound = peers.iter().filter(|p| p.outbound).count();
    json!({"count": peers.len(), "inbound": peers.len() - outbound, "outbound": outbound})
}

/// `getpeerinfo`: the connections, without the addresses of inbound peers (only an outbound
/// peer's configured address, as written in z0d.json, is shown).
fn peer_info(net: Option<&Network>) -> Value {
    let Some(net) = net else { return json!({"p2p": false, "count": 0, "inbound": 0, "outbound": 0, "peers": []}) };
    let list: Vec<Value> = net
        .peers()
        .iter()
        .map(|p| match p.outbound {
            true => json!({"direction": "outbound", "address": p.target}),
            false => json!({"direction": "inbound"}),
        })
        .collect();
    let mut v = peer_counts(net);
    v["p2p"] = json!(true);
    v["peers"] = json!(list);
    v
}

/// Handle one request against the node (transport-independent, used by tests directly).
pub fn handle(node: &Mutex<Node>, request: &Value) -> Value {
    handle_with(node, request, None)
}

/// As `handle`, relaying blocks accepted via `submitblock` to `net` peers.
pub fn handle_with(node: &Mutex<Node>, request: &Value, net: Option<&Network>) -> Value {
    let params = request.get("params").cloned().unwrap_or(json!({}));
    let result: Result<Value, String> = match request.get("method").and_then(Value::as_str) {
        Some("getinfo") => {
            // Peer counts first: never hold the node lock while taking the peer list.
            let peers = net.map(peer_counts);
            let n = node.lock().unwrap();
            Ok(json!({
                "network": n.params().network,
                "version": version(),
                "profile": crate::profile::Profile::of(n.params()).ok().map(|p| p.name()),
                "chain_id": hex::encode(n.params().chain().chain_id),
                "protocol_version": n.params().chain().protocol_version,
                "height": n.height(),
                "tip": hex::encode(n.chain().ledger().tip_id()),
                "family_blocks": n.chain().tip_family_blocks(),
                // Names of `family_blocks` entries, in the same order.
                "family_names": n.chain().work_params().families.iter().map(|f| family_name(f.family)).collect::<Vec<_>>(),
                // Spacing rule: the chain aims at `block_target_seconds` overall; each family at
                // that times the families active in the last 2880 blocks (`family_spacing_seconds`).
                "block_target_seconds": n.chain().work_params().block_spacing,
                "active_families": n.chain().tip_active_families(),
                "family_spacing_seconds": n.chain().tip_family_spacing(),
                // P2P connections (null when this RPC is not attached to a network).
                "peers": peers,
                "genesis_time": n.params().genesis_time,
                // In force for the next block (genesis plus applied registry updates).
                "quantus_treasury_preimage": hex::encode(n.chain().tip_registry().treasury.quantus_rewards_preimage),
                "sha256d_treasury_script": hex::encode(&n.chain().tip_registry().treasury.sha256d_script),
                "aux_chain_id": n.chain().work_params().aux_chain_id,
                "payments": n.payments_enabled(),
                "mempool": n.mempool().len(),
                "finalized_height": n.finalized_height(),
                "payment_window": n.chain().ledger().params().payment_window,
                "anchor_window": n.chain().ledger().params().anchor_window,
                "validation_tag": hex::encode(n.chain().ledger().params().validation_tag),
                // Protocol versions and their activation heights (mainnet-plan phase 5).
                "protocol_activations": n.params().protocol_activations(),
                // Note version of this chain (2, or 3: subaddress tags, burns, address registry),
                // and the registry rules (null: no registry).
                "note_version": n.chain().ledger().note_version(),
                "registry": n.chain().ledger().registry_params().map(|r| json!({"activation_height": r.activation_height, "burn": r.burn, "max_per_block": r.max_per_block})),
                // S1 information only: attesting weight per checkpoint does not finalize anything.
                "staking": {
                    "enabled": n.stake_enabled(),
                    "epoch": n.chain().ledger().stake_epoch_of(n.height()),
                    "eligible_weight": n.chain().ledger().eligible_weight(n.chain().ledger().stake_epoch_of(n.height() + 1)),
                    "tallies": n.chain().ledger().tallies().iter().rev().take(8).map(|(e, t)| json!({"epoch": e, "count": t.count, "weight": t.weight})).collect::<Vec<_>>(),
                    "pool": n.stake_pool().len(),
                },
                "finality": finality_json(&n),
            }))
        }
        Some("getblockcount") => Ok(json!(node.lock().unwrap().height())),
        Some("reconsiderblock") => (|| {
            let cleared = if params.get("all").and_then(Value::as_bool) == Some(true) {
                node.lock().unwrap().reconsider(None)
            } else {
                let id = hex64_value(params.get("block").unwrap_or(&Value::Null), "block")?;
                node.lock().unwrap().reconsider(Some(&id))
            };
            Ok(json!({ "cleared": cleared }))
        })(),
        // Payment proof suites (AG-1): which suites the next block accepts, with their pinned
        // key digests (a wallet compares its key manifest before proving; DESIGN 17.2).
        // Stake proof suites >= 2 (AG-1): which the next block accepts, with their pinned key
        // manifests (a wallet's sa2 prover compares its manifest before proving).
        Some("getstakesuites") => {
            let n = node.lock().unwrap();
            Ok(crate::stake_suites::suites_json(n.stake_suites(), n.height() + 1))
        }
        Some("getpaymentsuites") => {
            let n = node.lock().unwrap();
            let next = n.height() + 1;
            let pv = n.chain().ledger().params().protocol_version;
            let mut suites = vec![json!({
                "suite": z0_ledger::DEFAULT_PROOF_SUITE,
                "name": "OpenVM",
                "kind": "openvm",
                "protocol_version": pv,
                "activation_height": 0,
                "sunset_height": Value::Null,
                "digest": n.params().payments.as_ref().map(|p| p.vk_sha3_512.trim().to_ascii_lowercase()),
                "active_next": n.suite1_enabled(),
            })];
            for s in n.payment_suites() {
                suites.push(json!({
                    "suite": s.suite,
                    "name": s.name,
                    "kind": s.kind,
                    "protocol_version": s.protocol_version,
                    "activation_height": s.activation_height,
                    "sunset_height": s.sunset_height,
                    "manifest_sha3_512": s.manifest_sha3_512,
                    "params_id": s.params_id,
                    "active_next": s.active_at(next),
                }));
            }
            Ok(json!({ "next_height": next, "suites": suites }))
        }
        Some("getblocks") => get_blocks_limited(node, &params, LOCAL_GETBLOCKS).map(|(v, _)| v),
        Some(m @ ("getanchors" | "getnotepath" | "getoriginpath" | "getpaymentcontext" | "getspendwitness" | "isspent")) => {
            let n = node.lock().unwrap();
            witness_method(&n, m, &params).unwrap_or_else(|| Err("unknown method".into()))
        }
        Some("getblocktemplate") => (|| {
            let fam = family(params.get("family").and_then(Value::as_str).unwrap_or("")).ok_or("family must be sha256d, qpow or scrypt")?;
            // Dev networks pay a payout name by default; main and test need a payout.
            let default_payout = if n_is_dev(node) { Some("z0-dev") } else { None };
            let payout = params.get("payout").and_then(Value::as_str).or(default_payout).ok_or("payout is required: a z0 address or a hex recipient capability")?;
            // A z0 address, a hex `RecipientCapability` (a wallet's receive identity) or, on
            // dev networks, a label.
            if payout.len() > z0_address::MAX_ADDRESS_CHARS + 64 {
                return Err("payout too long".to_string());
            }
            if !crate::node::is_address_text(payout)
                && payout.len() > 128
                && (payout.len() > 2 * z0_relation::MAX_CAPABILITY_BYTES || hex::decode(payout).is_err())
            {
                return Err("payout must be a z0 address, a hex recipient capability or a label of at most 128 bytes".to_string());
            }
            let declared = anchors_param(&params)?;
            let t = node.lock().unwrap().template_anchored(fam, payout, &declared, now()).map_err(|e| format!("{e:?}"))?;
            let mut relay = Vec::new();
            z0_mining::relay::encode_batches(&t.relay, &mut relay);
            Ok(json!({
                "relay_hex": hex::encode(relay),
                "anchors": t.declared.iter().map(|(k, c)| json!({"kind": if *k == 0 { "parent" } else { "cochild" }, "chain": c})).collect::<Vec<_>>(),
                "height": t.height,
                "header_hex": hex::encode(t.header.to_bytes()),
                "body_hex": hex::encode(t.body_bytes()),
                "stake": t.stake.len(),
                "commitment_hex": hex::encode(t.commitment),
                "target_hex": hex::encode(t.target_be),
            }))
        })(),
        Some("submitparentheaders") => (|| {
            let chain = params.get("chain").and_then(Value::as_u64).and_then(|c| u8::try_from(c).ok()).ok_or("chain must be a registry id")?;
            let list = params.get("headers_hex").and_then(Value::as_array).ok_or("headers_hex must be an array")?;
            if list.len() > 2048 {
                return Err("at most 2048 headers per call".to_string());
            }
            let headers = list
                .iter()
                .map(|h| h.as_str().and_then(|s| hex::decode(s).ok()).ok_or("headers_hex entries must be hex"))
                .collect::<Result<Vec<_>, _>>()?;
            let (accepted, refused) = node.lock().unwrap().submit_parent_headers(chain, headers);
            Ok(json!({"accepted": accepted, "refused": refused}))
        })(),
        Some("getanchorstate") => Ok(anchor_state(&node.lock().unwrap())),
        Some("submitblock") => (|| {
            let header = hex_param(&params, "header_hex")?;
            let seal = hex_param(&params, "seal_hex")?;
            let body = hex_param(&params, "body_hex")?;
            let outcome = node.lock().unwrap().submit(&header, &seal, &body, now());
            if let (Ok(_), Some(net)) = (&outcome, net) {
                net.relay(&StoredBlock { header: header.clone(), seal: seal.clone(), body: body.clone() }, None);
            }
            match outcome {
                Ok(Submitted::Extended) => Ok(json!("extended")),
                Ok(Submitted::SideBranch) => Ok(json!("side_branch")),
                Ok(Submitted::Reorganized) => Ok(json!("reorganized")),
                Ok(Submitted::ReorgRejected(e)) => Ok(json!(format!("reorg_rejected: {e:?}"))),
                Err(NodeError::Rejected(e)) => Err(format!("rejected: {e:?}")),
                Err(e) => Err(format!("{e:?}")),
            }
        })(),
        Some("submitpayment") => (|| {
            let statement = hex_param(&params, "statement_hex")?;
            let proof = hex_param(&params, "proof_hex")?;
            let reference = match params.get("reference_height") {
                None | Some(Value::Null) => None,
                Some(v) => Some(v.as_u64().ok_or("reference_height must be a height")?),
            };
            let suite = match params.get("proof_suite") {
                None | Some(Value::Null) => z0_ledger::DEFAULT_PROOF_SUITE,
                Some(v) => v.as_u64().and_then(|s| u16::try_from(s).ok()).ok_or("proof_suite must be a suite id")?,
            };
            let (id, context) = submit_payment(node, statement.clone(), proof.clone(), reference, suite).map_err(|e| format!("refused: {e}"))?;
            let r = context.parent_height;
            if let Some(net) = net {
                // Dandelion: our own payment starts on the stem (docs/privacy.md).
                net.announce_payment(id, &statement, &proof, r, suite);
            }
            let window = node.lock().unwrap().chain().ledger().params().payment_window;
            Ok(json!({
                "id": hex::encode(id),
                "reference_height": r,
                "valid_until_height": r + window + 1,
            }))
        })(),
        Some("getstakinginfo") => Ok(staking_info(&node.lock().unwrap())),
        Some("getepochinfo") => epoch_info(&node.lock().unwrap(), &params),
        Some("getpeerinfo") => Ok(peer_info(net)),
        Some("getbond") => bond_json(&node.lock().unwrap(), &params),
        Some("getbonds") => bonds_json(&node.lock().unwrap(), &params),
        Some("getvote") => vote_json(&node.lock().unwrap(), &params),
        Some("submitbond") => submit_stake(node, StakeKind::BondCreate, &params, net),
        Some("submitexit") => submit_stake(node, StakeKind::BondExit, &params, net),
        Some("submitunbond") => submit_stake(node, StakeKind::Unbond, &params, net),
        Some("getunbond") => unbond_json(&node.lock().unwrap(), &params),
        Some("getunbonds") => unbonds_json(&node.lock().unwrap(), &params),
        Some("getendedset") => ended_set_json(&node.lock().unwrap(), &params),
        Some("submitattestation") => submit_stake(node, StakeKind::Attestation, &params, net),
        Some("submitevidence") => submit_stake(node, StakeKind::Evidence, &params, net),
        Some("getfinality") => Ok(finality_json(&node.lock().unwrap())),
        Some("getcheckpoint") => checkpoint_json(&node.lock().unwrap(), &params),
        Some("getvotekeys") => vote_keys_json(&node.lock().unwrap(), &params),
        Some("getvotetarget") => {
            let n = node.lock().unwrap();
            let chain = n.params().chain().chain_id;
            Ok(n.chain().ledger().vote_target().map(|t| link_json(&t, &chain)).unwrap_or(Value::Null))
        }
        Some("submitvote") => submit_vote(node, &params, net),
        Some("submitvoteevidence") => submit_stake(node, StakeKind::VoteEvidence, &params, net),
        Some("submitregistryupdate") => submit_stake(node, StakeKind::RegistryUpdate, &params, net),
        Some("getmempool") => {
            let n = node.lock().unwrap();
            let pool = n.mempool();
            Ok(json!({
                "count": pool.len(),
                "bytes": pool.bytes(),
                "ids": pool.ids().iter().map(hex::encode).collect::<Vec<_>>(),
                "entries": pool.entries().iter().map(|(id, r)| json!({"id": hex::encode(id), "reference_height": r})).collect::<Vec<_>>(),
            }))
        }
        Some(m @ ("getsupply" | "gettxstatus" | "getblockinfo" | "getblocksummary" | "getissuance" | "getdevfund" | "getburns" | "getregistrybucket" | "getregistry" | "resolveaddress")) => {
            crate::explorer::method(&node.lock().unwrap(), m, &params).unwrap_or_else(|| Err("unknown method".into()))
        }
        _ => Err("unknown method".into()),
    };
    match result {
        Ok(v) => json!({ "result": v }),
        Err(e) => json!({ "error": e }),
    }
}

/// Largest RPC request on a node without payments.
pub const MAX_REQUEST: u64 = 64 * 1024 * 1024;
/// Largest RPC request on a node with payments (a hex 512 MiB proof plus its statement).
pub const MAX_REQUEST_PAYMENTS: u64 = 1536 * 1024 * 1024;

/// Compare a presented `Authorization` value with the expected one in time independent of
/// where they differ (the length is not secret).
pub fn token_matches(presented: &str, expected: &str) -> bool {
    let (a, b) = (presented.as_bytes(), expected.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Serve HTTP on `addr` until the process exits. Oversized requests are refused.
pub fn serve(node: Arc<Mutex<Node>>, addr: &str, token: String) -> std::io::Result<()> {
    serve_with(node, addr, token, None)
}

/// As `serve`, relaying RPC-submitted blocks to `net` peers.
pub fn serve_with(node: Arc<Mutex<Node>>, addr: &str, token: String, net: Option<Network>) -> std::io::Result<()> {
    let server = tiny_http::Server::http(addr).map_err(std::io::Error::other)?;
    let expected = format!("Bearer {token}");
    let max_request = if node.lock().unwrap().payments_enabled() { MAX_REQUEST_PAYMENTS } else { MAX_REQUEST };
    for mut req in server.incoming_requests() {
        let authed = req.headers().iter().any(|h| h.field.equiv("Authorization") && token_matches(h.value.as_str(), &expected));
        let response = if !authed {
            json!({"error": "unauthorized"})
        } else if req.body_length().unwrap_or(0) as u64 > max_request {
            json!({"error": "request too large"})
        } else {
            let mut body = Vec::new();
            match std::io::Read::read_to_end(&mut req.as_reader(), &mut body).ok().and_then(|_| serde_json::from_slice::<Value>(&body).ok()) {
                Some(request) => handle_with(&node, &request, net.as_ref()),
                None => json!({"error": "bad request"}),
            }
        };
        let status = if response.get("error") == Some(&json!("unauthorized")) { 401 } else { 200 };
        let _ = req.respond(tiny_http::Response::from_string(response.to_string()).with_status_code(status));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Staking-checkpoint finality (S2a): getfinality, getcheckpoint, getvotekeys, getvotetarget,
// submitvote, submitvoteevidence. A voter (the wallet's stake daemon or a light z0-voter) needs
// only these plus getstakinginfo (attestation context) and the bond path for registrations.
// ---------------------------------------------------------------------------------------------

fn link_json(l: &VoteLink, chain: &[u8; 32]) -> Value {
    json!({
        "sig_suite": l.sig_suite,
        "period": l.period,
        "source_slot": l.source_slot,
        "source_id": hex::encode(l.source_id),
        "target_slot": l.target_slot,
        "target_id": hex::encode(l.target_id),
        "link_hex": hex::encode(l.to_bytes()),
        "message_hex": hex::encode(l.message(chain)),
    })
}

/// The finality summary of `getinfo` and `getfinality`.
pub fn finality_json(n: &Node) -> Value {
    let l = n.chain().ledger();
    let Some(p) = l.finality_params() else {
        return json!({"enabled": false, "mode": "depth", "finalized_height": n.finalized_height(), "finality_depth": n.params().finality_depth});
    };
    let tip = l.tip_height();
    let next = tip + 1;
    let f_ckpt = l.checkpoint_final_height();
    let f_depth = n.params().finality_depth.map(|d| tip.saturating_sub(d));
    let mode = match (f_ckpt, f_depth) {
        (Some(c), Some(d)) if c >= d => "checkpoint",
        (Some(_), None) => "checkpoint",
        _ => "depth",
    };
    let period = p.period_of(next);
    let lead = p.registration_lead();
    let registration: Vec<Value> = (period + 1..=period + lead)
        .filter(|q| p.period_votes(*q))
        .map(|q| {
            let k = p.key_period_blocks;
            json!({
                "period": q,
                "duty_id": hex::encode(z0_ledger::finality::session_key_duty_id(q)),
                "first_height": q.saturating_sub(lead) * k,
                "last_height": q * k - 1,
                // A registration proven now (this epoch's context) must be mined by here.
                "deadline_height": (q * k - 1).min((l.stake_epoch_of(next) + 1) * l.stake_epoch_blocks() - 1),
                "registered": l.vote_keys(q).len(),
            })
        })
        .collect();
    json!({
        "enabled": true,
        "active": p.active_at(next),
        "params": crate::params::FinalityPins::from(*p),
        "tip_height": tip,
        "mode": mode,
        "justified_slot": l.justified_slot(),
        "justified_height": l.justified_slot().and_then(|s| p.slot_height(s)),
        "final_slot": l.final_slot(),
        "checkpoint_final_height": f_ckpt,
        "depth_final_height": f_depth,
        "finalized_height": n.finalized_height(),
        "period": period,
        "period_keys": l.vote_keys(period).len(),
        "denominator": l.vote_denominator(period),
        "vote_target": l.vote_target().map(|t| link_json(&t, &n.params().chain().chain_id)),
        "registration": registration,
        "vote_pool": n.vote_pool().len(),
    })
}

fn checkpoint_json(n: &Node, p: &Value) -> Result<Value, String> {
    let l = n.chain().ledger();
    let f = l.finality_params().ok_or("finality is not configured on this network")?;
    let slot = match height_param(p, "slot")? {
        Some(s) => s,
        None => l.final_slot().unwrap_or(f.root_slot()),
    };
    let height = f.slot_height(slot).ok_or("slot out of range")?;
    let id = l.slot_checkpoint_id(slot);
    let justified = slot == f.root_slot() || l.justified_slots().iter().any(|(s, _)| *s == slot);
    let links: Vec<Value> = l
        .link_tallies()
        .into_iter()
        .filter(|((s, t), _)| *s == slot || *t == slot)
        .map(|((s, t), tally)| {
            let period = f.period_of(t * f.checkpoint_interval);
            let total = l.vote_denominator(period);
            json!({"source_slot": s, "target_slot": t, "period": period, "weight": tally.weight, "count": tally.count, "denominator": total, "quorum": f.is_quorum(tally.weight, total)})
        })
        .collect();
    Ok(json!({
        "slot": slot,
        "height": height,
        "block_id": l.block_at(height).map(hex::encode),
        "checkpoint_id": id.map(hex::encode),
        "justified": justified,
        "justified_by_height": l.justified_slots().iter().find(|(s, _)| *s == slot).map(|(_, h)| *h),
        "final": l.final_slot().is_some_and(|f| slot <= f) && justified,
        "links": links,
    }))
}

fn vote_keys_json(n: &Node, p: &Value) -> Result<Value, String> {
    let l = n.chain().ledger();
    let f = l.finality_params().ok_or("finality is not configured on this network")?;
    let period = height_param(p, "period")?.unwrap_or(f.period_of(l.tip_height() + 1));
    let with_keys = p.get("public_keys").and_then(Value::as_bool).unwrap_or(false);
    let keys: Vec<Value> = l
        .vote_keys(period)
        .into_iter()
        .map(|k| {
            let mut v = json!({"index": k.index, "key_id": hex::encode(k.key_id), "denomination": k.denomination, "height": k.height, "ejected": k.ejected});
            if with_keys {
                v["public_key"] = json!(hex::encode(&k.public_key));
            }
            v
        })
        .collect();
    Ok(json!({"period": period, "denominator": l.vote_denominator(period), "keys": keys}))
}

/// `submitvote` {link_hex, key_index, signature_hex} (one vote) or {statement_hex} (a kind 5
/// batch, split into single votes). Each vote is admitted on its own and relayed on the stem.
fn submit_vote(node: &Mutex<Node>, p: &Value, net: Option<&Network>) -> Result<Value, String> {
    let batch = match p.get("statement_hex") {
        Some(_) => VoteBatch::from_bytes(&hex_param(p, "statement_hex")?).ok_or("statement_hex: not a canonical vote batch")?,
        None => {
            let link = VoteLink::from_bytes(&hex_param(p, "link_hex")?).ok_or("link_hex: bad vote link")?;
            let index = p.get("key_index").and_then(Value::as_u64).and_then(|i| u32::try_from(i).ok()).ok_or("missing key_index")?;
            VoteBatch::single(link, index, hex_param(p, "signature_hex")?)
        }
    };
    let mut results = vec![];
    for (index, signature) in batch.entries {
        let tx = VoteBatch::single(batch.link, index, signature).to_tx();
        let admitted = {
            let mut n = node.lock().unwrap();
            // Idempotent for the voter: a key that already has a valid pooled vote for this
            // link (the same vote again, or a re-signed copy) gets that vote back, not a
            // refusal. It is not relayed again (it was when it was admitted).
            match n.submit_stake(tx.clone()) {
                Err(StakeRefusal::Duplicate) => match n.pooled_vote(&batch.link, index) {
                    Some((id, weight)) => Err(Ok((id, weight))),
                    None => Err(Err(StakeRefusal::Duplicate)),
                },
                Err(e) => Err(Err(e)),
                Ok(v) => Ok(v),
            }
        };
        match admitted {
            Ok((id, s)) => {
                if let Some(net) = net {
                    net.announce_stake(id, &tx);
                }
                results.push(json!({"key_index": index, "id": hex::encode(id), "weight": s.denomination}));
            }
            Err(Ok((id, weight))) => results.push(json!({"key_index": index, "id": hex::encode(id), "weight": weight, "already_pending": true})),
            Err(Err(e)) => results.push(json!({"key_index": index, "error": format!("refused: {e}")})),
        }
    }
    if results.len() == 1 {
        if let Some(e) = results[0].get("error").and_then(Value::as_str) {
            return Err(e.to_string());
        }
        return Ok(results.remove(0));
    }
    Ok(json!({"votes": results}))
}

/// `getblocktemplate` `anchors`: [{kind: "parent" | "cochild", chain}] -> (kind, chain).
fn anchors_param(params: &Value) -> Result<Vec<(u8, u8)>, String> {
    let Some(list) = params.get("anchors").filter(|v| !v.is_null()) else { return Ok(vec![]) };
    let list = list.as_array().ok_or("anchors must be an array")?;
    if list.len() > z0_mining::anchor::MAX_ANCHORS {
        return Err("too many anchors".into());
    }
    list.iter()
        .map(|a| {
            let kind = match a.get("kind").and_then(Value::as_str) {
                Some("parent") => 0,
                Some("cochild") => 1,
                _ => return Err("anchor kind must be parent or cochild".to_string()),
            };
            let chain = a.get("chain").and_then(Value::as_u64).and_then(|c| u8::try_from(c).ok()).ok_or("anchor chain must be a registry id")?;
            Ok((kind, chain))
        })
        .collect()
}

/// `getanchorstate`: the registry and each chain's relayed best tip on the current z0 tip.
pub fn anchor_state(n: &Node) -> Value {
    let registry = n.chain().tip_registry();
    let Some(p) = registry.anchoring.as_deref() else { return json!({"enabled": false}) };
    let tip = n.chain().ledger().tip_id();
    let next = n.height() + 1;
    let chains: Vec<Value> = p
        .chains
        .iter()
        .map(|c| {
            let (hash, node) = n.chain().relay_tip(&tip, c.id).map(|(h, nd)| (h, Some(nd.clone()))).unwrap_or((c.checkpoint.hash, None));
            let mut display = hash;
            // Quantus hashes are shown in their own (raw) order, Bitcoin-family ones reversed.
            if !matches!(c.format, z0_mining::registry::HeaderFormat::QuantusSubstrate) {
                display.reverse();
            }
            json!({
                "id": c.id,
                "name": c.name,
                "ticker": c.ticker,
                "families": c.families.iter().map(|f| family_name(*f)).collect::<Vec<_>>(),
                "parent": c.positions.parent,
                "cochild_aux_chain_id": c.positions.cochild,
                "active": c.active_at(next),
                "implemented": c.unimplemented().is_none(),
                "tip_hash": hex::encode(display),
                "tip_height": node.as_ref().map(|x| x.height),
                "tip_time": node.as_ref().map(|x| x.time),
                // DigiByte: the bits of the chain's first family's algo (SHA256d or scrypt).
                "next_bits": n.chain().relay_required_bits(c.id, &hash, if c.families.first() == Some(&ProofFamily::Sha256dAuxPow) { 0x200 } else { 0 }).map(|b| format!("{b:08x}")),
                "freshness_n": c.freshness_n,
                "max_tip_age": c.max_tip_age,
                "treasury_script_hex": hex::encode(&c.treasury.script),
                "treasury_share_ppm": c.treasury.share_ppm,
                "bip34": c.bip34,
                "pooled_headers": n.pooled_relay_headers(c.id),
            })
        })
        .collect();
    json!({"enabled": true, "required_from": p.required_from, "dev_qpow_unanchored": p.dev_qpow_unanchored, "next_height": next, "chains": chains})
}

/// The reward openings of a stored block as RPC serves them: always the full openings (with the
/// recipient capability), also on a note version 3 chain whose blocks carry the compact forms.
/// A wallet scans them the same way on every network.
fn full_reward_openings(ledger: &z0_ledger::Ledger, openings: &[Vec<u8>]) -> Vec<String> {
    let full = ledger.expand_reward_openings(openings).unwrap_or_else(|_| openings.to_vec());
    full.iter().map(hex::encode).collect()
}
