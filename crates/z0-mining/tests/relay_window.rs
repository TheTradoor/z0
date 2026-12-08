//! The relay window (R2w): a relayed parent header must lie within `RELAY_WINDOW` of the
//! highest relayed header and of the best tip, and what lies below is dropped.

use std::collections::HashSet;

use z0_mining::auxpow::PowHash;
use z0_mining::header::sha256d;
use z0_mining::parents::ProofFamily;
use z0_mining::registry::*;
use z0_mining::relay::{compact_to_target, BranchRelay, RelayBatch, RelayError, RelayNode, RelayStore, RELAY_LOOKBACK, RELAY_STORE_DEPTH, RELAY_WINDOW};
use z0_mining::U320;

const REG: u32 = 0x207f_ffff;
const HARD: u32 = 0x2000_ffff;
const ID: u8 = 1;
const CP: u64 = 1000;
const T0: u64 = 1_700_000_000;
/// A z0 header time later than every parent header of these tests.
const LATE: u64 = T0 + 50_000_000;
const W: u64 = RELAY_WINDOW;

fn header(prev: [u8; 32], salt: u8, time: u64, bits: u32) -> [u8; 80] {
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    h[4..36].copy_from_slice(&prev);
    h[36..68].copy_from_slice(&[salt; 32]);
    h[68..72].copy_from_slice(&(time as u32).to_le_bytes());
    h[72..76].copy_from_slice(&bits.to_le_bytes());
    let t = compact_to_target(bits).unwrap();
    for n in 0u32.. {
        h[76..80].copy_from_slice(&n.to_le_bytes());
        if U320::from_le_bytes(&PowHash::Sha256d.hash(&h)) <= t {
            break;
        }
    }
    h
}

fn params(difficulty: DifficultyRule, bits: u32) -> AnchorParams {
    let genesis = header([0; 32], 0, T0, REG);
    let chain = AnchorChain {
        id: ID,
        name: "T".into(),
        ticker: "T".into(),
        families: vec![ProofFamily::Sha256dAuxPow],
        positions: Positions { parent: true, cochild: None },
        activation: 0,
        deactivation: None,
        format: HeaderFormat::Bitcoin80(PowHash::Sha256d),
        difficulty,
        checkpoint: RelayCheckpoint { hash: sha256d(&genesis), height: CP, time: T0, bits, version: 0x2000_0000, cumulative_work: U320::from_u64(1_000_000), next_difficulty: None, history: vec![] },
        freshness_n: 20,
        max_tip_age: 7200,
        floor_target: compact_to_target(REG).unwrap(),
        max_headers_per_block: 64,
        treasury: AnchorTreasury { script: vec![0x51], share_ppm: 1_000_000, reduced: None, subsidy: None },
        bip34: true,
    };
    AnchorParams { chains: vec![chain], required_from: u64::MAX, dev_qpow_unanchored: false }
}

fn fixed() -> AnchorParams {
    params(DifficultyRule::Fixed { bits: REG }, REG)
}

/// `n` headers on `prev`, one second apart from `t0`.
fn headers(prev: [u8; 32], n: usize, t0: u64, salt: u8) -> Vec<[u8; 80]> {
    let mut out = Vec::with_capacity(n);
    let mut p = prev;
    for k in 0..n {
        let h = header(p, salt, t0 + k as u64, REG);
        p = sha256d(&h);
        out.push(h);
    }
    out
}

fn relay(p: &AnchorParams, store: &mut RelayStore, view: &BranchRelay, hs: &[[u8; 80]]) -> Result<BranchRelay, RelayError> {
    let mut v = view.clone();
    for part in hs.chunks(64) {
        v = v.apply(p, store, 1, LATE, 1, &[RelayBatch { chain: ID, headers: part.iter().map(|h| h.to_vec()).collect() }])?;
    }
    Ok(v)
}

fn hash_at(main: &[[u8; 80]], p: &AnchorParams, height: u64) -> [u8; 32] {
    if height == CP {
        p.chains[0].checkpoint.hash
    } else {
        sha256d(&main[(height - CP - 1) as usize])
    }
}

fn time_at(main: &[[u8; 80]], height: u64) -> u64 {
    u32::from_le_bytes(main[(height - CP - 1) as usize][68..72].try_into().unwrap()) as u64
}

#[test]
fn the_window_edge_is_the_same_at_every_flatten_phase() {
    let p = fixed();
    let c = &p.chains[0];
    let mut store = RelayStore::new(&p);
    let main = headers(c.checkpoint.hash, W as usize + 120, T0 + 1, 1);
    let mut view = relay(&p, &mut store, &BranchRelay::genesis(&p), &main[..W as usize + 40]).unwrap();
    let (mut too_deep, mut unknown) = (0, 0);
    // One header per block from here: the layers are flattened every 32 blocks, and the edge
    // is tested at each step in between.
    for step in 0..80u64 {
        let top = CP + W + 40 + step;
        assert_eq!(view.top(c), top);
        let edge = top - W;
        assert!(view.contains(c, &hash_at(&main, &p, edge)));
        assert!(!view.contains(c, &hash_at(&main, &p, edge - 1)));
        // A header on the lowest parent of the window is taken, one on the parent below is not.
        let inside = header(hash_at(&main, &p, edge), 7, time_at(&main, edge) + 1, REG);
        let after = relay(&p, &mut store, &view, &[inside]).unwrap();
        assert!(after.contains(c, &sha256d(&inside)));
        assert_eq!(after.top(c), top);
        let below = header(hash_at(&main, &p, edge - 1), 7, time_at(&main, edge - 1) + 1, REG);
        match relay(&p, &mut store, &view, &[below]).map(|_| ()) {
            Err(RelayError::TooDeep) => too_deep += 1,
            Err(RelayError::UnknownPrev) => unknown += 1,
            other => panic!("step {step}: {other:?}"),
        }
        // Relayed once and still inside the window: a duplicate. Below it: refused like any
        // header there, whether the view still holds it or not.
        assert_eq!(relay(&p, &mut store, &view, &[main[(edge - CP - 1) as usize]]).map(|_| ()), Err(RelayError::Duplicate));
        let old = relay(&p, &mut store, &view, &[main[(edge - CP - 3) as usize]]).map(|_| ());
        assert!(matches!(old, Err(RelayError::TooDeep | RelayError::UnknownPrev)), "step {step}: {old:?}");
        view = relay(&p, &mut store, &view, &[main[(top - CP) as usize]]).unwrap();
    }
    // Both phases were seen: the parent still held, and the parent already dropped.
    assert!(too_deep > 0 && unknown > 0, "{too_deep} {unknown}");
    // The checkpoint stays a member but nothing can be relayed on it any more.
    assert!(view.contains(c, &c.checkpoint.hash));
    let on_checkpoint = header(c.checkpoint.hash, 9, T0 + 5, REG);
    assert_eq!(relay(&p, &mut store, &view, &[on_checkpoint]).map(|_| ()), Err(RelayError::TooDeep));
}

#[test]
fn a_view_holds_one_window() {
    let p = fixed();
    let c = &p.chains[0];
    let mut store = RelayStore::new(&p);
    let main = headers(c.checkpoint.hash, 3 * W as usize, T0 + 1, 1);
    let mut view = BranchRelay::genesis(&p);
    let mut most = 0;
    for part in main.chunks(64) {
        view = relay(&p, &mut store, &view, part).unwrap();
        most = most.max(view.count_entries(&mut HashSet::new()));
    }
    // The window, plus what 32 blocks add before the layers are flattened.
    assert!(most as u64 <= W + 1 + 32 * 64, "{most}");
    assert!(view.count_entries(&mut HashSet::new()) as u64 >= W);
    assert_eq!(view.tip(0, c), sha256d(main.last().unwrap()));
    assert_eq!(view.top(c), CP + 3 * W);
}

#[test]
fn a_reorganisation_inside_the_window_is_followed() {
    let p = fixed();
    let c = &p.chains[0];
    let mut store = RelayStore::new(&p);
    let main = headers(c.checkpoint.hash, W as usize + 100, T0 + 1, 1);
    let view = relay(&p, &mut store, &BranchRelay::genesis(&p), &main).unwrap();
    let top = CP + W + 100;
    // The deepest branch point the window allows: W - 1 blocks of the old branch are replaced.
    let from = top - W;
    let fork = headers(hash_at(&main, &p, from), W as usize + 1, time_at(&main, from) + 1, 2);
    let after = relay(&p, &mut store, &view, &fork).unwrap();
    assert_eq!(after.tip(0, c), sha256d(fork.last().unwrap()));
    assert_eq!(after.top(c), top + 1);
    assert_eq!(store.get(ID, &after.tip(0, c)).unwrap().height, top + 1);
}

/// A header on `prev` with the bits the chain's rule asks for at `time`; cached in the store.
fn next(c: &AnchorChain, store: &mut RelayStore, prev: [u8; 32], time: u64, salt: u8) -> [u8; 80] {
    let bits = store.required_bits(c, &prev, 0x2000_0000, Some(time)).unwrap();
    let h = header(prev, salt, time, bits);
    store.prevalidate(c, &h).unwrap();
    h
}

#[test]
fn a_higher_lighter_branch_cannot_shut_out_the_tip() {
    // Bitcoin's retarget with a period of 4 blocks: on schedule (80 s apart) the difficulty
    // holds, a branch with slow timestamps drops to the limit within four periods.
    let p = params(DifficultyRule::Retarget { interval: 4, timespan: 240, pow_limit: REG, litecoin: false }, HARD);
    let c = &p.chains[0];
    let mut store = RelayStore::new(&p);
    let mut main = Vec::new();
    let mut prev = c.checkpoint.hash;
    for k in 0..60u64 {
        let h = next(c, &mut store, prev, T0 + 80 * (k + 1), 1);
        assert_eq!(u32::from_le_bytes(h[72..76].try_into().unwrap()), HARD);
        prev = sha256d(&h);
        main.push(h);
    }
    let tip = prev;
    let tip_height = CP + 60;
    let mut light = Vec::new();
    let mut prev = c.checkpoint.hash;
    for k in 0..(60 + W) {
        let h = next(c, &mut store, prev, T0 + 320 * (k + 1), 2);
        prev = sha256d(&h);
        light.push(h);
    }
    assert_eq!(u32::from_le_bytes(light[40][72..76].try_into().unwrap()), REG);
    assert!(store.get(ID, &prev).unwrap().work < store.get(ID, &tip).unwrap().work);

    let view = relay(&p, &mut store, &BranchRelay::genesis(&p), &main).unwrap();
    // The light branch may run W - 1 above the tip and no further.
    let reach = (60 + W - 1) as usize;
    let view = relay(&p, &mut store, &view, &light[..reach]).unwrap();
    assert_eq!(view.top(c), tip_height + W - 1);
    assert_eq!(view.tip(0, c), tip);
    assert_eq!(relay(&p, &mut store, &view, &light[reach..]).map(|_| ()), Err(RelayError::TooFarAhead));
    // The best branch still extends, and each of its blocks lets the light one go one further.
    let more = next(c, &mut store, tip, T0 + 80 * 61, 1);
    let view = relay(&p, &mut store, &view, &[more]).unwrap();
    assert_eq!(view.tip(0, c), sha256d(&more));
    let view = relay(&p, &mut store, &view, &light[reach..]).unwrap();
    assert_eq!(view.top(c), tip_height + W);
    assert_eq!(view.tip(0, c), sha256d(&more));
}

#[test]
fn the_store_drops_what_no_rule_reads() {
    let p = fixed();
    let c = &p.chains[0];
    let mut store = RelayStore::new(&p);
    let n = RELAY_STORE_DEPTH + 4_000;
    let main = headers(c.checkpoint.hash, n as usize, T0 + 1, 1);
    for h in &main {
        store.prevalidate(c, h).unwrap();
    }
    assert_eq!(store.count() as u64, n + 1);
    let top = CP + n;
    store.prune(ID, &c.checkpoint.hash, top);
    let floor = top - RELAY_STORE_DEPTH;
    assert_eq!(store.count() as u64, RELAY_STORE_DEPTH + 2);
    assert!(store.get(ID, &c.checkpoint.hash).is_some());
    assert!(store.get(ID, &hash_at(&main, &p, floor)).is_some());
    assert!(store.get(ID, &hash_at(&main, &p, floor - 1)).is_none());
    // It prunes in steps: a slightly higher top changes nothing.
    store.prune(ID, &c.checkpoint.hash, top + 1_000);
    assert_eq!(store.count() as u64, RELAY_STORE_DEPTH + 2);
    // Headers near the top validate as before; one on a dropped parent has no parent.
    let on_top = header(sha256d(main.last().unwrap()), 3, T0 + n + 1, REG);
    assert!(store.prevalidate(c, &on_top).is_ok());
    let on_dropped = header(hash_at(&main, &p, floor - 1), 3, T0 + n, REG);
    assert_eq!(store.prevalidate(c, &on_dropped).map(|_| ()), Err(RelayError::UnknownPrev));
}

#[test]
fn registry_bounds() {
    let ok = fixed();
    assert!(ok.validate(0x7A30).is_ok());
    let mut p = fixed();
    p.chains[0].freshness_n = W;
    assert!(p.validate(0x7A30).is_err());
    let rule = |interval| DifficultyRule::Retarget { interval, timespan: 1_209_600, pow_limit: REG, litecoin: false };
    assert!(params(rule(2016), REG).validate(0x7A30).is_ok());
    assert!(params(rule(RELAY_LOOKBACK), REG).validate(0x7A30).is_err());
}

#[test]
fn sizes() {
    // The memory bound in the design counts with these.
    let view = std::mem::size_of::<((u8, [u8; 32]), u64)>();
    let node = std::mem::size_of::<((u8, [u8; 32]), RelayNode)>();
    println!("view entry {view} bytes, store entry {node} bytes");
    assert_eq!((view, node), (48, 208));
}
