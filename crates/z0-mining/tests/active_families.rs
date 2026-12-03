//! 30 s overall block time with 1, 2 or 3 active proof families.
//!
//! Each family's ASERT spaces its blocks `block_spacing x active families` apart, where a family
//! is active when it produced a block among the last `ACTIVE_WINDOW` blocks. The simulation below
//! is a deterministic fluid model of mining: family f accumulates `hashrate / work(target)` blocks
//! per second against its current target, and the first family to reach one whole block mines
//! the next block. Targets come only from the consensus functions (`expected_target`,
//! `family_spacing_at`, `FamilyState::after_block`), exactly as `Chain` applies them.

use z0_mining::parents::ProofFamily;
use z0_mining::treasury::TreasuryParams;
use z0_mining::{active_families, expected_target, family_spacing_at, FamilyParams, FamilyState, WorkParams, ACTIVE_WINDOW, U320};

const GENESIS: u64 = 1_800_000_000;

fn params() -> WorkParams {
    let fam = |family| FamilyParams { family, initial_target: U320::pow2(240), easiest_target: U320::pow2(255) };
    WorkParams {
        genesis_time: GENESIS,
        families: vec![fam(ProofFamily::Sha256dAuxPow), fam(ProofFamily::QuantusQpow), fam(ProofFamily::ScryptAuxPow)],
        aux_chain_id: 0x5a30,
        block_spacing: 30,
        half_life: z0_mining::work::HALF_LIFE,
        future_limit: z0_mining::work::FUTURE_LIMIT,
        treasury: TreasuryParams::dev(),
    }
}

/// Target as a float (exact enough for rates).
fn tf(t: U320) -> f64 {
    t.to_le_bytes().unwrap().iter().rev().fold(0.0, |a, b| a * 256.0 + *b as f64)
}

/// Hashes per second at which a family mines one block per `secs` at the initial target 2^240.
fn rate(secs: f64) -> f64 {
    2f64.powi(16) / secs
}

struct Sim {
    p: WorkParams,
    height: u64,
    /// Exact chain time (the headers carry its floor).
    time: f64,
    states: Vec<FamilyState>,
    progress: Vec<f64>,
    /// (height, time, family) of every block.
    blocks: Vec<(u64, f64, usize)>,
}

impl Sim {
    fn new() -> Self {
        let p = params();
        let n = p.families.len();
        Sim { p, height: 0, time: GENESIS as f64, states: vec![FamilyState::default(); n], progress: vec![0.0; n], blocks: vec![] }
    }

    fn target(&self, fam: usize) -> U320 {
        expected_target(&self.p, fam, &self.states, self.time as u64)
    }

    /// Mines `count` blocks with the given hashrates (0 = the family is not mining).
    fn run(&mut self, count: usize, hashrates: &[f64]) {
        for _ in 0..count {
            // Blocks per second of each family at its current target.
            let speed: Vec<f64> = (0..hashrates.len()).map(|i| hashrates[i] * tf(self.target(i)) / 2f64.powi(256)).collect();
            let (fam, dt) = (0..speed.len())
                .filter(|&i| speed[i] > 0.0)
                .map(|i| (i, (1.0 - self.progress[i]) / speed[i]))
                .min_by(|a, b| a.1.partial_cmp(&b.1).unwrap())
                .expect("some family mines");
            for i in 0..speed.len() {
                self.progress[i] += speed[i] * dt;
            }
            self.progress[fam] = 0.0;
            let spacing = family_spacing_at(&self.p, &self.states, self.height, fam);
            self.states[fam] = self.states[fam].after_block(self.height, self.time as u64, spacing);
            self.time += dt;
            self.height += 1;
            self.blocks.push((self.height, self.time, fam));
        }
    }

    /// Average chain block time over the last `n` blocks.
    fn avg(&self, n: usize) -> f64 {
        let b = &self.blocks[self.blocks.len() - n - 1..];
        (b[n].1 - b[0].1) / n as f64
    }

    fn active(&self) -> u64 {
        self.states.iter().filter(|s| s.blocks > 0 && self.height - s.last_height < ACTIVE_WINDOW).count() as u64
    }
}

fn near(avg: f64, want: f64, tol: f64) -> bool {
    (avg - want).abs() <= want * tol
}

#[test]
fn active_family_window_and_spacing() {
    let p = params();
    let st = |last: &[Option<u64>]| -> Vec<FamilyState> {
        last.iter().map(|l| l.map_or(FamilyState::default(), |h| FamilyState { blocks: 1, last_height: h, last_time: 0, anchor_time: GENESIS, scheduled: 30 })).collect()
    };
    // Nobody has mined: the mining family alone, 30 s.
    assert_eq!(active_families(&st(&[None, None, None]), 0, 1), 1);
    assert_eq!(family_spacing_at(&p, &st(&[None, None, None]), 0, 1), 30);
    // The window holds heights parent-2879 ..= parent.
    let parent = 10_000;
    let edge = parent - (ACTIVE_WINDOW - 1);
    assert_eq!(active_families(&st(&[Some(parent), Some(edge), None]), parent, 0), 2);
    assert_eq!(active_families(&st(&[Some(parent), Some(edge - 1), None]), parent, 0), 1);
    // The mining family counts itself even when silent; 1, 2 and 3 active.
    assert_eq!(family_spacing_at(&p, &st(&[Some(parent), Some(edge - 1), None]), parent, 2), 60);
    assert_eq!(family_spacing_at(&p, &st(&[Some(parent), Some(parent - 1), None]), parent, 2), 90);
    assert_eq!(family_spacing_at(&p, &st(&[Some(parent), Some(parent - 1), Some(parent - 2)]), parent, 0), 90);
}

#[test]
fn schedule_anchors_at_the_family_first_block() {
    let p = params();
    // Family 1 starts at chain time genesis + 30 days with the initial target, not the easiest
    // (no catch-up burst for a family that joins late).
    let late = GENESIS + 30 * 86_400;
    let s = FamilyState::default().after_block(86_400, late, 60);
    assert_eq!(s, FamilyState { blocks: 1, last_height: 86_401, last_time: late, anchor_time: late, scheduled: 60 });
    let mut states = vec![FamilyState::default(); 3];
    states[1] = s;
    assert_eq!(expected_target(&p, 1, &states, late + 60), p.families[1].initial_target);
}

/// Mine with the given rates (seconds per block at the initial target, 0 = off) until settled,
/// then return the average chain spacing over the last 4000 blocks.
fn settle(sim: &mut Sim, secs: &[f64], blocks: usize) -> f64 {
    let rates: Vec<f64> = secs.iter().map(|&s| if s > 0.0 { rate(s) } else { 0.0 }).collect();
    sim.run(blocks, &rates);
    sim.avg(4000)
}

#[test]
fn thirty_seconds_with_one_two_or_three_families() {
    // Hashrates far from what the initial target expects (4x to 1/4x): ASERT moves each target
    // until the chain runs at 30 s overall.
    for (secs, active) in [
        (vec![22.5, 0.0, 0.0], 1),
        (vec![15.0, 0.0, 240.0], 2),
        (vec![360.0, 22.5, 45.0], 3),
    ] {
        let mut sim = Sim::new();
        let avg = settle(&mut sim, &secs, 60_000);
        assert_eq!(sim.active(), active, "{secs:?}");
        assert!(near(avg, 30.0, 0.03), "{secs:?}: average {avg:.2} s with {active} families");
        // Each mining family carries its share: one block per 30 x active seconds.
        let last: Vec<_> = sim.blocks[sim.blocks.len() - 6000..].to_vec();
        let span = last[last.len() - 1].1 - last[0].1;
        for f in 0..3 {
            if secs[f] > 0.0 {
                let n = last.iter().filter(|b| b.2 == f).count() as f64;
                assert!(near(span / n, 30.0 * active as f64, 0.06), "family {f}: {:.1} s", span / n);
            }
        }
    }
}

#[test]
fn a_family_leaving_and_returning_keeps_thirty_seconds() {
    let mut sim = Sim::new();
    // Three families on schedule.
    let all = [90.0, 90.0, 90.0];
    assert!(near(settle(&mut sim, &all, 20_000), 30.0, 0.03));
    // QPoW stops: until its last block leaves the window the other two still space for three
    // (45 s), then for two (30 s again).
    let two = [90.0, 0.0, 90.0];
    sim.run(ACTIVE_WINDOW as usize - 100, &two.map(rate_or_zero));
    assert_eq!(sim.active(), 3);
    assert!(near(sim.avg(2000), 45.0, 0.05), "{:.2}", sim.avg(2000));
    let before: Vec<U320> = (0..3).map(|f| sim.target(f)).collect();
    sim.run(200, &two.map(rate_or_zero));
    assert_eq!(sim.active(), 2);
    // The spacing change moves the targets gradually: within 1% over these 200 blocks.
    for f in [0, 2] {
        let (a, b) = (tf(before[f]), tf(sim.target(f)));
        assert!((b / a - 1.0).abs() < 0.01, "family {f}: {a} -> {b}");
    }
    assert!(near(settle(&mut sim, &two, 40_000), 30.0, 0.03));
    // QPoW returns with its old hashrate: three active at once, 30 s once settled.
    sim.run(1, &all.map(rate_or_zero));
    let avg = settle(&mut sim, &all, 60_000);
    assert_eq!(sim.active(), 3);
    assert!(near(avg, 30.0, 0.03), "{avg:.2}");
}

fn rate_or_zero(s: f64) -> f64 {
    if s > 0.0 { rate(s) } else { 0.0 }
}

#[test]
fn deterministic_replay() {
    // The same blocks give the same states and targets (the rule reads only chain data).
    let mut a = Sim::new();
    let mut b = Sim::new();
    a.run(5_000, &[rate(60.0), 0.0, rate(120.0)]);
    b.run(5_000, &[rate(60.0), 0.0, rate(120.0)]);
    assert_eq!(a.states, b.states);
    assert_eq!((0..3).map(|f| a.target(f)).collect::<Vec<_>>(), (0..3).map(|f| b.target(f)).collect::<Vec<_>>());
}
