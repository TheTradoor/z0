//! Keccak-f permutation count per hash of the payment program (by rate and message length).
use payment_air::payment::{payment_program, KeyMode, Shape};
fn main() {
    for mode in [KeyMode::V1, KeyMode::D2] {
        let (p, _) = payment_program(mode, Shape { n_in: 1, n_out: 2 });
        let mut by: std::collections::BTreeMap<(usize, usize), (usize, usize)> = Default::default();
        let mut tot = 0;
        for h in &p.hashes {
            let n = h.absorb_blocks() + h.out_blocks - 1;
            tot += n;
            let e = by.entry((h.rate_lanes, h.msg_len())).or_default();
            e.0 += 1;
            e.1 += n;
        }
        println!("{mode:?}: {} hashes, {tot} permutations", p.hashes.len());
        let mut v: Vec<_> = by.into_iter().collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.1 .1));
        for ((r, len), (cnt, perms)) in v.iter().take(14) {
            println!("  rate {r:>2} lanes, msg {len:>5} B: {cnt:>3} hashes, {perms:>4} perms");
        }
    }
}
