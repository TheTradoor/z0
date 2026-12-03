//! Write a valid payment input (fixture) for benchmarks:
//! make_input <v1|d2> <n_in>x<n_out> <file> [maturity [note version]]
//! With a maturity (default 10,080) the parent height is raised by `maturity - 10,080` so that
//! input 0's reward origin is exactly `maturity` blocks old (e.g. 20,160 for pa2-main keys).
#[path = "../tests/common/fixture.rs"]
mod fixture;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let d2 = a[1] == "d2";
    let (i, o) = a[2].split_once(char::from(120)).unwrap();
    let maturity: u64 = a.get(4).map(|m| m.parse().expect("maturity")).unwrap_or(10_080);
    assert!(maturity >= 10_080, "maturity below the fixture's 10,080");
    let keys = fixture::Keys::generate(i.parse().unwrap(), o.parse().unwrap());
    let opts = fixture::Opts { reward: true, fee: 3, multi_asset: false, skew: 0 };
    let note: u16 = a.get(5).map(|n| n.parse().expect("note version")).unwrap_or(2);
    assert!(note == 2 || note == 3, "note version 2 or 3");
    let fx = fixture::build_v(&keys, 77, d2, opts, maturity, fixture::PARENT + (maturity - 10_080), note);
    std::fs::write(&a[3], fixture::encode(&fx.fields)).unwrap();
}
