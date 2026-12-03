use std::panic::{catch_unwind, AssertUnwindSafe};

use payment_air::{
    engine,
    program::{build, Built, Native, Program},
    prove_and_verify,
};

pub const LOG_STACKED: usize = 20;

/// Build traces from native rows, optionally mutate them, prove and verify.
/// true = accepted. Refusals print their reason (they must be protocol refusals, not panics in
/// the test code: the reasons are inspected in the test log).
pub fn accepted(p: &Program, n: &Native, mutate: impl FnOnce(&mut Built)) -> bool {
    let mut built = build(p, n);
    mutate(&mut built);
    let eng = engine(LOG_STACKED);
    match catch_unwind(AssertUnwindSafe(|| prove_and_verify(&eng, built))) {
        Ok(Ok(_)) => true,
        Ok(Err(e)) => {
            eprintln!("refused: {e}");
            false
        }
        Err(_) => {
            eprintln!("refused: prover panicked");
            false
        }
    }
}

/// Index of the AIR named `name` in a built program.
#[allow(dead_code)]
pub fn air_index(b: &Built, name: &str) -> usize {
    b.names.iter().position(|n| n == name).unwrap_or_else(|| panic!("no AIR {name}: {:?}", b.names))
}
