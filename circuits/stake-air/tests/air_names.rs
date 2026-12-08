//! The AIR names a verifier takes from the program alone match the ones the build gives.

use payment_air::{
    payment::{KeyMode, NOTE_V2, NOTE_V3},
    verifier::{shape_airs, shape_names},
};
use stake_air::suite::StakeProgram;

#[test]
fn names_without_traces_match_the_build() {
    let programs = [StakeProgram::Attest, StakeProgram::Exit, StakeProgram::Unbond, StakeProgram::Create(1), StakeProgram::Create(8)];
    for program in programs {
        for (nv, mode) in [(NOTE_V2, KeyMode::V1), (NOTE_V3, KeyMode::D2)] {
            if program == StakeProgram::Unbond && nv == NOTE_V2 {
                continue;
            }
            let p = program.program_m(nv, mode);
            assert_eq!(shape_names(&p), shape_airs(&p).1, "{} note {nv}", program.name());
        }
    }
}
