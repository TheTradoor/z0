//! The AIR names a verifier takes from the program alone match the ones the build gives.

use payment_air::{
    payment::{payment_program_v, KeyMode, Shape, NOTE_V2, NOTE_V3},
    verifier::{shape_airs, shape_names},
};

#[test]
fn names_without_traces_match_the_build() {
    let shapes = [(1, 1), (1, 2), (2, 1), (2, 2), (3, 2), (4, 2), (6, 2), (8, 2)];
    let mut cases = vec![];
    for (n_in, n_out) in shapes {
        cases.push((KeyMode::D2, n_in, n_out, NOTE_V3));
    }
    cases.extend([(KeyMode::D2, 1, 2, NOTE_V2), (KeyMode::V1, 1, 1, NOTE_V2), (KeyMode::V1, 2, 2, NOTE_V3)]);
    for (mode, n_in, n_out, nv) in cases {
        let (p, _) = payment_program_v(mode, Shape { n_in, n_out }, nv);
        let (airs, names) = shape_airs(&p);
        assert_eq!(airs.len(), names.len());
        assert_eq!(shape_names(&p), names, "{n_in}x{n_out} note {nv}");
    }
}
