//! z0 fork (M5 design input): size breakdown of an encoded proof of the default configuration
//! (codec v3, `BabyBearPoseidon2Config`), e.g. a payment-air proof file.
//!
//! `cargo run --release -p openvm-stark-sdk --example proof_breakdown -- <proof.bin>...`
//!
//! Prints one JSON line per file: bytes per proof section, the WHIR query geometry (per
//! commitment: queries, opened row length, Merkle depth) and how many Merkle path digests are
//! repeats (a sibling shared by several query paths), i.e. what a de-duplicating path codec
//! would save; `bytes_compact` is the exact size in the `compact-proof` encoding.

use std::collections::HashSet;

use openvm_stark_sdk::{
    config::baby_bear_poseidon2::BabyBearPoseidon2Config,
    openvm_stark_backend::{
        codec::{Decode, Encode, EncodableConfig},
        proof::{MerkleProof, Proof},
    },
};

type SC = BabyBearPoseidon2Config;

fn digest_bytes(d: &<SC as openvm_stark_sdk::openvm_stark_backend::StarkProtocolConfig>::Digest) -> Vec<u8> {
    let mut v = Vec::new();
    <SC as EncodableConfig>::encode_digest(d, &mut v).unwrap();
    v
}

/// (total digests, distinct (level, digest) pairs, digest size, bytes in the `compact-proof`
/// encoding) over all query paths of one tree.
fn path_stats(
    paths: &[MerkleProof<<SC as openvm_stark_sdk::openvm_stark_backend::StarkProtocolConfig>::Digest>],
) -> (usize, usize, usize, usize) {
    let mut seen = HashSet::new();
    let mut total = 0;
    let mut size = 0;
    for p in paths {
        for (lvl, d) in p.iter().enumerate() {
            let b = digest_bytes(d);
            size = b.len();
            total += 1;
            seen.insert((lvl, b));
        }
    }
    let depth = paths.first().map(|p| p.len()).unwrap_or(0);
    let compact: usize = (0..depth)
        .map(|lvl| {
            let d = seen.iter().filter(|(l, _)| *l == lvl).count();
            4 + d * size + paths.len() * if d > 256 { 2 } else { 1 }
        })
        .sum();
    (total, seen.len(), size, compact)
}

fn main() {
    for path in std::env::args().skip(1) {
        let bytes = std::fs::read(&path).expect("read proof");
        let proof = Proof::<SC>::decode_from_bytes(&bytes).expect("decode proof (codec v3)");
        let len = |e: &dyn Fn() -> Vec<u8>| e().len();
        let gkr = len(&|| proof.gkr_proof.encode_to_vec().unwrap());
        let batch = len(&|| proof.batch_constraint_proof.encode_to_vec().unwrap());
        let stacking = len(&|| proof.stacking_proof.encode_to_vec().unwrap());
        let whir = len(&|| proof.whir_proof.encode_to_vec().unwrap());
        let n_col_open: usize = proof
            .batch_constraint_proof
            .column_openings
            .iter()
            .flat_map(|a| a.iter().map(|p| p.len()))
            .sum();
        let w = &proof.whir_proof;
        let mut commits = Vec::new();
        let (mut rows_b, mut path_b, mut path_dedup_b, mut compact_b) = (0usize, 0usize, 0usize, 0usize);
        for (rows, paths) in w.initial_round_opened_rows.iter().zip(&w.initial_round_merkle_proofs) {
            let q = rows.len();
            let row_len: usize = rows.first().map(|r| r.iter().map(|x| x.len()).sum()).unwrap_or(0);
            let depth = paths.first().map(|p| p.len()).unwrap_or(0);
            let (t, d, s, c) = path_stats(paths);
            compact_b += c;
            rows_b += q * row_len * 4;
            path_b += t * s;
            path_dedup_b += d * s;
            commits.push(format!(
                "{{\"queries\":{q},\"row_elems\":{row_len},\"depth\":{depth},\"digests\":{t},\"distinct\":{d}}}"
            ));
        }
        let mut rounds = Vec::new();
        let (mut cw_vals_b, mut cw_path_b, mut cw_dedup_b) = (0usize, 0usize, 0usize);
        for (vals, paths) in w.codeword_opened_values.iter().zip(&w.codeword_merkle_proofs) {
            let q = vals.len();
            let n = vals.first().map(|v| v.len()).unwrap_or(0);
            let depth = paths.first().map(|p| p.len()).unwrap_or(0);
            let (t, d, s, c) = path_stats(paths);
            compact_b += c;
            let ef_b = {
                let mut v = Vec::new();
                <SC as EncodableConfig>::encode_extension_field(&vals[0][0], &mut v).unwrap();
                v.len()
            };
            cw_vals_b += q * n * ef_b;
            cw_path_b += t * s;
            cw_dedup_b += d * s;
            rounds.push(format!(
                "{{\"queries\":{q},\"values\":{n},\"depth\":{depth},\"digests\":{t},\"distinct\":{d}}}"
            ));
        }
        println!(
            "{{\"file\":\"{path}\",\"bytes\":{},\"bytes_compact\":{},\"airs\":{},\"gkr\":{gkr},\"batch\":{batch},\"column_openings_ef\":{n_col_open},\"stacking\":{stacking},\"whir\":{whir},\"init_rows\":{rows_b},\"init_paths\":{path_b},\"init_paths_dedup\":{path_dedup_b},\"cw_values\":{cw_vals_b},\"cw_paths\":{cw_path_b},\"cw_paths_dedup\":{cw_dedup_b},\"final_poly\":{},\"commits\":[{}],\"rounds\":[{}]}}",
            bytes.len(),
            bytes.len() - path_b - cw_path_b + compact_b,
            proof.trace_vdata.iter().filter(|v| v.is_some()).count(),
            w.final_poly.len(),
            commits.join(","),
            rounds.join(","),
        );
    }
}
