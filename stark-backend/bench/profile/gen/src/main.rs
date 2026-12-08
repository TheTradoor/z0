//! Writes `<out>/mode{0,1,2,3}-reps{R}.json` inputs (pipeline prover format: {"input":["0x01.."]})
//! for the profile guest, using synthetic keys. Usage: zkb-profile-gen <out_dir> <reps>
use std::fs;

use z0_crypto::{seal_for_relation, AuthorizationKey, Context, RecipientKey};

fn var(v: &mut Vec<u8>, b: &[u8]) {
    v.extend_from_slice(&(b.len() as u32).to_le_bytes());
    v.extend_from_slice(b);
}

fn ctx(v: &mut Vec<u8>, c: &Context) {
    v.extend_from_slice(&c.chain_id);
    v.extend_from_slice(&c.protocol_version.to_le_bytes());
    v.extend_from_slice(&c.output_tag);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let out = std::path::Path::new(&a[1]);
    let reps: u32 = a[2].parse().unwrap();
    fs::create_dir_all(out).unwrap();
    let c = Context { chain_id: [7; 32], protocol_version: 1, output_tag: [9; 32] };

    let mut inputs: Vec<(u8, Vec<u8>)> = vec![(0, vec![])];

    let ak = AuthorizationKey::generate().unwrap();
    let msg = vec![0x5a; 512];
    let sig = ak.sign(&c, &msg).unwrap();
    let mut p = Vec::new();
    var(&mut p, &ak.public_key());
    ctx(&mut p, &c);
    var(&mut p, &msg);
    var(&mut p, &sig);
    inputs.push((1, p));

    let rk = RecipientKey::generate().unwrap();
    let pt = vec![0x33; 418];
    let (sealed, w) = seal_for_relation(&rk.public_key(), &c, &pt).unwrap();
    let mut p = Vec::new();
    var(&mut p, &rk.public_key());
    ctx(&mut p, &c);
    var(&mut p, &pt);
    p.extend_from_slice(w.private_prover_randomness().as_ref());
    var(&mut p, &sealed.to_bytes().unwrap());
    inputs.push((2, p));

    let mut p = Vec::new();
    var(&mut p, &[0x11; 418]);
    inputs.push((3, p));

    for (mode, payload) in inputs {
        let mut raw = vec![1u8, mode];
        raw.extend_from_slice(&reps.to_le_bytes());
        raw.extend_from_slice(&payload);
        let j = format!("{{\"input\":[\"0x{}\"]}}", hex::encode(&raw));
        fs::write(out.join(format!("mode{mode}-reps{reps}.json")), j).unwrap();
    }
}
