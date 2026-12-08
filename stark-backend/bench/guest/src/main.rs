//! zk-backend milestone-1 benchmark guest: `n` chained software SHA3-512 evaluations (the
//! primitive that dominates the z0 payment relation), revealing the final 64-byte digest.
openvm::entry!(main);

use sha3::{Digest, Sha3_512};

pub fn main() {
    let input = openvm::io::read_vec();
    let n = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
    let mut state = [0u8; 64];
    for i in 0..n {
        let mut h = Sha3_512::new();
        h.update(state);
        h.update(i.to_le_bytes());
        state.copy_from_slice(&h.finalize());
    }
    for (i, chunk) in state.chunks_exact(4).enumerate() {
        openvm::io::reveal_u32(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]), i);
    }
}
