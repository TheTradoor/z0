//! Our AuxPoW checker against REAL merged-mined Namecoin blocks (parent chain: Bitcoin, SHA256d).
//! Vectors: vectors/electrum-nmc (Electrum-NMC test suite, MIT; see PROVENANCE.txt).
//!
//! Namecoin serializes `header(80) || CAuxPow`, with CAuxPow =
//!   coinbase tx || parent block hash(32) || CompactSize n || n x 32 || nIndex u32 ||
//!   CompactSize m || m x 32 || nChainIndex u32 || parent header(80).
//! The test converts that into our `AuxPow` and runs the unchanged checker with Namecoin's chain
//! id (1). Expected:
//! * block 37174 (marker form, 16-slot chain tree, 5-level coinbase branch): ACCEPTED;
//! * block 19414 and the zero-output header (pre-marker legacy form): coinbase/merkle binding
//!   verified, then REJECTED with MissingMarker, because z0 requires the marker.
use z0_mining::auxpow::{expected_chain_index, AuxPow, AuxPowError};
use z0_mining::header::sha256d;
use z0_mining::U320;

const NAMECOIN_CHAIN_ID: u32 = 1;

struct R<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let s = &self.b[self.at..self.at + n];
        self.at += n;
        s
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take(4).try_into().unwrap())
    }
    fn cs(&mut self) -> usize {
        match self.take(1)[0] {
            0xfd => u16::from_le_bytes(self.take(2).try_into().unwrap()) as usize,
            0xfe => self.u32() as usize,
            0xff => u64::from_le_bytes(self.take(8).try_into().unwrap()) as usize,
            v => v as usize,
        }
    }
    fn hashes(&mut self) -> Vec<[u8; 32]> {
        let n = self.cs();
        (0..n).map(|_| self.take(32).try_into().unwrap()).collect()
    }
}

struct Real {
    label: String,
    header: [u8; 80],
    prev_display: String,
    target: U320,
    auxpow: AuxPow,
}

fn load() -> Vec<Real> {
    let text = include_str!("../vectors/electrum-nmc/namecoin-auxpow.txt");
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let bytes = hex(f[1]);
            let mut r = R { b: &bytes, at: 0 };
            let header: [u8; 80] = r.take(80).try_into().unwrap();
            // Legacy transaction: version, inputs, outputs, locktime.
            let start = r.at;
            r.take(4);
            for _ in 0..r.cs() {
                r.take(36);
                let n = r.cs();
                r.take(n);
                r.take(4);
            }
            for _ in 0..r.cs() {
                r.take(8);
                let n = r.cs();
                r.take(n);
            }
            r.take(4);
            let coinbase_tx = bytes[start..r.at].to_vec();
            r.take(32); // parent block hash (unused by verification)
            let coinbase_branch = r.hashes();
            assert_eq!(r.u32(), 0, "coinbase index must be 0");
            let chain_branch = r.hashes();
            let chain_index = r.u32();
            let parent_header: [u8; 80] = r.take(80).try_into().unwrap();
            assert_eq!(r.at, bytes.len(), "{}: exact consumption", f[0]);
            Real {
                label: f[0].to_string(),
                header,
                prev_display: f[2].to_string(),
                target: U320::from_be_hex(f[3]).unwrap(),
                auxpow: AuxPow { coinbase_tx, coinbase_branch, chain_branch, chain_index, parent_header },
            }
        })
        .collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn display(h: &[u8]) -> String {
    h.iter().rev().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn vectors_parse_as_real_namecoin_headers() {
    let all = load();
    assert_eq!(all.len(), 3);
    for v in &all {
        assert_eq!(display(&v.header[4..36]), v.prev_display, "{}: previous hash field", v.label);
        let version = u32::from_le_bytes(v.header[0..4].try_into().unwrap());
        assert_eq!(version >> 16, NAMECOIN_CHAIN_ID, "{}: Namecoin chain id in version", v.label);
        assert_ne!(version & 0x100, 0, "{}: auxpow flag", v.label);
    }
}

#[test]
fn real_namecoin_block_37174_is_accepted() {
    let v = load().into_iter().find(|v| v.label == "nmc-37174-marker").unwrap();
    let aux_hash = sha256d(&v.header);
    assert_eq!(v.auxpow.chain_branch.len(), 4);
    assert_eq!(v.auxpow.coinbase_branch.len(), 5);
    assert_eq!(v.auxpow.check(&aux_hash, NAMECOIN_CHAIN_ID, &v.target), Ok(()));
    // Our own wire encoding round-trips the real witness.
    assert_eq!(AuxPow::from_bytes(&v.auxpow.to_bytes()).unwrap(), v.auxpow);
}

#[test]
fn real_block_37174_rejects_tampering() {
    let v = load().into_iter().find(|v| v.label == "nmc-37174-marker").unwrap();
    let aux_hash = sha256d(&v.header);
    // Any change to the child header.
    let mut header = v.header;
    header[70] ^= 1;
    assert_eq!(v.auxpow.check(&sha256d(&header), NAMECOIN_CHAIN_ID, &v.target), Err(AuxPowError::MissingChainRoot));
    // Another chain id lands in another slot of the 16-slot tree (or, 1 in 16, the same slot).
    let other = 0x7A30;
    let r = v.auxpow.check(&aux_hash, other, &v.target);
    if expected_chain_index(0, other, 4) == v.auxpow.chain_index {
        assert_eq!(r, Ok(()));
    } else {
        assert_eq!(r, Err(AuxPowError::WrongChainIndex));
    }
    // A target just below the achieved work.
    let pow = U320::from_le_bytes(&sha256d(&v.auxpow.parent_header));
    assert_eq!(v.auxpow.check(&aux_hash, NAMECOIN_CHAIN_ID, &pow), Ok(()));
    let harder = pow.checked_sub(U320::ONE).unwrap();
    assert_eq!(v.auxpow.check(&aux_hash, NAMECOIN_CHAIN_ID, &harder), Err(AuxPowError::InsufficientWork));
    // Coinbase branch sibling swapped out.
    let mut p = v.auxpow.clone();
    p.coinbase_branch.swap(0, 1);
    assert_eq!(p.check(&aux_hash, NAMECOIN_CHAIN_ID, &v.target), Err(AuxPowError::CoinbaseMerkleMismatch));
    // Parent header with our own chain id.
    let mut p = v.auxpow.clone();
    p.parent_header[2..4].copy_from_slice(&(NAMECOIN_CHAIN_ID as u16).to_le_bytes());
    assert!(p.check(&aux_hash, NAMECOIN_CHAIN_ID, &U320::pow2(256).checked_sub(U320::ONE).unwrap()).is_err());
}

#[test]
fn real_legacy_markerless_blocks_bind_but_are_refused_by_z0_policy() {
    for v in load().into_iter().filter(|v| v.label.contains("markerless")) {
        let aux_hash = sha256d(&v.header);
        // MissingMarker is checked after the coinbase txid / parent merkle root binding, so reaching
        // it shows the real coinbase, branch and parent header were parsed and bound correctly.
        assert_eq!(v.auxpow.check(&aux_hash, NAMECOIN_CHAIN_ID, &v.target), Err(AuxPowError::MissingMarker), "{}", v.label);
        // And the root really is in the scriptSig, in display (reversed) order, as Namecoin requires.
        let mut root = z0_mining::auxpow::merkle_root(aux_hash, &v.auxpow.chain_branch, v.auxpow.chain_index);
        root.reverse();
        assert!(v.auxpow.coinbase_tx.windows(32).any(|w| w == root), "{}", v.label);
    }
}
