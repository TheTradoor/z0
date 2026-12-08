//! Loader for vectors/parent-blocks/blocks.txt (real mainnet blocks of the parent chains).
#![allow(dead_code)]

use z0_mining::registry::AncestorInfo;

pub struct Entry {
    pub kind: String,
    pub chain: String,
    pub height: u64,
    /// Block hash, internal byte order.
    pub hash: [u8; 32],
    pub fields: Vec<String>,
}

pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

/// A hash as explorers print it, to internal byte order.
pub fn hash_from_display(s: &str) -> [u8; 32] {
    let mut h: [u8; 32] = hex(s).try_into().expect("32 bytes");
    h.reverse();
    h
}

pub fn entries() -> Vec<Entry> {
    include_str!("../../vectors/parent-blocks/blocks.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            Entry {
                kind: f[0].into(),
                chain: f[1].into(),
                height: f[2].parse().expect("height"),
                hash: hash_from_display(f[3]),
                fields: f[4..].iter().map(|s| s.to_string()).collect(),
            }
        })
        .collect()
}

fn find(kind: &str, chain: &str, height: u64) -> Entry {
    entries().into_iter().find(|e| e.kind == kind && e.chain == chain && e.height == height).unwrap_or_else(|| panic!("no {kind} {chain} {height}"))
}

/// Bytes of a `block`, `header` or `coinbase` line.
pub fn bytes(kind: &str, chain: &str, height: u64) -> Vec<u8> {
    hex(&find(kind, chain, height).fields[0])
}

pub fn hash(kind: &str, chain: &str, height: u64) -> [u8; 32] {
    find(kind, chain, height).hash
}

/// Header fields of a block at `height`, from its `info` line or from its stored bytes.
pub fn info(chain: &str, height: u64) -> ([u8; 32], AncestorInfo) {
    let e = entries().into_iter().find(|e| e.chain == chain && e.height == height && e.kind != "coinbase").unwrap_or_else(|| panic!("no {chain} {height}"));
    let u = |s: &str| u32::from_str_radix(s, 16).expect("hex u32");
    let a = if e.kind == "info" {
        AncestorInfo { height, time: e.fields[0].parse().expect("time"), bits: u(&e.fields[1]), version: u(&e.fields[2]) }
    } else {
        let raw = hex(&e.fields[0]);
        let le = |at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
        AncestorInfo { height, time: le(68) as u64, bits: le(72), version: le(0) }
    };
    (e.hash, a)
}
