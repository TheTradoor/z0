//! Fixed eta=2 centered-binomial equations over four actual PRF source bits.
//!
//! The two input pairs give counts A,B in {0,1,2}. Disjoint indicator products
//! select A-B. The output is its canonical residue modulo3329, in LSB order.
//! No count, sign or coefficient witness is accepted from a caller.
#![forbid(unsafe_code)]

use super::sponge::{Error, GateKind, GateSpec, Wire, MAX_LOGICAL_NODES, ONE, ZERO};

pub(super) const OPERATIONS: u32 = 19;

fn admitted_end(first: u32) -> Result<u32, Error> {
    let end = first.checked_add(OPERATIONS).ok_or(Error::Arithmetic)?;
    if end > MAX_LOGICAL_NODES { return Err(Error::Limit); }
    if first < 2 { return Err(Error::Namespace); }
    Ok(end)
}

pub(super) fn gate_at(input: &[Wire; 4], first: u32, operation: u32) -> Result<GateSpec, Error> {
    admitted_end(first)?;
    if operation >= OPERATIONS { return Err(Error::Index); }
    if input.iter().any(|wire| wire.id() >= first) { return Err(Error::Source); }
    let g = |offset| Wire::new(first + offset);
    let (kind, left, right) = match operation {
        0 => (GateKind::Xor, input[0], input[1]),
        1 => (GateKind::And, input[0], input[1]),
        2 => (GateKind::Xor, g(0), g(1)),
        3 => (GateKind::Xor, g(2), ONE),
        4 => (GateKind::Xor, input[2], input[3]),
        5 => (GateKind::And, input[2], input[3]),
        6 => (GateKind::Xor, g(4), g(5)),
        7 => (GateKind::Xor, g(6), ONE),
        8 => (GateKind::And, g(1), g(7)),
        9 => (GateKind::And, g(3), g(5)),
        10 => (GateKind::And, g(0), g(7)),
        11 => (GateKind::And, g(1), g(4)),
        12 => (GateKind::Xor, g(10), g(11)),
        13 => (GateKind::And, g(3), g(4)),
        14 => (GateKind::And, g(0), g(5)),
        15 => (GateKind::Xor, g(13), g(14)),
        16 => (GateKind::Xor, g(12), g(9)),
        17 => (GateKind::Xor, g(8), g(9)),
        18 => (GateKind::Xor, g(15), g(9)),
        _ => return Err(Error::Index),
    };
    let output = g(operation);
    if left.id() >= output.id() || right.id() >= output.id() { return Err(Error::Source); }
    Ok(GateSpec { kind, output, left, right })
}

pub(super) fn output_bit(first: u32, weight: usize) -> Result<Wire, Error> {
    admitted_end(first)?;
    let offset = match weight {
        0 => 16,
        1 => 17,
        2..=7 => 9,
        8 => 15,
        9 => return Ok(ZERO),
        10..=11 => 18,
        _ => return Err(Error::Index),
    };
    Ok(Wire::new(first + offset))
}
