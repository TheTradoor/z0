//! Fixed Boolean GHASH component with private checkpoint inputs.
//!
//! This graph is not a proof, payment verifier or ledger acceptance path.
#![forbid(unsafe_code)]

#[path = "shared_h.rs"]
mod shared_h;
pub use shared_h::{build_shared_h, SHARED_H_PREPARATION_GATES};

pub const MAX_AAD_BYTES: usize = 1789;
pub const MAX_CIPHERTEXT_BYTES: usize = 418;
pub const MAX_BLOCKS: usize = 140;
pub const MAX_NODES: usize = 2_200_000;
const BITS: usize = 128;
const BLOCK_GATES: usize = 14_923;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Wire(u32);

impl Wire {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Zero,
    One,
    Input,
    Xor,
    And,
}

/// References are immutable and constructors are private to the fixed builder.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Gate {
    kind: Kind,
    left: u32,
    right: u32,
}

impl Gate {
    pub fn kind(self) -> Kind {
        self.kind
    }

    pub fn operands(self) -> Option<(Wire, Wire)> {
        match self.kind {
            Kind::Xor | Kind::And => Some((Wire(self.left), Wire(self.right))),
            _ => None,
        }
    }

    pub fn input_index(self) -> Option<usize> {
        (self.kind == Kind::Input).then_some(self.left as usize)
    }

    pub fn constant(self) -> Option<u8> {
        match self.kind {
            Kind::Zero => Some(0),
            Kind::One => Some(1),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Length,
    Limit,
    Allocation,
    InvalidGraph,
    AssignmentLength,
    NonBoolean,
    GateMismatch,
    Residual,
}

/// A component graph. Its final wires remain private for a later tag consumer.
pub struct Circuit {
    gates: Vec<Gate>,
    inputs: Vec<Wire>,
    h: [Wire; BITS],
    aad: Vec<Wire>,
    ciphertext: Vec<Wire>,
    checkpoints: Vec<[Wire; BITS]>,
    residuals: Vec<Wire>,
    output: [Wire; BITS],
    aad_len: usize,
    ciphertext_len: usize,
}

impl Circuit {
    pub fn gate_count(&self) -> usize { self.gates.len() }
    pub fn input_count(&self) -> usize { self.inputs.len() }
    pub fn block_count(&self) -> usize { self.checkpoints.len() }
    pub fn aad_len(&self) -> usize { self.aad_len }
    pub fn ciphertext_len(&self) -> usize { self.ciphertext_len }
    pub fn gates(&self) -> &[Gate] { &self.gates }
    pub fn input_wires(&self) -> &[Wire] { &self.inputs }
    pub fn h_wires(&self) -> &[Wire; BITS] { &self.h }
    pub fn aad_wires(&self) -> &[Wire] { &self.aad }
    pub fn ciphertext_wires(&self) -> &[Wire] { &self.ciphertext }
    pub fn checkpoint_wires(&self) -> &[[Wire; BITS]] { &self.checkpoints }
    pub fn residual_wires(&self) -> &[Wire] { &self.residuals }
    pub fn output_wires(&self) -> &[Wire; BITS] { &self.output }
}

struct Builder {
    gates: Vec<Gate>,
    inputs: Vec<Wire>,
    expected: usize,
}

impl Builder {
    fn new(expected: usize, inputs: usize) -> Result<Self, Error> {
        if expected > MAX_NODES || expected > u32::MAX as usize {
            return Err(Error::Limit);
        }
        let mut gates = Vec::new();
        gates.try_reserve_exact(expected).map_err(|_| Error::Allocation)?;
        let mut input_wires = Vec::new();
        input_wires.try_reserve_exact(inputs).map_err(|_| Error::Allocation)?;
        let mut result = Self { gates, inputs: input_wires, expected };
        result.push(Kind::Zero, 0, 0)?;
        result.push(Kind::One, 0, 0)?;
        Ok(result)
    }

    fn push(&mut self, kind: Kind, left: u32, right: u32) -> Result<Wire, Error> {
        if self.gates.len() >= self.expected || self.gates.len() >= MAX_NODES {
            return Err(Error::Limit);
        }
        let index = u32::try_from(self.gates.len()).map_err(|_| Error::Limit)?;
        if matches!(kind, Kind::Xor | Kind::And) && (left >= index || right >= index) {
            return Err(Error::InvalidGraph);
        }
        self.gates.push(Gate { kind, left, right });
        Ok(Wire(index))
    }

    fn input(&mut self) -> Result<Wire, Error> {
        let slot = u32::try_from(self.inputs.len()).map_err(|_| Error::Limit)?;
        let wire = self.push(Kind::Input, slot, 0)?;
        if self.inputs.len() == self.inputs.capacity() {
            return Err(Error::Limit);
        }
        self.inputs.push(wire);
        Ok(wire)
    }

    fn inputs(&mut self, count: usize) -> Result<Vec<Wire>, Error> {
        let mut result = wire_vec(count, Wire(0))?;
        for value in &mut result {
            *value = self.input()?;
        }
        Ok(result)
    }

    fn xor(&mut self, a: Wire, b: Wire) -> Result<Wire, Error> {
        self.push(Kind::Xor, a.0, b.0)
    }

    fn and(&mut self, a: Wire, b: Wire) -> Result<Wire, Error> {
        self.push(Kind::And, a.0, b.0)
    }

    fn karatsuba(&mut self, a: &[Wire], b: &[Wire], depth: usize)
        -> Result<Vec<Wire>, Error>
    {
        let n = a.len();
        if n != b.len() || n == 0 || n > BITS || !n.is_power_of_two() || depth > 7 {
            return Err(Error::InvalidGraph);
        }
        if n == 1 {
            return Ok(vec![self.and(a[0], b[0])?]);
        }
        let m = n / 2;
        let low = self.karatsuba(&a[..m], &b[..m], depth + 1)?;
        let high = self.karatsuba(&a[m..], &b[m..], depth + 1)?;
        let mut sa = wire_vec(m, Wire(0))?;
        let mut sb = wire_vec(m, Wire(0))?;
        for i in 0..m {
            sa[i] = self.xor(a[i], a[m + i])?;
            sb[i] = self.xor(b[i], b[m + i])?;
        }
        let mut middle = self.karatsuba(&sa, &sb, depth + 1)?;
        for i in 0..n - 1 {
            middle[i] = self.xor(middle[i], low[i])?;
            middle[i] = self.xor(middle[i], high[i])?;
        }
        let mut result = wire_vec(2 * n - 1, Wire(0))?;
        result[..n - 1].copy_from_slice(&low);
        result[n..].copy_from_slice(&high);
        for i in 0..n - 1 {
            let target = m + i;
            if target == n - 1 {
                // This unique gap has no low or high contribution.
                result[target] = middle[i];
            } else {
                result[target] = self.xor(result[target], middle[i])?;
            }
        }
        Ok(result)
    }

    fn multiply(&mut self, a: &[Wire; BITS], h: &[Wire; BITS])
        -> Result<[Wire; BITS], Error>
    {
        let mut product = self.karatsuba(a, h, 0)?;
        // Coefficient X^128 equals X^7 + X^2 + X + 1.
        // Descending order includes contributions created at lower high degrees.
        for high in (BITS..2 * BITS - 1).rev() {
            let term = product[high];
            for shift in [0, 1, 2, 7] {
                let target = high - BITS + shift;
                product[target] = self.xor(product[target], term)?;
            }
        }
        product[..BITS].try_into().map_err(|_| Error::InvalidGraph)
    }
}

fn wire_vec(count: usize, value: Wire) -> Result<Vec<Wire>, Error> {
    if count > MAX_NODES {
        return Err(Error::Limit);
    }
    let mut result = Vec::new();
    result.try_reserve_exact(count).map_err(|_| Error::Allocation)?;
    result.resize(count, value);
    Ok(result)
}

fn padded_blocks(length: usize) -> Result<usize, Error> {
    length.checked_add(15).map(|n| n / 16).ok_or(Error::Limit)
}

fn append_domain_blocks(
    blocks: &mut Vec<[Wire; BITS]>, wires: &[Wire], length: usize,
) -> Result<(), Error> {
    for block in 0..padded_blocks(length)? {
        if blocks.len() >= MAX_BLOCKS {
            return Err(Error::Limit);
        }
        let mut bits = [Wire(0); BITS];
        for byte in 0..16 {
            let offset = block * 16 + byte;
            if offset < length {
                bits[byte * 8..byte * 8 + 8]
                    .copy_from_slice(&wires[offset * 8..offset * 8 + 8]);
            }
        }
        blocks.push(bits);
    }
    Ok(())
}

/// Build only the fixed shape selected by these two public byte lengths.
/// Inputs are H, AAD, ciphertext, then all block input checkpoints.
pub fn build(aad_len: usize, ciphertext_len: usize) -> Result<Circuit, Error> {
    if aad_len > MAX_AAD_BYTES || ciphertext_len > MAX_CIPHERTEXT_BYTES {
        return Err(Error::Limit);
    }
    let blocks = padded_blocks(aad_len)?
        .checked_add(padded_blocks(ciphertext_len)?)
        .and_then(|n| n.checked_add(1)).ok_or(Error::Limit)?;
    if blocks > MAX_BLOCKS {
        return Err(Error::Limit);
    }
    let input_count = aad_len.checked_add(ciphertext_len)
        .and_then(|n| n.checked_mul(8))
        .and_then(|n| n.checked_add(BITS))
        .and_then(|n| blocks.checked_mul(BITS).and_then(|s| n.checked_add(s)))
        .ok_or(Error::Limit)?;
    let expected = blocks.checked_mul(BLOCK_GATES)
        .and_then(|n| (blocks - 1).checked_mul(BITS).and_then(|s| n.checked_add(s)))
        .and_then(|n| n.checked_add(input_count))
        .and_then(|n| n.checked_add(2)).ok_or(Error::Limit)?;
    if expected > MAX_NODES {
        return Err(Error::Limit);
    }
    let mut builder = Builder::new(expected, input_count)?;
    let h: [Wire; BITS] = builder.inputs(BITS)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let aad = builder.inputs(aad_len * 8)?;
    let ciphertext = builder.inputs(ciphertext_len * 8)?;
    let mut checkpoints: Vec<[Wire; BITS]> = Vec::new();
    checkpoints.try_reserve_exact(blocks).map_err(|_| Error::Allocation)?;
    for _ in 0..blocks {
        checkpoints.push(builder.inputs(BITS)?.try_into()
            .map_err(|_| Error::InvalidGraph)?);
    }
    let mut messages = Vec::new();
    messages.try_reserve_exact(blocks).map_err(|_| Error::Allocation)?;
    append_domain_blocks(&mut messages, &aad, aad_len)?;
    append_domain_blocks(&mut messages, &ciphertext, ciphertext_len)?;
    if messages.len() >= MAX_BLOCKS {
        return Err(Error::Limit);
    }
    let mut lengths = [Wire(0); BITS];
    for (side, length) in [aad_len, ciphertext_len].into_iter().enumerate() {
        let bit_length = (length as u64).checked_mul(8).ok_or(Error::Limit)?;
        for bit in 0..64 {
            if (bit_length >> (63 - bit)) & 1 == 1 {
                lengths[side * 64 + bit] = Wire(1);
            }
        }
    }
    messages.push(lengths);
    if messages.len() != blocks {
        return Err(Error::InvalidGraph);
    }
    let mut residuals = Vec::new();
    residuals.try_reserve_exact(blocks * BITS).map_err(|_| Error::Allocation)?;
    residuals.extend_from_slice(&checkpoints[0]);
    let mut output = [Wire(0); BITS];
    for block in 0..blocks {
        let mut mixed = [Wire(0); BITS];
        for bit in 0..BITS {
            mixed[bit] = builder.xor(checkpoints[block][bit], messages[block][bit])?;
        }
        output = builder.multiply(&mixed, &h)?;
        if block + 1 < blocks {
            for bit in 0..BITS {
                residuals.push(builder.xor(output[bit], checkpoints[block + 1][bit])?);
            }
        }
    }
    if builder.gates.len() != expected || builder.inputs.len() != input_count
        || residuals.len() != blocks * BITS
    {
        return Err(Error::InvalidGraph);
    }
    Ok(Circuit {
        gates: builder.gates, inputs: builder.inputs, h, aad, ciphertext,
        checkpoints, residuals, output, aad_len, ciphertext_len,
    })
}

#[cfg(test)]
impl Circuit {
    /// Synthetic gate evaluation only. Residual validity is checked separately.
    pub fn assign(
        &self, h: &[u8; 16], aad: &[u8], ciphertext: &[u8],
        checkpoints: &[[u8; 16]],
    ) -> Result<Vec<u8>, Error> {
        if aad.len() != self.aad_len || ciphertext.len() != self.ciphertext_len
            || checkpoints.len() != self.block_count()
        {
            return Err(Error::Length);
        }
        let mut inputs = Vec::new();
        inputs.try_reserve_exact(self.input_count()).map_err(|_| Error::Allocation)?;
        for bytes in [h.as_slice(), aad, ciphertext] {
            for byte in bytes {
                for bit in 0..8 {
                    inputs.push((byte >> (7 - bit)) & 1);
                }
            }
        }
        for checkpoint in checkpoints {
            for byte in checkpoint {
                for bit in 0..8 {
                    inputs.push((byte >> (7 - bit)) & 1);
                }
            }
        }
        if inputs.len() != self.input_count() {
            return Err(Error::InvalidGraph);
        }
        let mut values = Vec::new();
        values.try_reserve_exact(self.gate_count()).map_err(|_| Error::Allocation)?;
        for (index, gate) in self.gates.iter().enumerate() {
            let value = match gate.kind {
                Kind::Zero => 0,
                Kind::One => 1,
                Kind::Input => *inputs.get(gate.left as usize).ok_or(Error::InvalidGraph)?,
                Kind::Xor | Kind::And => {
                    if gate.left as usize >= index || gate.right as usize >= index {
                        return Err(Error::InvalidGraph);
                    }
                    let a = values[gate.left as usize];
                    let b = values[gate.right as usize];
                    if gate.kind == Kind::Xor { a ^ b } else { a & b }
                }
            };
            values.push(value);
        }
        Ok(values)
    }

    /// A local synthetic relation check, never a proof or spending authority.
    pub fn check_assignment(&self, values: &[u8]) -> Result<(), Error> {
        if values.len() != self.gate_count() {
            return Err(Error::AssignmentLength);
        }
        if values.iter().any(|value| *value > 1) {
            return Err(Error::NonBoolean);
        }
        for (index, gate) in self.gates.iter().enumerate() {
            let expected = match gate.kind {
                Kind::Zero => Some(0),
                Kind::One => Some(1),
                Kind::Input => None,
                Kind::Xor | Kind::And => {
                    if gate.left as usize >= index || gate.right as usize >= index {
                        return Err(Error::InvalidGraph);
                    }
                    let a = values[gate.left as usize];
                    let b = values[gate.right as usize];
                    Some(if gate.kind == Kind::Xor { a ^ b } else { a & b })
                }
            };
            if expected.is_some_and(|value| values[index] != value) {
                return Err(Error::GateMismatch);
            }
        }
        for wire in &self.residuals {
            if values.get(wire.index()).copied().ok_or(Error::InvalidGraph)? != 0 {
                return Err(Error::Residual);
            }
        }
        Ok(())
    }
}

