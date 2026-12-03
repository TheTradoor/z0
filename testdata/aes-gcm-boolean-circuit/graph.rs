//! Shared Boolean AES256 GCM component with explicit public input positions.
//!
//! This graph is not a proof, payment verifier or ledger acceptance path.
#![forbid(unsafe_code)]

#[path = "../ghash-boolean-circuit/graph.rs"]
mod ghash;
#[path = "aes.rs"]
mod aes;

pub const MAX_AAD_BYTES: usize = 1789;
pub const MAX_PLAINTEXT_BYTES: usize = 418;
pub const MAX_BLOCKS: usize = 140;
pub const MAX_NODES: usize = 5_000_000;
const BITS: usize = 128;
const KEY_GATES: usize = 31_895;
const AES_GATES: usize = 32_848;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Wire(u32);

impl Wire {
    pub fn index(self) -> usize { self.0 as usize }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind { Zero, One, Input, Xor, And }

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Visibility { Private, Public }

/// Immutable gate references for a later fixed circuit compiler.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Gate { kind: Kind, left: u32, right: u32 }

impl Gate {
    pub fn kind(self) -> Kind { self.kind }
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
        match self.kind { Kind::Zero => Some(0), Kind::One => Some(1), _ => None }
    }
    pub fn visibility(self) -> Option<Visibility> {
        if self.kind != Kind::Input { return None; }
        match self.right {
            0 => Some(Visibility::Private),
            1 => Some(Visibility::Public),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Length, Limit, Allocation, InvalidGraph, AssignmentLength,
    NonBoolean, GateMismatch, Residual,
}

pub struct Circuit {
    gates: Vec<Gate>,
    inputs: Vec<Wire>,
    public_inputs: Vec<Wire>,
    private_inputs: Vec<Wire>,
    key: [Wire; 256],
    nonce: [Wire; 96],
    aad: Vec<Wire>,
    plaintext: Vec<Wire>,
    expected_ciphertext: Vec<Wire>,
    expected_tag: [Wire; BITS],
    checkpoints: Vec<[Wire; BITS]>,
    ciphertext: Vec<Wire>,
    tag: [Wire; BITS],
    h: [Wire; BITS],
    hash: [Wire; BITS],
    residuals: Vec<Wire>,
    aad_len: usize,
    plaintext_len: usize,
    aes_calls: usize,
}

impl Circuit {
    pub fn gate_count(&self) -> usize { self.gates.len() }
    pub fn input_count(&self) -> usize { self.inputs.len() }
    pub fn block_count(&self) -> usize { self.checkpoints.len() }
    pub fn aes_calls(&self) -> usize { self.aes_calls }
    pub fn aad_len(&self) -> usize { self.aad_len }
    pub fn plaintext_len(&self) -> usize { self.plaintext_len }
    pub fn gates(&self) -> &[Gate] { &self.gates }
    pub fn input_wires(&self) -> &[Wire] { &self.inputs }
    pub fn public_input_wires(&self) -> &[Wire] { &self.public_inputs }
    pub fn private_input_wires(&self) -> &[Wire] { &self.private_inputs }
    pub fn key_wires(&self) -> &[Wire; 256] { &self.key }
    pub fn nonce_wires(&self) -> &[Wire; 96] { &self.nonce }
    pub fn aad_wires(&self) -> &[Wire] { &self.aad }
    pub fn plaintext_wires(&self) -> &[Wire] { &self.plaintext }
    pub fn expected_ciphertext_wires(&self) -> &[Wire] { &self.expected_ciphertext }
    pub fn expected_tag_wires(&self) -> &[Wire; BITS] { &self.expected_tag }
    pub fn checkpoint_wires(&self) -> &[[Wire; BITS]] { &self.checkpoints }
    pub fn ciphertext_wires(&self) -> &[Wire] { &self.ciphertext }
    pub fn tag_wires(&self) -> &[Wire; BITS] { &self.tag }
    pub fn h_wires(&self) -> &[Wire; BITS] { &self.h }
    pub fn ghash_wires(&self) -> &[Wire; BITS] { &self.hash }
    pub fn residual_wires(&self) -> &[Wire] { &self.residuals }
}

struct Builder {
    gates: Vec<Gate>,
    inputs: Vec<Wire>,
    public_inputs: Vec<Wire>,
    private_inputs: Vec<Wire>,
    expected: usize,
    expected_inputs: usize,
    expected_public: usize,
}

impl Builder {
    fn new(expected: usize, inputs: usize, public: usize) -> Result<Self, Error> {
        if expected > MAX_NODES || expected > u32::MAX as usize
            || inputs > expected || public > inputs
        { return Err(Error::Limit); }
        let mut gates = Vec::new();
        gates.try_reserve_exact(expected).map_err(|_| Error::Allocation)?;
        let mut input_wires = Vec::new();
        input_wires.try_reserve_exact(inputs).map_err(|_| Error::Allocation)?;
        let mut public_inputs = Vec::new();
        public_inputs.try_reserve_exact(public).map_err(|_| Error::Allocation)?;
        let mut private_inputs = Vec::new();
        private_inputs.try_reserve_exact(inputs - public).map_err(|_| Error::Allocation)?;
        let mut b = Self {
            gates, inputs: input_wires, public_inputs, private_inputs,
            expected, expected_inputs: inputs, expected_public: public,
        };
        b.push(Kind::Zero, 0, 0)?;
        b.push(Kind::One, 0, 0)?;
        Ok(b)
    }
    fn zero(&self) -> Wire { Wire(0) }
    fn one(&self) -> Wire { Wire(1) }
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
    fn input(&mut self, visibility: Visibility) -> Result<Wire, Error> {
        if self.inputs.len() >= self.expected_inputs { return Err(Error::Limit); }
        let slot = u32::try_from(self.inputs.len()).map_err(|_| Error::Limit)?;
        let wire = self.push(Kind::Input, slot, visibility as u32)?;
        match visibility {
            Visibility::Public => {
                if self.public_inputs.len() >= self.expected_public { return Err(Error::Limit); }
                self.public_inputs.push(wire);
            }
            Visibility::Private => {
                if self.private_inputs.len() >= self.expected_inputs - self.expected_public {
                    return Err(Error::Limit);
                }
                self.private_inputs.push(wire);
            }
        }
        self.inputs.push(wire);
        Ok(wire)
    }
    fn inputs(&mut self, count: usize, visibility: Visibility) -> Result<Vec<Wire>, Error> {
        let mut out = wire_vec(count, self.zero())?;
        for wire in &mut out { *wire = self.input(visibility)?; }
        Ok(out)
    }
    fn xor(&mut self, a: Wire, b: Wire) -> Result<Wire, Error> {
        self.push(Kind::Xor, a.0, b.0)
    }
    fn and(&mut self, a: Wire, b: Wire) -> Result<Wire, Error> {
        self.push(Kind::And, a.0, b.0)
    }
}

fn wire_vec(count: usize, value: Wire) -> Result<Vec<Wire>, Error> {
    if count > MAX_NODES { return Err(Error::Limit); }
    let mut out = Vec::new();
    out.try_reserve_exact(count).map_err(|_| Error::Allocation)?;
    out.resize(count, value);
    Ok(out)
}

fn blocks(length: usize) -> Result<usize, Error> {
    length.checked_add(15).map(|n| n / 16).ok_or(Error::Limit)
}

fn mapped_input(
    mut slot: usize, h: &[Wire; BITS], aad: &[Wire], ciphertext: &[Wire],
    checkpoints: &[[Wire; BITS]],
) -> Result<Wire, Error> {
    if slot < BITS { return Ok(h[slot]); }
    slot -= BITS;
    if slot < aad.len() { return Ok(aad[slot]); }
    slot -= aad.len();
    if slot < ciphertext.len() { return Ok(ciphertext[slot]); }
    slot -= ciphertext.len();
    checkpoints.get(slot / BITS).and_then(|s| s.get(slot % BITS))
        .copied().ok_or(Error::InvalidGraph)
}

fn push_residual(out: &mut Vec<Wire>, wire: Wire, limit: usize) -> Result<(), Error> {
    if limit > MAX_BLOCKS * BITS + MAX_PLAINTEXT_BYTES * 8 + BITS
        || out.len() >= limit
    { return Err(Error::Limit); }
    out.push(wire);
    Ok(())
}

/// Import the exact GHASH graph with all source inputs wired to this graph.
fn import_ghash(
    b: &mut Builder, core: &ghash::Circuit, h: &[Wire; BITS], aad: &[Wire],
    ciphertext: &[Wire], checkpoints: &[[Wire; BITS]], residuals: &mut Vec<Wire>,
    residual_limit: usize,
) -> Result<[Wire; BITS], Error> {
    if core.gate_count() > ghash::MAX_NODES || core.aad_len() * 8 != aad.len()
        || core.ciphertext_len() * 8 != ciphertext.len()
        || core.block_count() != checkpoints.len()
    { return Err(Error::InvalidGraph); }
    let mut map: Vec<Wire> = Vec::new();
    map.try_reserve_exact(core.gate_count()).map_err(|_| Error::Allocation)?;
    for (index, gate) in core.gates().iter().copied().enumerate() {
        let wire = match gate.kind() {
            ghash::Kind::Zero => b.zero(),
            ghash::Kind::One => b.one(),
            ghash::Kind::Input => {
                let slot = gate.input_index().ok_or(Error::InvalidGraph)?;
                if slot >= core.input_count() { return Err(Error::InvalidGraph); }
                mapped_input(slot, h, aad, ciphertext, checkpoints)?
            }
            ghash::Kind::Xor | ghash::Kind::And => {
                let (left, right) = gate.operands().ok_or(Error::InvalidGraph)?;
                if left.index() >= index || right.index() >= index {
                    return Err(Error::InvalidGraph);
                }
                let a = *map.get(left.index()).ok_or(Error::InvalidGraph)?;
                let c = *map.get(right.index()).ok_or(Error::InvalidGraph)?;
                if gate.kind() == ghash::Kind::Xor { b.xor(a, c)? } else { b.and(a, c)? }
            }
        };
        map.push(wire);
    }
    for wire in core.residual_wires() {
        push_residual(residuals, *map.get(wire.index()).ok_or(Error::InvalidGraph)?, residual_limit)?;
    }
    let mut out = [b.zero(); BITS];
    for (to, from) in out.iter_mut().zip(core.output_wires()) {
        *to = *map.get(from.index()).ok_or(Error::InvalidGraph)?;
    }
    Ok(out)
}

fn counter(nonce: &[Wire; 96], value: u32, zero: Wire, one: Wire) -> [Wire; BITS] {
    let mut out = [zero; BITS];
    out[..96].copy_from_slice(nonce);
    for bit in 0..32 { if value >> (31 - bit) & 1 == 1 { out[96 + bit] = one; } }
    out
}

/// Select a fixed graph shape. Inputs retain explicit public or private roles.
/// Input order is key, nonce, AAD, plaintext, expected ciphertext, expected tag,
/// followed by every GHASH block input checkpoint.
pub fn build(aad_len: usize, plaintext_len: usize) -> Result<Circuit, Error> {
    build_with_ghash(aad_len, plaintext_len, false)
}

/// Build the same GCM equations with one shared GHASH key factor tree.
/// The representation remains literal Boolean XOR and AND gates.
pub fn build_shared_h(aad_len: usize, plaintext_len: usize) -> Result<Circuit, Error> {
    build_with_ghash(aad_len, plaintext_len, true)
}

fn build_with_ghash(
    aad_len: usize, plaintext_len: usize, shared_h: bool,
) -> Result<Circuit, Error> {
    if aad_len > MAX_AAD_BYTES || plaintext_len > MAX_PLAINTEXT_BYTES {
        return Err(Error::Length);
    }
    let body_blocks = blocks(plaintext_len)?;
    let hash_blocks = blocks(aad_len)?.checked_add(body_blocks)
        .and_then(|n| n.checked_add(1)).ok_or(Error::Limit)?;
    if hash_blocks > MAX_BLOCKS { return Err(Error::Limit); }
    let calls = body_blocks.checked_add(2).ok_or(Error::Limit)?;
    let public_count = aad_len.checked_add(plaintext_len)
        .and_then(|n| n.checked_mul(8))
        .and_then(|n| n.checked_add(224)).ok_or(Error::Limit)?;
    let input_count = aad_len.checked_mul(8)
        .and_then(|n| plaintext_len.checked_mul(16).and_then(|s| n.checked_add(s)))
        .and_then(|n| hash_blocks.checked_mul(BITS).and_then(|s| n.checked_add(s)))
        .and_then(|n| n.checked_add(480)).ok_or(Error::Limit)?;
    let hash_gates = hash_blocks.checked_mul(14_923)
        .and_then(|n| (hash_blocks - 1).checked_mul(BITS).and_then(|s| n.checked_add(s)))
        .ok_or(Error::Limit)?;
    // S(128) = 3 S(64) + 64 = 2059 key-side XORs per old multiplication.
    let saved = if shared_h {
        (hash_blocks - 1).checked_mul(2_059).ok_or(Error::Limit)?
    } else { 0 };
    let hash_gates = hash_gates.checked_sub(saved).ok_or(Error::InvalidGraph)?;
    let expected = calls.checked_mul(AES_GATES)
        .and_then(|n| n.checked_add(KEY_GATES))
        .and_then(|n| n.checked_add(hash_gates))
        .and_then(|n| n.checked_add(input_count))
        .and_then(|n| plaintext_len.checked_mul(16).and_then(|s| n.checked_add(s)))
        .and_then(|n| n.checked_add(258)).ok_or(Error::Limit)?;
    if expected > MAX_NODES { return Err(Error::Limit); }
    let mut b = Builder::new(expected, input_count, public_count)?;
    let key: [Wire; 256] = b.inputs(256, Visibility::Private)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let nonce: [Wire; 96] = b.inputs(96, Visibility::Public)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let aad = b.inputs(aad_len * 8, Visibility::Public)?;
    let plaintext = b.inputs(plaintext_len * 8, Visibility::Private)?;
    let expected_ciphertext = b.inputs(plaintext_len * 8, Visibility::Public)?;
    let expected_tag: [Wire; BITS] = b.inputs(BITS, Visibility::Public)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let mut checkpoints: Vec<[Wire; BITS]> = Vec::new();
    checkpoints.try_reserve_exact(hash_blocks).map_err(|_| Error::Allocation)?;
    for _ in 0..hash_blocks {
        checkpoints.push(b.inputs(BITS, Visibility::Private)?.try_into()
            .map_err(|_| Error::InvalidGraph)?);
    }
    let schedule = aes::expand_key(&mut b, &key)?;
    let zero = b.zero();
    let one = b.one();
    let h = aes::encrypt(&mut b, &schedule, &[zero; BITS])?;
    let mask = aes::encrypt(&mut b, &schedule, &counter(&nonce, 1, zero, one))?;
    let mut ciphertext = wire_vec(plaintext_len * 8, zero)?;
    for block in 0..body_blocks {
        let value = u32::try_from(block).map_err(|_| Error::Limit)?
            .checked_add(2).ok_or(Error::Limit)?;
        let stream = aes::encrypt(&mut b, &schedule, &counter(&nonce, value, zero, one))?;
        for bit in 0..BITS {
            let index = block * BITS + bit;
            if index < plaintext.len() { ciphertext[index] = b.xor(plaintext[index], stream[bit])?; }
        }
    }
    let residual_count = hash_blocks * BITS + plaintext_len * 8 + BITS;
    let mut residuals = Vec::new();
    residuals.try_reserve_exact(residual_count).map_err(|_| Error::Allocation)?;
    let core = if shared_h { ghash::build_shared_h(aad_len, plaintext_len) }
        else { ghash::build(aad_len, plaintext_len) };
    let core = core.map_err(|error| match error {
        ghash::Error::Allocation => Error::Allocation,
        ghash::Error::Limit => Error::Limit,
        _ => Error::InvalidGraph,
    })?;
    let hash = import_ghash(
        &mut b, &core, &h, &aad, &ciphertext, &checkpoints, &mut residuals, residual_count,
    )?;
    drop(core);
    for bit in 0..ciphertext.len() {
        push_residual(&mut residuals, b.xor(ciphertext[bit], expected_ciphertext[bit])?, residual_count)?;
    }
    let mut tag = [zero; BITS];
    for bit in 0..BITS {
        tag[bit] = b.xor(hash[bit], mask[bit])?;
        push_residual(&mut residuals, b.xor(tag[bit], expected_tag[bit])?, residual_count)?;
    }
    if b.gates.len() != expected || b.inputs.len() != input_count
        || b.public_inputs.len() != public_count || residuals.len() != residual_count
    { return Err(Error::InvalidGraph); }
    Ok(Circuit {
        gates: b.gates, inputs: b.inputs, public_inputs: b.public_inputs,
        private_inputs: b.private_inputs, key, nonce, aad, plaintext,
        expected_ciphertext, expected_tag, checkpoints, ciphertext, tag, h, hash,
        residuals, aad_len, plaintext_len, aes_calls: calls,
    })
}

#[cfg(test)]
fn append_bits(out: &mut Vec<u8>, bytes: &[u8]) {
    for byte in bytes { for bit in 0..8 { out.push((byte >> (7 - bit)) & 1); } }
}

#[cfg(test)]
fn evaluate(gates: &[Gate], inputs: &[u8]) -> Result<Vec<u8>, Error> {
    if inputs.iter().any(|value| *value > 1) { return Err(Error::NonBoolean); }
    let mut values: Vec<u8> = Vec::new();
    values.try_reserve_exact(gates.len()).map_err(|_| Error::Allocation)?;
    for (index, gate) in gates.iter().enumerate() {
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

#[cfg(test)]
impl Circuit {
    /// Synthetic evaluation. This does not accept the residual equations.
    pub fn assign(
        &self, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8],
        expected_ciphertext: &[u8], expected_tag: &[u8; 16], checkpoints: &[[u8; 16]],
    ) -> Result<Vec<u8>, Error> {
        if aad.len() != self.aad_len || plaintext.len() != self.plaintext_len
            || expected_ciphertext.len() != self.plaintext_len
            || checkpoints.len() != self.block_count()
        { return Err(Error::AssignmentLength); }
        let mut inputs = Vec::new();
        inputs.try_reserve_exact(self.input_count()).map_err(|_| Error::Allocation)?;
        for bytes in [key.as_slice(), nonce.as_slice(), aad, plaintext,
            expected_ciphertext, expected_tag.as_slice()]
        { append_bits(&mut inputs, bytes); }
        for checkpoint in checkpoints { append_bits(&mut inputs, checkpoint); }
        if inputs.len() != self.input_count() { return Err(Error::InvalidGraph); }
        evaluate(&self.gates, &inputs)
    }

    /// Local synthetic checking only. A future proof must bind public input IDs.
    pub fn check_assignment(&self, values: &[u8]) -> Result<(), Error> {
        if values.len() != self.gate_count() { return Err(Error::AssignmentLength); }
        if values.iter().any(|value| *value > 1) { return Err(Error::NonBoolean); }
        for (index, gate) in self.gates.iter().enumerate() {
            let expected = match gate.kind {
                Kind::Zero => Some(0),
                Kind::One => Some(1),
                Kind::Input => {
                    if gate.visibility().is_none()
                        || self.inputs.get(gate.left as usize).copied() != Some(Wire(index as u32))
                    { return Err(Error::InvalidGraph); }
                    None
                }
                Kind::Xor | Kind::And => {
                    if gate.left as usize >= index || gate.right as usize >= index {
                        return Err(Error::InvalidGraph);
                    }
                    let a = values[gate.left as usize];
                    let b = values[gate.right as usize];
                    Some(if gate.kind == Kind::Xor { a ^ b } else { a & b })
                }
            };
            if expected.is_some_and(|v| values[index] != v) { return Err(Error::GateMismatch); }
        }
        for wire in &self.residuals {
            if values.get(wire.index()).copied().ok_or(Error::InvalidGraph)? != 0 {
                return Err(Error::Residual);
            }
        }
        Ok(())
    }
}

/// Evaluate the literal Boolean AES graph for independent synthetic tests.
#[cfg(test)]
pub fn aes256_block_for_test(key: &[u8; 32], block: &[u8; 16]) -> Result<[u8; 16], Error> {
    let expected = 2 + 384 + KEY_GATES + AES_GATES;
    let mut b = Builder::new(expected, 384, BITS)?;
    let key_wires: [Wire; 256] = b.inputs(256, Visibility::Private)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let block_wires: [Wire; BITS] = b.inputs(BITS, Visibility::Public)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let schedule = aes::expand_key(&mut b, &key_wires)?;
    let output = aes::encrypt(&mut b, &schedule, &block_wires)?;
    if b.gates.len() != expected { return Err(Error::InvalidGraph); }
    let mut inputs = Vec::new();
    inputs.try_reserve_exact(384).map_err(|_| Error::Allocation)?;
    append_bits(&mut inputs, key);
    append_bits(&mut inputs, block);
    let values = evaluate(&b.gates, &inputs)?;
    let mut bytes = [0u8; 16];
    for (i, byte) in bytes.iter_mut().enumerate() {
        for bit in 0..8 { *byte |= values[output[i * 8 + bit].index()] << (7 - bit); }
    }
    Ok(bytes)
}
