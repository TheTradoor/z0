//! Canonical recipient Payment opening joined to commitment and GCM wires.
//!
//! A fixed Boolean component, not a proof or ledger acceptance path.
#![forbid(unsafe_code)]

#[path = "../aes-gcm-boolean-circuit/graph.rs"]
mod gcm;
#[path = "keccak.rs"]
mod keccak;

pub const PRIVATE_FIELD_BYTES: usize = 332;
pub const OPENING_BYTES: usize = 418;
pub const AAD_BYTES: usize = 1789;
pub const COMMITMENT_BYTES: usize = 64;
pub const MAX_BLOCKS: usize = 140;
pub const MAX_NODES: usize = 5_000_000;
const BITS: usize = 128;
const EXPECTED_NODES: usize = 4_486_815;
const EXPECTED_INPUTS: usize = 39_224;
const EXPECTED_PUBLIC: usize = 18_392;
const EXPECTED_RESIDUALS: usize = 21_904;
const GCM_INPUTS: usize = 39_400;
const CONTEXT_NODES: usize = 4_777_664;
const CONTEXT_INPUTS: usize = 38_288;
const CONTEXT_PUBLIC: usize = 4_080;
const CONTEXT_RESIDUALS: usize = EXPECTED_RESIDUALS + 29;
const SHARED_H_GCM_NODES: usize = 2_851_644;
pub const KEM_CIPHERTEXT_BYTES: usize = 1568;
const OUTPUT_CONTEXT_DOMAIN: &[u8; 48] = b"z0.lab.relation-lab.output-encryption-context.v1";
const ENVELOPE_DOMAIN: &[u8; 39] = b"z0.lab.crypto-lab.recipient-envelope.v1";
const OPENING_DOMAIN: &[u8; 35] = b"z0.lab.relation-lab.note-opening.v2";
const COMMITMENT_DOMAIN: &[u8; 38] = b"z0.lab.relation-lab.note-commitment.v2";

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
    private_fields: [Wire; PRIVATE_FIELD_BYTES * 8],
    opening: [Wire; OPENING_BYTES * 8],
    expected_ciphertext: Vec<Wire>,
    expected_tag: [Wire; BITS],
    expected_commitment: [Wire; COMMITMENT_BYTES * 8],
    checkpoints: Vec<[Wire; BITS]>,
    ciphertext: [Wire; OPENING_BYTES * 8],
    tag: [Wire; BITS],
    h: [Wire; BITS],
    commitment: [Wire; COMMITMENT_BYTES * 8],
    residuals: Vec<Wire>,
    context: Option<ContextBinding>,
}

/// Source wires for canonical AAD and the actual output-context hash.
/// Recipient digest and KEM ciphertext remain private component inputs.
pub struct ContextBinding {
    protocol_version: [Wire; 32],
    validation_tag: [Wire; 256],
    output_index: [Wire; 32],
    recipient_envelope_digest: [Wire; 512],
    kem_ciphertext: Vec<Wire>,
    preimage: [Wire; 208 * 8],
    digest: [Wire; 512],
}

impl ContextBinding {
    pub fn protocol_version_wires(&self) -> &[Wire; 32] { &self.protocol_version }
    pub fn validation_tag_wires(&self) -> &[Wire; 256] { &self.validation_tag }
    pub fn output_index_wires(&self) -> &[Wire; 32] { &self.output_index }
    pub fn recipient_envelope_digest_wires(&self) -> &[Wire; 512] {
        &self.recipient_envelope_digest
    }
    pub fn kem_ciphertext_wires(&self) -> &[Wire] { &self.kem_ciphertext }
    pub fn preimage_wires(&self) -> &[Wire; 208 * 8] { &self.preimage }
    pub fn digest_wires(&self) -> &[Wire; 512] { &self.digest }
    pub fn output_tag_wires(&self) -> &[Wire] { &self.digest[..256] }
}

impl Circuit {
    pub fn gate_count(&self) -> usize { self.gates.len() }
    pub fn input_count(&self) -> usize { self.inputs.len() }
    pub fn block_count(&self) -> usize { self.checkpoints.len() }
    pub fn aes_calls(&self) -> usize { 29 }
    pub fn aad_len(&self) -> usize { AAD_BYTES }
    pub fn plaintext_len(&self) -> usize { OPENING_BYTES }
    pub fn gates(&self) -> &[Gate] { &self.gates }
    pub fn input_wires(&self) -> &[Wire] { &self.inputs }
    pub fn public_input_wires(&self) -> &[Wire] { &self.public_inputs }
    pub fn private_input_wires(&self) -> &[Wire] { &self.private_inputs }
    pub fn key_wires(&self) -> &[Wire; 256] { &self.key }
    pub fn nonce_wires(&self) -> &[Wire; 96] { &self.nonce }
    pub fn aad_wires(&self) -> &[Wire] { &self.aad }
    pub fn private_fields_wires(&self) -> &[Wire; PRIVATE_FIELD_BYTES * 8] { &self.private_fields }
    pub fn opening_wires(&self) -> &[Wire; OPENING_BYTES * 8] { &self.opening }
    pub fn expected_ciphertext_wires(&self) -> &[Wire] { &self.expected_ciphertext }
    pub fn expected_tag_wires(&self) -> &[Wire; BITS] { &self.expected_tag }
    pub fn expected_commitment_wires(&self) -> &[Wire; COMMITMENT_BYTES * 8] { &self.expected_commitment }
    pub fn checkpoint_wires(&self) -> &[[Wire; BITS]] { &self.checkpoints }
    pub fn ciphertext_wires(&self) -> &[Wire] { &self.ciphertext }
    pub fn tag_wires(&self) -> &[Wire; BITS] { &self.tag }
    pub fn h_wires(&self) -> &[Wire; BITS] { &self.h }
    pub fn commitment_wires(&self) -> &[Wire; COMMITMENT_BYTES * 8] { &self.commitment }
    pub fn residual_wires(&self) -> &[Wire] { &self.residuals }
    pub fn context_binding(&self) -> Option<&ContextBinding> { self.context.as_ref() }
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

fn constant_bytes(out: &mut [Wire], start: usize, bytes: &[u8], zero: Wire, one: Wire) {
    for (i, byte) in bytes.iter().copied().enumerate() {
        for bit in 0..8 {
            out[(start + i) * 8 + bit] = if byte >> (7 - bit) & 1 == 1 { one } else { zero };
        }
    }
}

// Every zero in the fixed framing is a constant ID, not an omitted check.
fn canonical_opening(
    fields: &[Wire; PRIVATE_FIELD_BYTES * 8], zero: Wire, one: Wire,
) -> [Wire; OPENING_BYTES * 8] {
    let mut out = [zero; OPENING_BYTES * 8];
    for (at, length) in [
        (0usize, 35u32), (39, 2), (45, 32), (81, 4), (89, 32), (125, 8),
        (137, 64), (205, 64), (273, 64), (341, 32), (377, 32), (413, 1),
    ] {
        constant_bytes(&mut out, at, &length.to_be_bytes(), zero, one);
    }
    constant_bytes(&mut out, 4, OPENING_DOMAIN, zero, one);
    constant_bytes(&mut out, 43, &2u16.to_be_bytes(), zero, one);
    let mut source = 0;
    for (start, length) in [
        (49usize, 32usize), (85, 4), (93, 32), (129, 8), (141, 64),
        (209, 64), (277, 64), (345, 32), (381, 32),
    ] {
        let bits = length * 8;
        out[start * 8..start * 8 + bits].copy_from_slice(&fields[source..source + bits]);
        source += bits;
    }
    // Payment policy data at byte 417 remains the initial zero constant.
    out
}

fn push_residual(out: &mut Vec<Wire>, wire: Wire) -> Result<(), Error> {
    if out.len() >= EXPECTED_RESIDUALS { return Err(Error::Limit); }
    out.push(wire);
    Ok(())
}

fn extend_sources(out: &mut Vec<Wire>, source: &[Wire]) -> Result<(), Error> {
    if out.len().checked_add(source.len()).ok_or(Error::Limit)? > GCM_INPUTS {
        return Err(Error::Limit);
    }
    out.extend_from_slice(source);
    Ok(())
}

fn map_array<const N: usize>(map: &[Wire], source: &[gcm::Wire]) -> Result<[Wire; N], Error> {
    if source.len() != N { return Err(Error::InvalidGraph); }
    let mut out = [Wire(0); N];
    for (to, from) in out.iter_mut().zip(source) {
        *to = *map.get(from.index()).ok_or(Error::InvalidGraph)?;
    }
    Ok(out)
}

struct Imported {
    ciphertext: [Wire; OPENING_BYTES * 8],
    tag: [Wire; BITS],
    h: [Wire; BITS],
}

fn import_gcm(
    b: &mut Builder, core: &gcm::Circuit, sources: &[Wire], residuals: &mut Vec<Wire>,
    expected_nodes: usize,
) -> Result<Imported, Error> {
    if sources.len() != GCM_INPUTS || core.input_count() != GCM_INPUTS
        || core.gate_count() != expected_nodes || core.block_count() != MAX_BLOCKS
        || core.aes_calls() != 29 || core.residual_wires().len() != 21_392
    { return Err(Error::InvalidGraph); }
    let mut map: Vec<Wire> = Vec::new();
    map.try_reserve_exact(core.gate_count()).map_err(|_| Error::Allocation)?;
    for (index, gate) in core.gates().iter().copied().enumerate() {
        let wire = match gate.kind() {
            gcm::Kind::Zero => b.zero(),
            gcm::Kind::One => b.one(),
            gcm::Kind::Input => {
                *sources.get(gate.input_index().ok_or(Error::InvalidGraph)?)
                    .ok_or(Error::InvalidGraph)?
            }
            gcm::Kind::Xor | gcm::Kind::And => {
                let (left, right) = gate.operands().ok_or(Error::InvalidGraph)?;
                if left.index() >= index || right.index() >= index {
                    return Err(Error::InvalidGraph);
                }
                let a = *map.get(left.index()).ok_or(Error::InvalidGraph)?;
                let c = *map.get(right.index()).ok_or(Error::InvalidGraph)?;
                if gate.kind() == gcm::Kind::Xor { b.xor(a, c)? } else { b.and(a, c)? }
            }
        };
        map.push(wire);
    }
    for wire in core.residual_wires() {
        push_residual(residuals, *map.get(wire.index()).ok_or(Error::InvalidGraph)?)?;
    }
    Ok(Imported {
        ciphertext: map_array(&map, core.ciphertext_wires())?,
        tag: map_array(&map, core.tag_wires())?,
        h: map_array(&map, core.h_wires())?,
    })
}

/// Build the ordinary recipient v2 Payment shape with one canonical plaintext.
/// The AES key and AAD remain explicit component inputs.
pub fn build() -> Result<Circuit, Error> {
    // Build the temporary source component before reserving the final gate vector.
    let core = gcm::build(AAD_BYTES, OPENING_BYTES).map_err(|error| match error {
        gcm::Error::Allocation => Error::Allocation,
        gcm::Error::Limit => Error::Limit,
        _ => Error::InvalidGraph,
    })?;
    let mut b = Builder::new(EXPECTED_NODES, EXPECTED_INPUTS, EXPECTED_PUBLIC)?;
    let key: [Wire; 256] = b.inputs(256, Visibility::Private)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let nonce: [Wire; 96] = b.inputs(96, Visibility::Public)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let aad = b.inputs(AAD_BYTES * 8, Visibility::Public)?;
    let private_fields: [Wire; PRIVATE_FIELD_BYTES * 8] =
        b.inputs(PRIVATE_FIELD_BYTES * 8, Visibility::Private)?.try_into()
            .map_err(|_| Error::InvalidGraph)?;
    let opening = canonical_opening(&private_fields, b.zero(), b.one());
    let expected_ciphertext = b.inputs(OPENING_BYTES * 8, Visibility::Public)?;
    let expected_tag: [Wire; BITS] = b.inputs(BITS, Visibility::Public)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let expected_commitment: [Wire; COMMITMENT_BYTES * 8] =
        b.inputs(COMMITMENT_BYTES * 8, Visibility::Public)?.try_into()
            .map_err(|_| Error::InvalidGraph)?;
    let mut checkpoints: Vec<[Wire; BITS]> = Vec::new();
    checkpoints.try_reserve_exact(MAX_BLOCKS).map_err(|_| Error::Allocation)?;
    for _ in 0..MAX_BLOCKS {
        checkpoints.push(b.inputs(BITS, Visibility::Private)?.try_into()
            .map_err(|_| Error::InvalidGraph)?);
    }
    let mut sources = Vec::new();
    sources.try_reserve_exact(GCM_INPUTS).map_err(|_| Error::Allocation)?;
    for source in [key.as_slice(), nonce.as_slice(), aad.as_slice(), opening.as_slice(),
        expected_ciphertext.as_slice(), expected_tag.as_slice()]
    { extend_sources(&mut sources, source)?; }
    for checkpoint in &checkpoints { extend_sources(&mut sources, checkpoint)?; }
    let mut residuals = Vec::new();
    residuals.try_reserve_exact(EXPECTED_RESIDUALS).map_err(|_| Error::Allocation)?;
    let imported = import_gcm(&mut b, &core, &sources, &mut residuals, 3_137_845)?;
    drop(sources);
    drop(core);
    let mut preimage = wire_vec(464 * 8, b.zero())?;
    constant_bytes(&mut preimage, 0, &38u32.to_be_bytes(), b.zero(), b.one());
    constant_bytes(&mut preimage, 4, COMMITMENT_DOMAIN, b.zero(), b.one());
    constant_bytes(&mut preimage, 42, &418u32.to_be_bytes(), b.zero(), b.one());
    preimage[46 * 8..].copy_from_slice(&opening);
    let commitment = keccak::sha3_512(&mut b, &preimage)?;
    for bit in 0..COMMITMENT_BYTES * 8 {
        push_residual(&mut residuals, b.xor(commitment[bit], expected_commitment[bit])?)?;
    }
    if b.gates.len() != EXPECTED_NODES || b.inputs.len() != EXPECTED_INPUTS
        || b.public_inputs.len() != EXPECTED_PUBLIC || residuals.len() != EXPECTED_RESIDUALS
    { return Err(Error::InvalidGraph); }
    Ok(Circuit {
        gates: b.gates, inputs: b.inputs, public_inputs: b.public_inputs,
        private_inputs: b.private_inputs, key, nonce, aad, private_fields, opening,
        expected_ciphertext, expected_tag, expected_commitment, checkpoints,
        ciphertext: imported.ciphertext, tag: imported.tag, h: imported.h,
        commitment, residuals, context: None,
    })
}

/// Build canonical AAD and the actual context hash in the same note graph.
/// The AES key, recipient envelope digest and KEM ciphertext are still inputs.
/// This entry does not select a proof backend or authenticate a cash statement.
pub fn build_context_bound() -> Result<Circuit, Error> {
    let core = gcm::build_shared_h(AAD_BYTES, OPENING_BYTES).map_err(|error| match error {
        gcm::Error::Allocation => Error::Allocation,
        gcm::Error::Limit => Error::Limit,
        _ => Error::InvalidGraph,
    })?;
    let mut b = Builder::new(CONTEXT_NODES, CONTEXT_INPUTS, CONTEXT_PUBLIC)?;
    let key: [Wire; 256] = b.inputs(256, Visibility::Private)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let nonce: [Wire; 96] = b.inputs(96, Visibility::Public)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let protocol_version: [Wire; 32] = b.inputs(32, Visibility::Private)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let validation_tag: [Wire; 256] = b.inputs(256, Visibility::Private)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let output_index: [Wire; 32] = b.inputs(32, Visibility::Private)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let recipient_envelope_digest: [Wire; 512] = b.inputs(512, Visibility::Private)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let kem_ciphertext = b.inputs(KEM_CIPHERTEXT_BYTES * 8, Visibility::Private)?;
    let private_fields: [Wire; PRIVATE_FIELD_BYTES * 8] =
        b.inputs(PRIVATE_FIELD_BYTES * 8, Visibility::Private)?.try_into()
            .map_err(|_| Error::InvalidGraph)?;
    let opening = canonical_opening(&private_fields, b.zero(), b.one());
    let expected_ciphertext = b.inputs(OPENING_BYTES * 8, Visibility::Public)?;
    let expected_tag: [Wire; BITS] = b.inputs(BITS, Visibility::Public)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let expected_commitment: [Wire; COMMITMENT_BYTES * 8] =
        b.inputs(COMMITMENT_BYTES * 8, Visibility::Public)?.try_into()
            .map_err(|_| Error::InvalidGraph)?;
    let mut checkpoints: Vec<[Wire; BITS]> = Vec::new();
    checkpoints.try_reserve_exact(MAX_BLOCKS).map_err(|_| Error::Allocation)?;
    for _ in 0..MAX_BLOCKS {
        checkpoints.push(b.inputs(BITS, Visibility::Private)?.try_into()
            .map_err(|_| Error::InvalidGraph)?);
    }
    let mut note_preimage = wire_vec(464 * 8, b.zero())?;
    constant_bytes(&mut note_preimage, 0, &38u32.to_be_bytes(), b.zero(), b.one());
    constant_bytes(&mut note_preimage, 4, COMMITMENT_DOMAIN, b.zero(), b.one());
    constant_bytes(&mut note_preimage, 42, &418u32.to_be_bytes(), b.zero(), b.one());
    note_preimage[46 * 8..].copy_from_slice(&opening);
    let commitment = keccak::sha3_512(&mut b, &note_preimage)?;
    drop(note_preimage);

    let mut preimage = [b.zero(); 208 * 8];
    for (at, length) in [(0usize, 48u32), (52, 32), (88, 4), (96, 32),
        (132, 4), (140, 64)]
    { constant_bytes(&mut preimage, at, &length.to_be_bytes(), b.zero(), b.one()); }
    constant_bytes(&mut preimage, 4, OUTPUT_CONTEXT_DOMAIN, b.zero(), b.one());
    preimage[56 * 8..88 * 8].copy_from_slice(&private_fields[..32 * 8]);
    preimage[92 * 8..96 * 8].copy_from_slice(&protocol_version);
    preimage[100 * 8..132 * 8].copy_from_slice(&validation_tag);
    preimage[136 * 8..140 * 8].copy_from_slice(&output_index);
    preimage[144 * 8..208 * 8].copy_from_slice(&commitment);
    let digest = keccak::sha3_512(&mut b, &preimage)?;

    let mut aad = wire_vec(AAD_BYTES * 8, b.zero())?;
    for (at, length) in [(0usize, 39u32), (43, 2), (49, 80), (53, 32),
        (89, 4), (97, 32), (133, 64), (201, 1568), (1773, 12)]
    { constant_bytes(&mut aad, at, &length.to_be_bytes(), b.zero(), b.one()); }
    constant_bytes(&mut aad, 4, ENVELOPE_DOMAIN, b.zero(), b.one());
    constant_bytes(&mut aad, 47, &1u16.to_be_bytes(), b.zero(), b.one());
    aad[57 * 8..89 * 8].copy_from_slice(&private_fields[..32 * 8]);
    aad[93 * 8..97 * 8].copy_from_slice(&protocol_version);
    aad[101 * 8..133 * 8].copy_from_slice(&digest[..256]);
    aad[137 * 8..201 * 8].copy_from_slice(&recipient_envelope_digest);
    aad[205 * 8..1773 * 8].copy_from_slice(&kem_ciphertext);
    aad[1777 * 8..1789 * 8].copy_from_slice(&nonce);

    let mut sources = Vec::new();
    sources.try_reserve_exact(GCM_INPUTS).map_err(|_| Error::Allocation)?;
    for source in [key.as_slice(), nonce.as_slice(), aad.as_slice(), opening.as_slice(),
        expected_ciphertext.as_slice(), expected_tag.as_slice()]
    { extend_sources(&mut sources, source)?; }
    for checkpoint in &checkpoints { extend_sources(&mut sources, checkpoint)?; }
    let mut residuals = Vec::new();
    residuals.try_reserve_exact(CONTEXT_RESIDUALS).map_err(|_| Error::Allocation)?;
    let imported = import_gcm(&mut b, &core, &sources, &mut residuals, SHARED_H_GCM_NODES)?;
    drop(sources);
    drop(core);
    for bit in 0..COMMITMENT_BYTES * 8 {
        push_residual(&mut residuals, b.xor(commitment[bit], expected_commitment[bit])?)?;
    }
    // MAX_PAYMENT_ITEMS is eight. The MSB-first u32 index has 29 zero high bits.
    residuals.extend_from_slice(&output_index[..29]);
    if b.gates.len() != CONTEXT_NODES || b.inputs.len() != CONTEXT_INPUTS
        || b.public_inputs.len() != CONTEXT_PUBLIC || residuals.len() != CONTEXT_RESIDUALS
    { return Err(Error::InvalidGraph); }
    Ok(Circuit {
        gates: b.gates, inputs: b.inputs, public_inputs: b.public_inputs,
        private_inputs: b.private_inputs, key, nonce, aad, private_fields, opening,
        expected_ciphertext, expected_tag, expected_commitment, checkpoints,
        ciphertext: imported.ciphertext, tag: imported.tag, h: imported.h,
        commitment, residuals,
        context: Some(ContextBinding { protocol_version, validation_tag, output_index,
            recipient_envelope_digest, kem_ciphertext, preimage, digest }),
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
    /// Synthetic evaluation only. Residual validity is checked separately.
    pub fn assign(
        &self, private_fields: &[u8; PRIVATE_FIELD_BYTES], key: &[u8; 32],
        nonce: &[u8; 12], aad: &[u8; AAD_BYTES],
        expected_ciphertext: &[u8; OPENING_BYTES], expected_tag: &[u8; 16],
        expected_commitment: &[u8; COMMITMENT_BYTES], checkpoints: &[[u8; 16]],
    ) -> Result<Vec<u8>, Error> {
        if self.context.is_some() { return Err(Error::InvalidGraph); }
        if checkpoints.len() != self.block_count() { return Err(Error::AssignmentLength); }
        let mut inputs = Vec::new();
        inputs.try_reserve_exact(EXPECTED_INPUTS).map_err(|_| Error::Allocation)?;
        for bytes in [key.as_slice(), nonce.as_slice(), aad.as_slice(), private_fields.as_slice(),
            expected_ciphertext.as_slice(), expected_tag.as_slice(), expected_commitment.as_slice()]
        { append_bits(&mut inputs, bytes); }
        for checkpoint in checkpoints { append_bits(&mut inputs, checkpoint); }
        if inputs.len() != self.input_count() { return Err(Error::InvalidGraph); }
        evaluate(&self.gates, &inputs)
    }

    /// Synthetic values for the context-bound shape, with no free AAD or context tag.
    pub fn assign_context(
        &self, private_fields: &[u8; PRIVATE_FIELD_BYTES], key: &[u8; 32],
        nonce: &[u8; 12], protocol_version: u32, validation_tag: &[u8; 32],
        output_index: u32, recipient_envelope_digest: &[u8; 64],
        kem_ciphertext: &[u8; KEM_CIPHERTEXT_BYTES],
        expected_ciphertext: &[u8; OPENING_BYTES], expected_tag: &[u8; 16],
        expected_commitment: &[u8; COMMITMENT_BYTES], checkpoints: &[[u8; 16]],
    ) -> Result<Vec<u8>, Error> {
        if self.context.is_none() { return Err(Error::InvalidGraph); }
        if checkpoints.len() != self.block_count() { return Err(Error::AssignmentLength); }
        let mut inputs = Vec::new();
        inputs.try_reserve_exact(CONTEXT_INPUTS).map_err(|_| Error::Allocation)?;
        let protocol = protocol_version.to_be_bytes();
        let index = output_index.to_be_bytes();
        for bytes in [key.as_slice(), nonce.as_slice(), protocol.as_slice(),
            validation_tag.as_slice(), index.as_slice(), recipient_envelope_digest.as_slice(),
            kem_ciphertext.as_slice(), private_fields.as_slice(), expected_ciphertext.as_slice(),
            expected_tag.as_slice(), expected_commitment.as_slice()]
        { append_bits(&mut inputs, bytes); }
        for checkpoint in checkpoints { append_bits(&mut inputs, checkpoint); }
        if inputs.len() != self.input_count() { return Err(Error::InvalidGraph); }
        evaluate(&self.gates, &inputs)
    }

    /// Local checking only. A future proof must bind all public input IDs.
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
            if expected.is_some_and(|value| values[index] != value) { return Err(Error::GateMismatch); }
        }
        for wire in &self.residuals {
            if values.get(wire.index()).copied().ok_or(Error::InvalidGraph)? != 0 {
                return Err(Error::Residual);
            }
        }
        Ok(())
    }
}

/// Evaluate the same Boolean SHA3 kernel for a bounded synthetic message.
#[cfg(test)]
pub fn sha3_for_test(message: &[u8]) -> Result<[u8; 64], Error> {
    if message.len() > 464 { return Err(Error::Length); }
    let expected = 2 + message.len() * 8 + (message.len() / 72 + 1) * 192_662;
    let mut b = Builder::new(expected, message.len() * 8, 0)?;
    let input = b.inputs(message.len() * 8, Visibility::Private)?;
    let output = keccak::sha3_512(&mut b, &input)?;
    if b.gates.len() != expected { return Err(Error::InvalidGraph); }
    let mut bits = Vec::new();
    bits.try_reserve_exact(input.len()).map_err(|_| Error::Allocation)?;
    append_bits(&mut bits, message);
    let values = evaluate(&b.gates, &bits)?;
    let mut digest = [0u8; 64];
    for (byte, out) in digest.iter_mut().enumerate() {
        for bit in 0..8 { *out |= values[output[byte * 8 + bit].index()] << (7 - bit); }
    }
    Ok(digest)
}

/// Evaluate the same 24 round Boolean kernel for a synthetic full state.
#[cfg(test)]
pub fn keccak_permute_for_test(input: &[u64; 25]) -> Result<[u64; 25], Error> {
    let expected = 2 + 1600 + 192_086;
    let mut b = Builder::new(expected, 1600, 0)?;
    let input_wires: [Wire; 1600] = b.inputs(1600, Visibility::Private)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let output = keccak::permute(&mut b, input_wires)?;
    if b.gates.len() != expected { return Err(Error::InvalidGraph); }
    let mut bits = Vec::new();
    bits.try_reserve_exact(1600).map_err(|_| Error::Allocation)?;
    for word in input { for bit in 0..64 { bits.push(((word >> bit) & 1) as u8); } }
    let values = evaluate(&b.gates, &bits)?;
    let mut words = [0u64; 25];
    for (lane, word) in words.iter_mut().enumerate() {
        for bit in 0..64 { *word |= u64::from(values[output[lane * 64 + bit].index()]) << bit; }
    }
    Ok(words)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
