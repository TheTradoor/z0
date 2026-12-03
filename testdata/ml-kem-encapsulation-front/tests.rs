//! New connected encapsulation-front tests with an immutable trace checker.
//! Reference messages use byte concatenation and integer coefficient decoding.
#![forbid(unsafe_code)]

use super::*;

#[path = "reference.rs"]
mod reference;

const FIRST: u32 = 12_802;
const HEAP_CAP: usize = 16 * 1024 * 1024;
const VECTOR_CAP: usize = 5_000_001;

struct Inputs {
    key: [Wire; KEY_BITS],
    message: [Wire; MESSAGE_BITS],
}

impl Inputs {
    fn sequential() -> Self {
        let mut result = Self { key: [ZERO; KEY_BITS], message: [ZERO; MESSAGE_BITS] };
        for (i, wire) in result.key.iter_mut().enumerate() { *wire = Wire::new(2 + i as u32); }
        for (i, wire) in result.message.iter_mut().enumerate() {
            *wire = Wire::new(2 + KEY_BITS as u32 + i as u32);
        }
        result
    }
}

fn build(inputs: &Inputs, first: u32) -> Result<FrontSchedule<'_>, Error> {
    FrontSchedule::new(&inputs.key, &inputs.message, first)
}

fn put_coefficients(key: &mut [u8; KEY_BYTES], pair: usize, low: u16, high: u16) {
    assert!(pair < COEFFICIENTS / 2 && low < 4096 && high < 4096);
    let at = pair * 3;
    key[at] = low as u8;
    key[at + 1] = ((low >> 8) | ((high & 15) << 4)) as u8;
    key[at + 2] = (high >> 4) as u8;
}

fn decode_key(key: &[u8; KEY_BYTES], coefficient: usize) -> u16 {
    assert!(coefficient < COEFFICIENTS);
    let at = 3 * (coefficient / 2);
    if coefficient % 2 == 0 {
        u16::from(key[at]) + 256 * u16::from(key[at + 1] & 15)
    } else {
        u16::from(key[at + 1] >> 4) + 16 * u16::from(key[at + 2])
    }
}

fn example_key() -> [u8; KEY_BYTES] {
    let mut key = [0u8; KEY_BYTES];
    let values = [0u16, 1, 3328, 2, 256, 3327];
    for pair in 0..COEFFICIENTS / 2 {
        put_coefficients(&mut key, pair, values[(2 * pair) % 6], values[(2 * pair + 1) % 6]);
    }
    for (i, byte) in key[ENCODED_BYTES..].iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(47).wrapping_add(0x9b);
    }
    key
}

fn example_message() -> [u8; MESSAGE_BYTES] {
    let mut message = [0u8; MESSAGE_BYTES];
    for (i, byte) in message.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(17).wrapping_add(0x3d);
    }
    message
}

fn byte_bit(bytes: &[u8], bit: usize) -> u8 { (bytes[bit / 8] >> (7 - bit % 8)) & 1 }

// Each coefficient consumes one nibble in little-endian byte bit order.
// The oracle computes signed integer counts, without the Boolean predicate.
fn cbd_integer(nibble: u8) -> u16 {
    assert!(nibble < 16);
    let a = i16::from(nibble & 1) + i16::from((nibble >> 1) & 1);
    let b = i16::from((nibble >> 2) & 1) + i16::from((nibble >> 3) & 1);
    let difference = a - b;
    if difference < 0 { (3329 + difference) as u16 } else { difference as u16 }
}

fn cbd_reference(stream: &[u8; NOISE_BYTES], coefficient: usize) -> u16 {
    assert!(coefficient < POLY_COEFFICIENTS);
    cbd_integer((stream[coefficient / 2] >> (4 * (coefficient % 2))) & 15)
}

#[derive(Clone, Copy)]
struct Expected {
    key_hash: [u8; 32],
    seed: [u8; 64],
    noise: [[u8; NOISE_BYTES]; NOISE_POLYS],
}

fn independent(key: &[u8; KEY_BYTES], message: &[u8; MESSAGE_BYTES]) -> Expected {
    let key_hash = reference::sha3_256(key);
    let mut seed_input = [0u8; 64];
    seed_input[..32].copy_from_slice(message);
    seed_input[32..].copy_from_slice(&key_hash);
    let seed = reference::sha3_512(&seed_input);
    let mut noise = [[0u8; NOISE_BYTES]; NOISE_POLYS];
    let mut prf_input = [0u8; 33];
    prf_input[..32].copy_from_slice(&seed[32..]);
    for (counter, output) in noise.iter_mut().enumerate() {
        prf_input[32] = counter as u8;
        *output = reference::shake256_128(&prf_input);
    }
    Expected { key_hash, seed, noise }
}

fn assign_inputs(inputs: &Inputs, key: &[u8; KEY_BYTES], message: &[u8; MESSAGE_BYTES], trace: &mut [u8]) {
    trace[ZERO.index()] = 0;
    trace[ONE.index()] = 1;
    for (bit, wire) in inputs.key.iter().enumerate() { trace[wire.index()] = byte_bit(key, bit); }
    for (bit, wire) in inputs.message.iter().enumerate() { trace[wire.index()] = byte_bit(message, bit); }
}

fn evaluate(schedule: &FrontSchedule<'_>, trace: &mut [u8], start: u32, end: u32) {
    assert!(start <= end && end <= schedule.operation_count());
    assert_eq!(trace.len(), schedule.logical_nodes() as usize);
    for operation in start..end {
        let gate = schedule.gate_at(operation).unwrap();
        let a = trace[gate.left.index()];
        let b = trace[gate.right.index()];
        assert!(a <= 1 && b <= 1);
        trace[gate.output.index()] = match gate.kind { GateKind::Xor => a ^ b, GateKind::And => a & b };
    }
}

fn make_trace(
    schedule: &FrontSchedule<'_>, inputs: &Inputs, key: &[u8; KEY_BYTES],
    message: &[u8; MESSAGE_BYTES], other_live_elements: usize,
) -> Vec<u8> {
    let length = schedule.logical_nodes() as usize;
    assert!(length <= MAX_LOGICAL_NODES as usize && length <= VECTOR_CAP);
    let payload = length.checked_mul(core::mem::size_of::<u8>()).unwrap();
    assert!(payload.checked_add(other_live_elements).unwrap() <= HEAP_CAP);
    let mut trace = Vec::new();
    trace.try_reserve_exact(length).expect("bounded witness allocation");
    trace.resize(length, 0u8);
    assign_inputs(inputs, key, message, &mut trace);
    evaluate(schedule, &mut trace, 0, schedule.operation_count());
    trace
}

#[derive(Debug, Eq, PartialEq)]
enum Fault {
    Length, Constants, Bitness(usize), Source(usize), Descriptor, Equation(u32),
    KeyHash(usize), Shared(usize), Coins(usize), Noise(usize, usize),
    Coefficient(usize, usize), Residual(usize),
}

// This scanner only borrows stored values. Repairs are explicit evaluate calls
// in the tests, never part of verification or reference-output comparison.
fn verify(
    schedule: &FrontSchedule<'_>, inputs: &Inputs, key: &[u8; KEY_BYTES],
    message: &[u8; MESSAGE_BYTES], expected: &Expected, trace: &[u8],
) -> Result<(), Fault> {
    if trace.len() != schedule.logical_nodes() as usize { return Err(Fault::Length); }
    if trace[ZERO.index()] != 0 || trace[ONE.index()] != 1 { return Err(Fault::Constants); }
    for (index, value) in trace.iter().enumerate() {
        if *value > 1 { return Err(Fault::Bitness(index)); }
    }
    for (bit, wire) in inputs.key.iter().enumerate() {
        if trace[wire.index()] != byte_bit(key, bit) { return Err(Fault::Source(wire.index())); }
    }
    for (bit, wire) in inputs.message.iter().enumerate() {
        if trace[wire.index()] != byte_bit(message, bit) { return Err(Fault::Source(wire.index())); }
    }
    for (operation, descriptor) in schedule.iter().enumerate() {
        let gate = descriptor.map_err(|_| Fault::Descriptor)?;
        if gate.output.id() != schedule.first_output() + operation as u32
            || gate.left.id() >= gate.output.id() || gate.right.id() >= gate.output.id()
        { return Err(Fault::Descriptor); }
        let a = trace[gate.left.index()];
        let b = trace[gate.right.index()];
        let value = match gate.kind { GateKind::Xor => a ^ b, GateKind::And => a & b };
        if trace[gate.output.index()] != value { return Err(Fault::Equation(operation as u32)); }
    }
    for bit in 0..256 {
        let h = schedule.key_hash_bit(bit).map_err(|_| Fault::Descriptor)?;
        let k = schedule.shared_secret_bit(bit).map_err(|_| Fault::Descriptor)?;
        let r = schedule.coins_bit(bit).map_err(|_| Fault::Descriptor)?;
        if trace[h.index()] != byte_bit(&expected.key_hash, bit) { return Err(Fault::KeyHash(bit)); }
        if trace[k.index()] != byte_bit(&expected.seed[..32], bit) { return Err(Fault::Shared(bit)); }
        if trace[r.index()] != byte_bit(&expected.seed[32..], bit) { return Err(Fault::Coins(bit)); }
    }
    for poly in 0..NOISE_POLYS {
        for bit in 0..NOISE_BITS {
            let wire = schedule.noise_bit(poly, bit).map_err(|_| Fault::Descriptor)?;
            if trace[wire.index()] != byte_bit(&expected.noise[poly], bit) { return Err(Fault::Noise(poly, bit)); }
        }
        for coefficient in 0..POLY_COEFFICIENTS {
            let mut integer = 0u16;
            for weight in 0..12 {
                let wire = schedule.coefficient_bit(poly, coefficient, weight).map_err(|_| Fault::Descriptor)?;
                integer |= u16::from(trace[wire.index()]) << weight;
            }
            if integer != cbd_reference(&expected.noise[poly], coefficient) {
                return Err(Fault::Coefficient(poly, coefficient));
            }
        }
    }
    for coefficient in 0..COEFFICIENTS {
        let wire = schedule.residual_at(coefficient).map_err(|_| Fault::Descriptor)?;
        if trace[wire.index()] != 0 { return Err(Fault::Residual(coefficient)); }
    }
    Ok(())
}

fn equation_in(result: Result<(), Fault>, first: u32, end: u32) {
    assert!(matches!(result, Err(Fault::Equation(operation)) if first <= operation && operation < end));
}

fn constant_bit(byte: u8, bit: usize) -> Wire { if (byte >> bit) & 1 == 0 { ZERO } else { ONE } }

fn assert_producer(schedule: &FrontSchedule<'_>, wire: Wire, first: u32, end: u32) {
    assert!(first <= wire.id() && wire.id() < end);
    assert_eq!(schedule.gate_at(wire.id() - schedule.first_output()).unwrap().output, wire);
}

fn exhaustive_small_cbd() {
    let input = [Wire::new(2), Wire::new(3), Wire::new(4), Wire::new(5)];
    for nibble in 0u8..16 {
        let mut values = [0u8; 25];
        values[1] = 1;
        for bit in 0..4 { values[2 + bit] = (nibble >> bit) & 1; }
        let mut kinds = [0u32; 2];
        for operation in 0..CBD_OPERATIONS {
            let gate = super::cbd::gate_at(&input, 6, operation).unwrap();
            assert_eq!(gate.output.id(), 6 + operation);
            assert!(gate.left.id() < gate.output.id() && gate.right.id() < gate.output.id());
            let a = values[gate.left.index()];
            let b = values[gate.right.index()];
            let value = match gate.kind {
                GateKind::Xor => { kinds[0] += 1; a ^ b }
                GateKind::And => { kinds[1] += 1; a & b }
            };
            values[gate.output.index()] = value;
        }
        assert_eq!(kinds, [11, 8]);
        let mut actual = 0u16;
        for weight in 0..12 {
            let wire = super::cbd::output_bit(6, weight).unwrap();
            assert!(wire == ZERO || (6 <= wire.id() && wire.id() < 25));
            actual |= u16::from(values[wire.index()]) << weight;
        }
        assert_eq!(actual, cbd_integer(nibble));
        assert!(actual < 3329);
    }
    assert!(matches!(super::cbd::gate_at(&input, 6, CBD_OPERATIONS), Err(Error::Index)));
    assert!(matches!(super::cbd::output_bit(6, 12), Err(Error::Index)));
    assert!(matches!(super::cbd::gate_at(&input, 0, 0), Err(Error::Namespace)));
    assert!(matches!(super::cbd::gate_at(&input, 1, 0), Err(Error::Namespace)));
    let mut invalid = input;
    invalid[3] = Wire::new(6);
    assert!(matches!(super::cbd::gate_at(&invalid, 6, 0), Err(Error::Source)));
    assert!(super::cbd::gate_at(&input, MAX_LOGICAL_NODES - CBD_OPERATIONS, 0).is_ok());
    assert!(matches!(super::cbd::gate_at(&input, MAX_LOGICAL_NODES - CBD_OPERATIONS + 1, 0), Err(Error::Limit)));
    assert!(matches!(super::cbd::gate_at(&input, u32::MAX, 0), Err(Error::Arithmetic)));
}

#[test]
fn namespace_and_stage_sources_are_exact() {
    assert_eq!((KEY_BYTES, KEY_BITS, ENCODED_BYTES, SEED_BYTES, COEFFICIENTS), (1568, 12544, 1536, 32, 1024));
    assert_eq!((MESSAGE_BYTES, MESSAGE_BITS, NOISE_POLYS, NOISE_BYTES, NOISE_BITS), (32, 256, 9, 128, 1024));
    assert_eq!((POLY_COEFFICIENTS, CBD_OPERATIONS, H_OPERATIONS, G_OPERATIONS), (256, 19, 2318088, 192662));
    assert_eq!((PRF_OPERATIONS, ENCODING_OPERATIONS, OPERATIONS, MAX_LOGICAL_NODES), (193174, 22528, 4315620, 5000000));
    assert_eq!((ZERO.id(), ONE.id(), core::mem::size_of::<Wire>(), core::mem::size_of::<GateSpec>()), (0, 1, 4, 16));
    let mut inputs = Inputs::sequential();
    {
        let schedule = build(&inputs, FIRST).unwrap();
        assert_eq!(schedule.first_output(), FIRST);
        assert_eq!(schedule.logical_nodes(), 4_328_422);
        assert_eq!(schedule.operation_count(), OPERATIONS);
        assert_eq!(schedule.key_hash_first_output(), 12_802);
        assert_eq!(schedule.seed_first_output(), 2_330_890);
        assert_eq!(schedule.noise_first_output(0).unwrap(), 2_523_552);
        assert_eq!(schedule.cbd_first_output(), 4_262_118);
        assert_eq!(schedule.encoding_first_output(), 4_305_894);
        let noise_start = H_OPERATIONS + G_OPERATIONS;
        let cbd_start = noise_start + 9 * PRF_OPERATIONS;
        let encoding_start = cbd_start + 9 * 256 * CBD_OPERATIONS;
        for operation in [0, H_OPERATIONS - 1, H_OPERATIONS, noise_start - 1, noise_start,
            cbd_start - 1, cbd_start, encoding_start - 1, encoding_start, OPERATIONS - 1]
        { assert_eq!(schedule.gate_at(operation).unwrap().output.id(), FIRST + operation); }
        assert!(matches!(schedule.gate_at(OPERATIONS), Err(Error::Index)));
        assert!(matches!(schedule.gate_at(u32::MAX), Err(Error::Index)));

        // Independently enumerate every absorption bit, including all padding.
        for block in 0usize..12 {
            for bit in 0usize..1088 {
                let byte = block * 136 + bit / 8;
                let expected = if byte < KEY_BYTES { inputs.key[8 * byte + 7 - bit % 8] }
                    else { constant_bit(if byte == KEY_BYTES { 0x06 } else if byte == 1631 { 0x80 } else { 0 }, bit % 8) };
                let operation = block as u32 * PRF_OPERATIONS + bit as u32;
                let gate = schedule.gate_at(operation).unwrap();
                assert_eq!((gate.kind, gate.right), (GateKind::Xor, expected));
                if block == 0 { assert_eq!(gate.left, ZERO); }
                else {
                    let previous = FIRST + (block as u32 - 1) * PRF_OPERATIONS + 1088;
                    assert!(previous <= gate.left.id() && gate.left.id() < FIRST + block as u32 * PRF_OPERATIONS);
                }
            }
        }
        for bit in 0usize..576 {
            let byte = bit / 8;
            let expected = if byte < 32 { inputs.message[8 * byte + 7 - bit % 8] }
                else if byte < 64 { schedule.key_hash_bit(8 * (byte - 32) + 7 - bit % 8).unwrap() }
                else { constant_bit(if byte == 64 { 0x06 } else if byte == 71 { 0x80 } else { 0 }, bit % 8) };
            let gate = schedule.gate_at(H_OPERATIONS + bit as u32).unwrap();
            assert_eq!((gate.kind, gate.left, gate.right), (GateKind::Xor, ZERO, expected));
        }
        for poly in 0..NOISE_POLYS {
            let first = schedule.noise_first_output(poly).unwrap();
            assert_eq!(first, FIRST + noise_start + poly as u32 * PRF_OPERATIONS);
            let role = if poly < 4 { NoiseRole::Ephemeral(poly) }
                else if poly < 8 { NoiseRole::VectorError(poly - 4) } else { NoiseRole::ScalarError };
            assert_eq!(noise_role(poly).unwrap(), role);
            for bit in 0usize..1088 {
                let byte = bit / 8;
                let expected = if byte < 32 { schedule.coins_bit(8 * byte + 7 - bit % 8).unwrap() }
                    else { constant_bit(if byte == 32 { poly as u8 } else if byte == 33 { 0x1f }
                        else if byte == 135 { 0x80 } else { 0 }, bit % 8) };
                let gate = schedule.gate_at(first - FIRST + bit as u32).unwrap();
                assert_eq!((gate.kind, gate.left, gate.right), (GateKind::Xor, ZERO, expected));
            }
            for bit in 0..NOISE_BITS {
                assert_producer(&schedule, schedule.noise_bit(poly, bit).unwrap(), first + 1088, first + PRF_OPERATIONS);
            }
            for coefficient in 0..POLY_COEFFICIENTS {
                let first = schedule.cbd_first_output() + (poly * 256 + coefficient) as u32 * CBD_OPERATIONS;
                let byte = coefficient / 2;
                let low = 4 * (coefficient % 2);
                let a = schedule.noise_bit(poly, 8 * byte + 7 - low).unwrap();
                let b = schedule.noise_bit(poly, 8 * byte + 6 - low).unwrap();
                let c = schedule.noise_bit(poly, 8 * byte + 5 - low).unwrap();
                let d = schedule.noise_bit(poly, 8 * byte + 4 - low).unwrap();
                for (offset, kind, left, right) in [(0, GateKind::Xor, a, b), (1, GateKind::And, a, b), (4, GateKind::Xor, c, d)] {
                    let gate = schedule.gate_at(first - FIRST + offset).unwrap();
                    assert_eq!((gate.kind, gate.left, gate.right), (kind, left, right));
                }
                for weight in 0..12 {
                    let wire = schedule.coefficient_bit(poly, coefficient, weight).unwrap();
                    if weight == 9 { assert_eq!(wire, ZERO); }
                    else { assert!(first <= wire.id() && wire.id() < first + CBD_OPERATIONS); }
                }
            }
        }
        for bit in 0..256 {
            assert_producer(&schedule, schedule.key_hash_bit(bit).unwrap(), FIRST + 11 * PRF_OPERATIONS + 1088, FIRST + H_OPERATIONS);
            assert_producer(&schedule, schedule.shared_secret_bit(bit).unwrap(), FIRST + H_OPERATIONS + 576, FIRST + noise_start);
            assert_producer(&schedule, schedule.coins_bit(bit).unwrap(), FIRST + H_OPERATIONS + 576, FIRST + noise_start);
            assert_eq!(schedule.rho_bit(bit).unwrap(), inputs.key[ENCODED_BYTES * 8 + bit]);
            assert_eq!(schedule.message_bit(bit).unwrap(), inputs.message[bit]);
        }
        for coefficient in 0..COEFFICIENTS {
            let zero = schedule.residual_at(coefficient).unwrap();
            assert_eq!(zero.id(), schedule.encoding_first_output() + coefficient as u32 * 22 + 21);
            let gate = schedule.gate_at(zero.id() - FIRST).unwrap();
            assert_eq!((gate.kind, gate.output), (GateKind::And, zero));
            for weight in 0..12 {
                let start = 3 * (coefficient / 2);
                let (byte, low) = if coefficient % 2 == 0 {
                    if weight < 8 { (start, weight) } else { (start + 1, weight - 8) }
                } else if weight < 4 { (start + 1, weight + 4) } else { (start + 2, weight - 4) };
                assert_eq!(schedule.key_coefficient_bit(coefficient, weight).unwrap(), inputs.key[8 * byte + 7 - low]);
            }
        }
        assert!(matches!(noise_role(NOISE_POLYS), Err(Error::Index)));
        assert!(matches!(schedule.noise_first_output(NOISE_POLYS), Err(Error::Index)));
        assert!(matches!(schedule.key_hash_bit(256), Err(Error::Index)));
        assert!(matches!(schedule.shared_secret_bit(256), Err(Error::Index)));
        assert!(matches!(schedule.coins_bit(256), Err(Error::Index)));
        assert!(matches!(schedule.noise_bit(NOISE_POLYS, 0), Err(Error::Index)));
        assert!(matches!(schedule.noise_bit(0, NOISE_BITS), Err(Error::Index)));
        assert!(matches!(schedule.coefficient_bit(NOISE_POLYS, 0, 0), Err(Error::Index)));
        assert!(matches!(schedule.coefficient_bit(0, POLY_COEFFICIENTS, 0), Err(Error::Index)));
        assert!(matches!(schedule.coefficient_bit(0, 0, 12), Err(Error::Index)));
        assert!(matches!(schedule.key_coefficient_bit(COEFFICIENTS, 0), Err(Error::Index)));
        assert!(matches!(schedule.key_coefficient_bit(0, 12), Err(Error::Index)));
        assert!(matches!(schedule.rho_bit(256), Err(Error::Index)));
        assert!(matches!(schedule.message_bit(MESSAGE_BITS), Err(Error::Index)));
        assert!(matches!(schedule.residual_at(COEFFICIENTS), Err(Error::Index)));
        let mut iterator = schedule.iter();
        assert_eq!(iterator.len(), OPERATIONS as usize);
        assert_eq!(iterator.size_hint(), (OPERATIONS as usize, Some(OPERATIONS as usize)));
        let mut kinds = [0u32; 2];
        for operation in 0..OPERATIONS {
            let gate = iterator.next().unwrap().unwrap();
            assert_eq!(gate.output.id(), FIRST + operation);
            assert!(gate.left.id() < gate.output.id() && gate.right.id() < gate.output.id());
            kinds[match gate.kind { GateKind::Xor => 0, GateKind::And => 1 }] += 1;
        }
        assert_eq!(kinds, [3_441_124, 874_496]);
        assert_eq!(iterator.len(), 0);
        assert_eq!(iterator.size_hint(), (0, Some(0)));
        assert!(iterator.next().is_none() && iterator.next().is_none());
    }
    assert_eq!(build(&inputs, 684_380).unwrap().logical_nodes(), MAX_LOGICAL_NODES);
    assert!(matches!(build(&inputs, 684_381), Err(Error::Limit)));
    assert!(matches!(build(&inputs, u32::MAX), Err(Error::Arithmetic)));
    for first in [0, 1] { assert!(matches!(build(&inputs, first), Err(Error::Namespace))); }
    for bit in [0, ENCODED_BYTES * 8 - 1, ENCODED_BYTES * 8, KEY_BITS - 1] {
        let saved = inputs.key[bit];
        for id in [FIRST, 2_330_889, 2_330_890, 4_262_118, 4_328_421, u32::MAX] {
            inputs.key[bit] = Wire::new(id);
            assert!(matches!(build(&inputs, FIRST), Err(Error::Source)));
        }
        inputs.key[bit] = saved;
    }
    for bit in [0, MESSAGE_BITS - 1] {
        let saved = inputs.message[bit];
        for id in [FIRST, 2_330_890, 2_523_552, 4_328_421, u32::MAX] {
            inputs.message[bit] = Wire::new(id);
            assert!(matches!(build(&inputs, FIRST), Err(Error::Source)));
        }
        inputs.message[bit] = saved;
    }
    assert!(build(&inputs, FIRST).is_ok());
    exhaustive_small_cbd();
}

#[test]
fn complete_front_matches_independent_reference() {
    let inputs = Inputs::sequential();
    let schedule = build(&inputs, FIRST).unwrap();
    let key = example_key();
    let message = example_message();
    let expected = independent(&key, &message);
    let trace = make_trace(&schedule, &inputs, &key, &message, 0);
    assert_eq!(verify(&schedule, &inputs, &key, &message, &expected, &trace), Ok(()));
    for coefficient in 0..COEFFICIENTS {
        let mut from_sources = 0u16;
        for weight in 0..12 {
            let wire = schedule.key_coefficient_bit(coefficient, weight).unwrap();
            from_sources |= u16::from(trace[wire.index()]) << weight;
        }
        assert_eq!(from_sources, decode_key(&key, coefficient));
        assert!(from_sources < 3329);
    }
    for poly in 0..NOISE_POLYS {
        for earlier in 0..poly { assert_ne!(expected.noise[poly], expected.noise[earlier]); }
        for coefficient in 0..POLY_COEFFICIENTS {
            let actual = cbd_reference(&expected.noise[poly], coefficient);
            assert!(matches!(actual, 0 | 1 | 2 | 3327 | 3328));
        }
    }
}

#[test]
fn detached_key_and_noise_traces_are_rejected() {
    let inputs = Inputs::sequential();
    let schedule = build(&inputs, FIRST).unwrap();
    let key_a = example_key();
    let mut key_b = key_a;
    put_coefficients(&mut key_b, 0, 1, 1);
    let message_a = example_message();
    let expected_a = independent(&key_a, &message_a);
    let expected_b = independent(&key_b, &message_a);
    assert_ne!(expected_a.key_hash, expected_b.key_hash);
    assert_ne!(&expected_a.seed[32..], &expected_b.seed[32..]);
    let mut a = make_trace(&schedule, &inputs, &key_a, &message_a, 0);
    let b = make_trace(&schedule, &inputs, &key_b, &message_a, a.len());
    assert_eq!(verify(&schedule, &inputs, &key_a, &message_a, &expected_a, &a), Ok(()));
    assert_eq!(verify(&schedule, &inputs, &key_b, &message_a, &expected_b, &b), Ok(()));
    let h_end = H_OPERATIONS;
    let g_end = h_end + G_OPERATIONS;
    let noise_end = schedule.cbd_first_output() - FIRST;
    let cbd_end = schedule.encoding_first_output() - FIRST;
    let encoding_start = schedule.encoding_first_output() as usize;
    let noise_start = schedule.noise_first_output(0).unwrap() as usize;

    // Both keys are canonical. Splicing all encoding gates still fails the
    // first source-dependent encoding equation in the single stored trace.
    a[encoding_start..].copy_from_slice(&b[encoding_start..]);
    assert_eq!(verify(&schedule, &inputs, &key_a, &message_a, &expected_a, &a), Err(Fault::Equation(cbd_end)));
    evaluate(&schedule, &mut a, cbd_end, OPERATIONS);

    // Even complete valid PRF and CBD traces from another seed cannot detach
    // from this graph's actual G coins producers.
    a[noise_start..encoding_start].copy_from_slice(&b[noise_start..encoding_start]);
    equation_in(verify(&schedule, &inputs, &key_a, &message_a, &expected_a, &a), g_end, noise_end);

    // Replacing the authoritative key and repairing H alone leaves G stale.
    assign_inputs(&inputs, &key_b, &message_a, &mut a);
    evaluate(&schedule, &mut a, 0, h_end);
    equation_in(verify(&schedule, &inputs, &key_b, &message_a, &expected_b, &a), h_end, g_end);
    evaluate(&schedule, &mut a, h_end, g_end);
    assert_eq!(verify(&schedule, &inputs, &key_b, &message_a, &expected_b, &a), Err(Fault::Equation(cbd_end)));
    evaluate(&schedule, &mut a, cbd_end, OPERATIONS);
    assert_eq!(verify(&schedule, &inputs, &key_b, &message_a, &expected_b, &a), Ok(()));

    // The authoritative m feeds G, then every PRF, then CBD. Repairing each
    // earlier stage cannot make retained downstream computations valid.
    let mut message_b = message_a;
    message_b[0] ^= 0x80;
    let expected_m = independent(&key_b, &message_b);
    assert_ne!(&expected_m.seed[32..], &expected_b.seed[32..]);
    assert!((0..NOISE_POLYS).any(|poly| (0..POLY_COEFFICIENTS).any(|coefficient|
        cbd_reference(&expected_m.noise[poly], coefficient) != cbd_reference(&expected_b.noise[poly], coefficient))));
    assign_inputs(&inputs, &key_b, &message_b, &mut a);
    evaluate(&schedule, &mut a, h_end, g_end);
    equation_in(verify(&schedule, &inputs, &key_b, &message_b, &expected_m, &a), g_end, noise_end);
    evaluate(&schedule, &mut a, g_end, noise_end);
    equation_in(verify(&schedule, &inputs, &key_b, &message_b, &expected_m, &a), noise_end, cbd_end);
    evaluate(&schedule, &mut a, noise_end, cbd_end);
    assert_eq!(verify(&schedule, &inputs, &key_b, &message_b, &expected_m, &a), Ok(()));

    // rho has no coefficient modulus restriction, but H still binds it. The
    // existing full encoding trace must stay unchanged through this repair.
    key_b[KEY_BYTES - 1] ^= 0x80;
    let expected_rho = independent(&key_b, &message_b);
    assert_ne!(expected_rho.key_hash, expected_m.key_hash);
    assign_inputs(&inputs, &key_b, &message_b, &mut a);
    assert_eq!(&a[encoding_start..], &b[encoding_start..]);
    equation_in(verify(&schedule, &inputs, &key_b, &message_b, &expected_rho, &a), 0, h_end);
    evaluate(&schedule, &mut a, 0, cbd_end);
    assert_eq!(&a[encoding_start..], &b[encoding_start..]);
    assert_eq!(verify(&schedule, &inputs, &key_b, &message_b, &expected_rho, &a), Ok(()));
}

#[test]
fn noncanonical_and_corrupted_assignments_are_rejected() {
    let inputs = Inputs::sequential();
    let schedule = build(&inputs, FIRST).unwrap();
    let mut key = example_key();
    let message = example_message();
    let expected = independent(&key, &message);
    let mut trace = make_trace(&schedule, &inputs, &key, &message, 0);
    assert_eq!(verify(&schedule, &inputs, &key, &message, &expected, &trace), Ok(()));
    assert_eq!(verify(&schedule, &inputs, &key, &message, &expected, &trace[..trace.len() - 1]), Err(Fault::Length));
    for wire in [ZERO, ONE] {
        trace[wire.index()] ^= 1;
        assert_eq!(verify(&schedule, &inputs, &key, &message, &expected, &trace), Err(Fault::Constants));
        trace[wire.index()] ^= 1;
    }
    for wire in [inputs.key[0], inputs.message[0]] {
        trace[wire.index()] ^= 1;
        assert_eq!(verify(&schedule, &inputs, &key, &message, &expected, &trace), Err(Fault::Source(wire.index())));
        trace[wire.index()] ^= 1;
    }
    let first = FIRST as usize;
    let saved = trace[first];
    trace[first] = 2;
    assert_eq!(verify(&schedule, &inputs, &key, &message, &expected, &trace), Err(Fault::Bitness(first)));
    trace[first] = saved;
    for wire in [Wire::new(FIRST), schedule.key_hash_bit(255).unwrap(), schedule.shared_secret_bit(255).unwrap(),
        schedule.coins_bit(255).unwrap(), schedule.noise_bit(8, 1023).unwrap(),
        schedule.coefficient_bit(8, 255, 0).unwrap(), schedule.residual_at(COEFFICIENTS - 1).unwrap()]
    {
        trace[wire.index()] ^= 1;
        assert_eq!(verify(&schedule, &inputs, &key, &message, &expected, &trace), Err(Fault::Equation(wire.id() - FIRST)));
        trace[wire.index()] ^= 1;
    }
    let mut wrong = expected;
    wrong.seed[31] ^= 1;
    assert_eq!(verify(&schedule, &inputs, &key, &message, &wrong, &trace), Err(Fault::Shared(255)));
    assert_eq!(verify(&schedule, &inputs, &key, &message, &expected, &trace), Ok(()));

    // H, G, all nine PRFs and all CBD outputs are correct for this input.
    // Mandatory canonical key residuals still reject coefficient 3329.
    put_coefficients(&mut key, 0, 3329, 1);
    assert_eq!(decode_key(&key, 0), 3329);
    for coefficient in 1..COEFFICIENTS { assert!(decode_key(&key, coefficient) < 3329); }
    assign_inputs(&inputs, &key, &message, &mut trace);
    evaluate(&schedule, &mut trace, 0, OPERATIONS);
    let noncanonical = independent(&key, &message);
    assert_eq!(verify(&schedule, &inputs, &key, &message, &noncanonical, &trace), Err(Fault::Residual(0)));
    let invalid = schedule.residual_at(0).unwrap();
    assert_eq!(trace[invalid.index()], 1);
    trace[invalid.index()] = 0;
    assert_eq!(verify(&schedule, &inputs, &key, &message, &noncanonical, &trace), Err(Fault::Equation(invalid.id() - FIRST)));
    trace[invalid.index()] = 1;
    put_coefficients(&mut key, 0, 0, 1);
    assign_inputs(&inputs, &key, &message, &mut trace);
    evaluate(&schedule, &mut trace, 0, OPERATIONS);
    assert_eq!(verify(&schedule, &inputs, &key, &message, &expected, &trace), Ok(()));
}
