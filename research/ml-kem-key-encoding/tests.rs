//! Bounded component tests for the fixed canonical key encoding schedule.
//!
//! The reference decodes three bytes into two unsigned twelve-bit integers
//! and compares each integer directly with 3329. It does not reproduce the
//! Boolean range predicate. The stored assignment checker reads supplied
//! values without repairing them or changing the expected gate equations.

use super::*;

const FIRST: u32 = 2 + KEY_BITS as u32;
const TOTAL: usize = FIRST as usize + OPERATIONS as usize;
const MODULUS: u16 = 3329;
const MAX_ALLOCATION_ELEMENT_BYTES: usize = 4 * (KEY_BITS + 1);

fn bounded_filled<T: Clone>(length: usize, value: T) -> Vec<T> {
    let bytes = length.checked_mul(core::mem::size_of::<T>()).unwrap();
    assert!(bytes <= MAX_ALLOCATION_ELEMENT_BYTES);
    let mut values = Vec::new();
    values.try_reserve_exact(length).expect("bounded test vector allocation");
    values.resize(length, value);
    values
}

fn input_wires() -> [Wire; KEY_BITS] {
    core::array::from_fn(|index| Wire::new(2 + index as u32))
}

// These byte and nibble formulas are independent of the schedule's linear
// coefficient-bit address calculation and of its Boolean gate predicate.
fn decode_coefficient(key: &[u8; KEY_BYTES], coefficient: usize) -> u16 {
    assert!(coefficient < COEFFICIENTS);
    let start = 3 * (coefficient / 2);
    if coefficient % 2 == 0 {
        u16::from(key[start]) + 256 * u16::from(key[start + 1] & 15)
    } else {
        u16::from(key[start + 1] >> 4) + 16 * u16::from(key[start + 2])
    }
}

fn pack_pair(key: &mut [u8; KEY_BYTES], pair: usize, even: u16, odd: u16) {
    assert!(pair < COEFFICIENTS / 2 && even < 4096 && odd < 4096);
    let start = pair * 3;
    key[start] = even as u8;
    key[start + 1] = ((even >> 8) as u8) | (((odd & 15) as u8) << 4);
    key[start + 2] = (odd >> 4) as u8;
}

fn reference_bit_index(coefficient: usize, bit: usize) -> usize {
    assert!(coefficient < COEFFICIENTS && bit < 12);
    let start = 3 * (coefficient / 2);
    let (byte, low_bit) = if coefficient % 2 == 0 {
        if bit < 8 { (start, bit) } else { (start + 1, bit - 8) }
    } else if bit < 4 {
        (start + 1, bit + 4)
    } else {
        (start + 2, bit - 4)
    };
    8 * byte + (7 - low_bit)
}

fn write_input_values(key: &[u8; KEY_BYTES], values: &mut [u8]) {
    assert_eq!(values.len(), TOTAL);
    values[ZERO.index()] = 0;
    values[ONE.index()] = 1;
    for (byte_index, byte) in key.iter().copied().enumerate() {
        for bit in 0..8 {
            values[2 + 8 * byte_index + bit] = (byte >> (7 - bit)) & 1;
        }
    }
}

// Evaluation is used only to create an initial assignment. Every caller
// supplies the standard dense input namespace. The checker below is separate.
fn evaluate(schedule: &KeyEncodingSchedule<'_>, key: &[u8; KEY_BYTES]) -> Vec<u8> {
    assert_eq!(schedule.first_output(), FIRST);
    assert_eq!(schedule.logical_nodes() as usize, TOTAL);
    let mut values = bounded_filled(TOTAL, 0u8);
    write_input_values(key, &mut values);
    for (ordinal, descriptor) in schedule.iter().enumerate() {
        let gate = descriptor.unwrap();
        assert_eq!(gate.output.index(), FIRST as usize + ordinal);
        assert!(gate.left.id() < gate.output.id() && gate.right.id() < gate.output.id());
        let left = values[gate.left.index()];
        let right = values[gate.right.index()];
        values[gate.output.index()] = match gate.kind {
            GateKind::Xor => left ^ right,
            GateKind::And => left & right,
        };
    }
    values
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rejection {
    Length,
    Constant(usize),
    NonBoolean(usize),
    Input(usize),
    Equation(u32),
    Residual(usize),
}

fn check_stored(
    schedule: &KeyEncodingSchedule<'_>,
    key: &[u8; KEY_BYTES],
    values: &[u8],
) -> Result<(), Rejection> {
    assert_eq!(schedule.first_output(), FIRST);
    assert_eq!(schedule.logical_nodes() as usize, TOTAL);
    if values.len() != TOTAL { return Err(Rejection::Length); }
    if values[0] != 0 { return Err(Rejection::Constant(0)); }
    if values[1] != 1 { return Err(Rejection::Constant(1)); }
    for (index, value) in values.iter().copied().enumerate() {
        if value > 1 { return Err(Rejection::NonBoolean(index)); }
    }
    for (byte_index, byte) in key.iter().copied().enumerate() {
        for bit in 0..8 {
            let index = 2 + 8 * byte_index + bit;
            if values[index] != ((byte >> (7 - bit)) & 1) {
                return Err(Rejection::Input(index));
            }
        }
    }
    for descriptor in schedule.iter() {
        let gate = descriptor.unwrap();
        let left = values[gate.left.index()];
        let right = values[gate.right.index()];
        let expected = match gate.kind {
            GateKind::Xor => left ^ right,
            GateKind::And => left & right,
        };
        if values[gate.output.index()] != expected {
            return Err(Rejection::Equation(gate.output.id()));
        }
    }
    for coefficient in 0..COEFFICIENTS {
        let residual = schedule.residual_at(coefficient).unwrap();
        if values[residual.index()] != 0 {
            return Err(Rejection::Residual(coefficient));
        }
    }
    Ok(())
}

fn compare_decoded_residuals(
    schedule: &KeyEncodingSchedule<'_>,
    key: &[u8; KEY_BYTES],
    values: &[u8],
) -> Option<usize> {
    let mut first_invalid = None;
    for coefficient in 0..COEFFICIENTS {
        let invalid = decode_coefficient(key, coefficient) >= MODULUS;
        let wire = schedule.residual_at(coefficient).unwrap();
        assert_eq!(values[wire.index()], u8::from(invalid), "coefficient {coefficient}");
        if invalid && first_invalid.is_none() { first_invalid = Some(coefficient); }
    }
    first_invalid
}

fn expected_check(first_invalid: Option<usize>) -> Result<(), Rejection> {
    match first_invalid {
        Some(coefficient) => Err(Rejection::Residual(coefficient)),
        None => Ok(()),
    }
}

#[test]
fn namespace_bounds_and_gate_topology_are_exact() {
    assert_eq!((KEY_BYTES, ENCODED_BYTES, SEED_BYTES, COEFFICIENTS), (1568, 1536, 32, 1024));
    assert_eq!(KEY_BITS, 12544);
    assert_eq!(OPERATIONS_PER_COEFFICIENT, 22);
    assert_eq!(OPERATIONS, 22528);
    assert_eq!(FIRST, 12546);
    assert_eq!(TOTAL, 35074);
    assert_eq!(MAX_LOGICAL_NODES, 5_000_000);
    assert_eq!(core::mem::size_of::<GateSpec>(), 16);
    assert_eq!((ZERO.id(), ONE.id()), (0, 1));
    let mut wires = input_wires();
    {
        let schedule = KeyEncodingSchedule::new(&wires, FIRST).unwrap();
        assert_eq!(schedule.first_output(), FIRST);
        assert_eq!(schedule.logical_nodes() as usize, TOTAL);
        assert_eq!(schedule.operation_count(), OPERATIONS);
        let mut seen = [false; ENCODED_BYTES * 8];
        for coefficient in 0..COEFFICIENTS {
            for bit in 0..12 {
                let source = schedule.coefficient_bit(coefficient, bit).unwrap();
                let input = reference_bit_index(coefficient, bit);
                assert_eq!(source, wires[input]);
                assert!(input < ENCODED_BYTES * 8 && !seen[input]);
                seen[input] = true;
            }
            assert_eq!(schedule.residual_at(coefficient).unwrap().id(),
                FIRST + 22 * coefficient as u32 + 21);
        }
        assert!(seen.iter().all(|value| *value));
        let mut iterator = schedule.iter();
        let mut xor_count = 0;
        let mut and_count = 0;
        for ordinal in 0..OPERATIONS {
            let remaining = (OPERATIONS - ordinal) as usize;
            assert_eq!(iterator.len(), remaining);
            assert_eq!(iterator.size_hint(), (remaining, Some(remaining)));
            let gate = iterator.next().unwrap().unwrap();
            assert_eq!(gate, schedule.gate_at(ordinal).unwrap());
            assert_eq!(gate.output.id(), FIRST + ordinal);
            let coefficient_start = FIRST + (ordinal / 22) * 22;
            for source in [gate.left, gate.right] {
                assert!(source.id() < gate.output.id());
                if source.id() >= FIRST {
                    assert!(source.id() >= coefficient_start);
                } else {
                    assert!(source.index() < 2 + ENCODED_BYTES * 8);
                }
            }
            match gate.kind {
                GateKind::Xor => xor_count += 1,
                GateKind::And => and_count += 1,
            }
        }
        assert_eq!((xor_count, and_count), (11264, 11264));
        assert_eq!(iterator.len(), 0);
        assert_eq!(iterator.size_hint(), (0, Some(0)));
        assert_eq!(iterator.next(), None);
        assert_eq!(iterator.next(), None);
        assert_eq!(schedule.gate_at(OPERATIONS), Err(Error::Index));
        assert_eq!(schedule.gate_at(u32::MAX), Err(Error::Index));
        for (coefficient, bit) in [(COEFFICIENTS, 0), (0, 12), (usize::MAX, usize::MAX)] {
            assert_eq!(schedule.coefficient_bit(coefficient, bit), Err(Error::Index));
        }
        assert_eq!(schedule.residual_at(COEFFICIENTS), Err(Error::Index));
        assert_eq!(schedule.residual_at(usize::MAX), Err(Error::Index));
    }
    assert_eq!(KeyEncodingSchedule::new(&wires[..KEY_BITS - 1], FIRST).unwrap_err(), Error::Length);
    assert_eq!(KeyEncodingSchedule::new(&[], FIRST).unwrap_err(), Error::Length);
    assert_eq!(KeyEncodingSchedule::new(&wires[..KEY_BITS - 1], u32::MAX).unwrap_err(), Error::Length);
    {
        let too_many = bounded_filled(KEY_BITS + 1, ZERO);
        assert_eq!(KeyEncodingSchedule::new(&too_many, FIRST).unwrap_err(), Error::Length);
    }
    assert_eq!(KeyEncodingSchedule::new(&wires, 0).unwrap_err(), Error::Namespace);
    assert_eq!(KeyEncodingSchedule::new(&wires, 1).unwrap_err(), Error::Namespace);
    assert_eq!(KeyEncodingSchedule::new(&wires, u32::MAX).unwrap_err(), Error::Arithmetic);
    assert_eq!(KeyEncodingSchedule::new(&wires, u32::MAX - OPERATIONS + 1).unwrap_err(), Error::Arithmetic);
    assert_eq!(KeyEncodingSchedule::new(&wires, u32::MAX - OPERATIONS).unwrap_err(), Error::Limit);
    let last_first = MAX_LOGICAL_NODES - OPERATIONS;
    {
        let edge = KeyEncodingSchedule::new(&wires, last_first).unwrap();
        assert_eq!(edge.logical_nodes(), MAX_LOGICAL_NODES);
        let last = edge.gate_at(OPERATIONS - 1).unwrap();
        assert_eq!(last.output.id(), MAX_LOGICAL_NODES - 1);
        assert!(last.left.id() < last.output.id() && last.right.id() < last.output.id());
    }
    assert_eq!(KeyEncodingSchedule::new(&wires, last_first + 1).unwrap_err(), Error::Limit);
    // Check both coefficient ends and both rho ends. Rho must not evade the
    // source namespace rule merely because its values do not enter a gate.
    for index in [0, ENCODED_BYTES * 8 - 1, ENCODED_BYTES * 8, KEY_BITS - 1] {
        let saved = wires[index];
        for invalid in [FIRST, u32::MAX] {
            wires[index] = Wire::new(invalid);
            assert_eq!(KeyEncodingSchedule::new(&wires, FIRST).unwrap_err(), Error::Source);
        }
        wires[index] = saved;
    }
    // Aliasing existing constants or other existing input IDs is permitted.
    wires[KEY_BITS - 1] = wires[0];
    assert!(KeyEncodingSchedule::new(&wires, FIRST).is_ok());
    wires.fill(ZERO);
    assert!(KeyEncodingSchedule::new(&wires, 2).is_ok());
    wires.fill(ONE);
    assert!(KeyEncodingSchedule::new(&wires, 2).is_ok());
    wires[KEY_BITS - 1] = Wire::new(2);
    assert_eq!(KeyEncodingSchedule::new(&wires, 2).unwrap_err(), Error::Source);
}

#[test]
fn all_coefficients_match_independent_byte_decoding() {
    let wires = input_wires();
    let schedule = KeyEncodingSchedule::new(&wires, FIRST).unwrap();
    // Each pass covers 0..4095 in four full keys. Swapping each pair in the
    // second pass places every value in both packed coefficient parities.
    for swap in [false, true] {
        for band in 0..4 {
            let mut key = [0u8; KEY_BYTES];
            for pair in 0..COEFFICIENTS / 2 {
                let low = (band * COEFFICIENTS + 2 * pair) as u16;
                let high = low + 1;
                let (even, odd) = if swap { (high, low) } else { (low, high) };
                pack_pair(&mut key, pair, even, odd);
            }
            for (index, byte) in key[ENCODED_BYTES..].iter_mut().enumerate() {
                *byte = (17 * index + band) as u8;
            }
            let values = evaluate(&schedule, &key);
            for coefficient in 0..COEFFICIENTS {
                let expected = band * COEFFICIENTS
                    + (coefficient ^ (if swap { 1usize } else { 0 }));
                assert_eq!(decode_coefficient(&key, coefficient), expected as u16);
            }
            let first_invalid = compare_decoded_residuals(&schedule, &key, &values);
            let expected_first = if band == 3 { Some(if swap { 256 } else { 257 }) } else { None };
            assert_eq!(first_invalid, expected_first);
            assert_eq!(check_stored(&schedule, &key, &values), expected_check(first_invalid));
        }
    }
}

#[test]
fn key_packing_and_seed_boundaries_are_exact() {
    let wires = input_wires();
    let schedule = KeyEncodingSchedule::new(&wires, FIRST).unwrap();
    {
        let mut key = [0u8; KEY_BYTES];
        let mut values = evaluate(&schedule, &key);
        assert_eq!(compare_decoded_residuals(&schedule, &key, &values), None);
        assert_eq!(check_stored(&schedule, &key, &values), Ok(()));
        // Modify only the authoritative rho inputs. All stored gate outputs
        // remain untouched and must still satisfy every equation and residual.
        key[ENCODED_BYTES..].fill(0xff);
        write_input_values(&key, &mut values);
        assert_eq!(check_stored(&schedule, &key, &values), Ok(()));
        for (index, byte) in key[ENCODED_BYTES..].iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(73).wrapping_add(19);
        }
        write_input_values(&key, &mut values);
        assert_eq!(check_stored(&schedule, &key, &values), Ok(()));
    }
    {
        let key = [0xff; KEY_BYTES];
        let values = evaluate(&schedule, &key);
        for coefficient in 0..COEFFICIENTS {
            assert_eq!(decode_coefficient(&key, coefficient), 4095);
        }
        assert_eq!(compare_decoded_residuals(&schedule, &key, &values), Some(0));
        assert_eq!(check_stored(&schedule, &key, &values), Err(Rejection::Residual(0)));
    }
    {
        let fixtures = [0u16, 1, 255, 256, 3071, 3072, 3327, 3328, 3329, 3583, 3584, 4095];
        let mut key = [0u8; KEY_BYTES];
        for pair in 0..COEFFICIENTS / 2 {
            pack_pair(&mut key, pair, fixtures[(2 * pair) % fixtures.len()],
                fixtures[(2 * pair + 1) % fixtures.len()]);
        }
        let values = evaluate(&schedule, &key);
        for coefficient in 0..COEFFICIENTS {
            assert_eq!(decode_coefficient(&key, coefficient), fixtures[coefficient % fixtures.len()]);
        }
        // Coefficients straddling each 256-coefficient polynomial boundary,
        // the first pair and the last pair retain their original bit IDs.
        for coefficient in [0, 1, 254, 255, 256, 257, 510, 511, 512, 513, 766, 767, 768, 769, 1022, 1023] {
            for bit in 0..12 {
                assert_eq!(schedule.coefficient_bit(coefficient, bit).unwrap(),
                    wires[reference_bit_index(coefficient, bit)]);
            }
        }
        assert_eq!(compare_decoded_residuals(&schedule, &key, &values), Some(8));
        assert_eq!(check_stored(&schedule, &key, &values), Err(Rejection::Residual(8)));
    }
    {
        let mut key = [0u8; KEY_BYTES];
        // Literal bytes independently pin both nibble directions. The final
        // two coefficients are 3328 and 3329, immediately before rho.
        key[..3].copy_from_slice(&[0x34, 0xa2, 0xbc]);
        key[ENCODED_BYTES - 3..ENCODED_BYTES].copy_from_slice(&[0x00, 0x1d, 0xd0]);
        key[ENCODED_BYTES] = 0xff;
        key[KEY_BYTES - 1] = 0xa5;
        assert_eq!(decode_coefficient(&key, 0), 0x234);
        assert_eq!(decode_coefficient(&key, 1), 0xbca);
        assert_eq!(decode_coefficient(&key, COEFFICIENTS - 2), 3328);
        assert_eq!(decode_coefficient(&key, COEFFICIENTS - 1), 3329);
        assert_eq!(schedule.coefficient_bit(COEFFICIENTS - 1, 11).unwrap(),
            wires[8 * (ENCODED_BYTES - 1)]);
        let values = evaluate(&schedule, &key);
        assert_eq!(compare_decoded_residuals(&schedule, &key, &values), Some(COEFFICIENTS - 1));
        assert_eq!(check_stored(&schedule, &key, &values), Err(Rejection::Residual(COEFFICIENTS - 1)));
    }
}

#[test]
fn stored_assignment_mutations_are_rejected() {
    let wires = input_wires();
    let schedule = KeyEncodingSchedule::new(&wires, FIRST).unwrap();
    let fixtures = [0u16, 1, 255, 256, 3071, 3072, 3327, 3328];
    let mut key = [0u8; KEY_BYTES];
    for pair in 0..COEFFICIENTS / 2 {
        pack_pair(&mut key, pair, fixtures[(2 * pair) % fixtures.len()],
            fixtures[(2 * pair + 1) % fixtures.len()]);
    }
    key[ENCODED_BYTES..].fill(0xa5);
    {
        let mut values = evaluate(&schedule, &key);
        assert_eq!(check_stored(&schedule, &key, &values), Ok(()));
        assert_eq!(check_stored(&schedule, &key, &values[..TOTAL - 1]), Err(Rejection::Length));
        {
            let oversized = bounded_filled(TOTAL + 1, 0u8);
            assert_eq!(check_stored(&schedule, &key, &oversized), Err(Rejection::Length));
        }
        for index in [0usize, 1] {
            let saved = values[index];
            values[index] ^= 1;
            assert_eq!(check_stored(&schedule, &key, &values), Err(Rejection::Constant(index)));
            assert_eq!(values[index], saved ^ 1);
            values[index] = saved;
            assert_eq!(check_stored(&schedule, &key, &values), Ok(()));
        }
        for bit in [0, 7, 8, ENCODED_BYTES * 8 - 1, ENCODED_BYTES * 8, KEY_BITS - 1] {
            let index = 2 + bit;
            let saved = values[index];
            values[index] ^= 1;
            assert_eq!(check_stored(&schedule, &key, &values), Err(Rejection::Input(index)));
            assert_eq!(values[index], saved ^ 1);
            values[index] = saved;
            assert_eq!(check_stored(&schedule, &key, &values), Ok(()));
        }
        for index in [2, 2 + ENCODED_BYTES * 8, FIRST as usize] {
            let saved = values[index];
            values[index] = 2;
            assert_eq!(check_stored(&schedule, &key, &values), Err(Rejection::NonBoolean(index)));
            assert_eq!(values[index], 2);
            values[index] = saved;
            assert_eq!(check_stored(&schedule, &key, &values), Ok(()));
        }
        // Change stored XOR, AND, intermediate and terminal outputs at fixed
        // locations. The first broken producer must be rejected exactly.
        for ordinal in [0, 8, 15, 16, 19, 20, 21, 22 * 511 + 18, OPERATIONS - 1] {
            let index = FIRST as usize + ordinal as usize;
            let saved = values[index];
            values[index] ^= 1;
            assert_eq!(check_stored(&schedule, &key, &values),
                Err(Rejection::Equation(index as u32)));
            assert_eq!(values[index], saved ^ 1);
            values[index] = saved;
            assert_eq!(check_stored(&schedule, &key, &values), Ok(()));
        }
        key[0] ^= 0x80;
        assert_eq!(check_stored(&schedule, &key, &values), Err(Rejection::Input(2)));
        key[0] ^= 0x80;
        assert_eq!(check_stored(&schedule, &key, &values), Ok(()));
    }
    {
        // This assignment satisfies all gate equations but has a genuinely
        // noncanonical coefficient. Erasing its residual breaks the equation.
        pack_pair(&mut key, 0, 3329, 3328);
        let mut values = evaluate(&schedule, &key);
        assert_eq!(check_stored(&schedule, &key, &values), Err(Rejection::Residual(0)));
        let residual = schedule.residual_at(0).unwrap();
        assert_eq!(values[residual.index()], 1);
        values[residual.index()] = 0;
        assert_eq!(check_stored(&schedule, &key, &values),
            Err(Rejection::Equation(residual.id())));
        assert_eq!(values[residual.index()], 0);
        values[residual.index()] = 1;
        assert_eq!(check_stored(&schedule, &key, &values), Err(Rejection::Residual(0)));
    }
}
