//! New joined-relation tests; no earlier test module is imported or replayed.
//! The immutable checker reads the supplied witness and never repairs it.
#![forbid(unsafe_code)]

use super::*;

#[path = "reference.rs"]
mod reference;

const HEAP_ELEMENT_CAP: usize = 16 * 1024 * 1024;
const VECTOR_ELEMENT_CAP: usize = 5_000_001;

struct Sources {
    key: [Wire; KEY_BITS],
    chain: [Wire; CHAIN_BITS],
    first: u32,
}

impl Sources {
    fn new(kind: RecipientKind) -> Self {
        let key_start = match kind { RecipientKind::Envelope => 2, RecipientKind::Note => 258 };
        let mut sources = Self {
            key: [ZERO; KEY_BITS], chain: [ZERO; CHAIN_BITS],
            first: key_start + KEY_BITS as u32,
        };
        for (i, wire) in sources.key.iter_mut().enumerate() {
            *wire = Wire::new(key_start + i as u32);
        }
        for (i, wire) in sources.chain.iter_mut().enumerate() {
            *wire = Wire::new(2 + i as u32);
        }
        sources
    }
}

fn construct(kind: RecipientKind, sources: &Sources, first: u32) -> Result<RecipientSchedule<'_>, Error> {
    match kind {
        RecipientKind::Envelope => RecipientSchedule::envelope(&sources.key, first),
        RecipientKind::Note => RecipientSchedule::note(&sources.chain, &sources.key, first),
    }
}

// Byte arithmetic independent of coefficient_bit and the Boolean predicate.
fn decoded_coefficient(key: &[u8; KEY_BYTES], coefficient: usize) -> u16 {
    assert!(coefficient < COEFFICIENTS);
    let start = 3 * (coefficient / 2);
    if coefficient % 2 == 0 {
        u16::from(key[start]) + 256 * u16::from(key[start + 1] & 15)
    } else {
        u16::from(key[start + 1] >> 4) + 16 * u16::from(key[start + 2])
    }
}

fn put_pair(key: &mut [u8; KEY_BYTES], pair: usize, even: u16, odd: u16) {
    assert!(pair < COEFFICIENTS / 2 && even < 4096 && odd < 4096);
    let start = 3 * pair;
    key[start] = (even & 255) as u8;
    key[start + 1] = ((even >> 8) | ((odd & 15) << 4)) as u8;
    key[start + 2] = (odd >> 4) as u8;
}

fn fixture_key() -> [u8; KEY_BYTES] {
    let mut key = [0u8; KEY_BYTES];
    let boundary = [0u16, 1, 255, 256, 3327, 3328];
    for pair in 0..COEFFICIENTS / 2 {
        put_pair(&mut key, pair, boundary[(2 * pair) % boundary.len()],
            boundary[(2 * pair + 1) % boundary.len()]);
    }
    for (i, byte) in key[ENCODED_BYTES..].iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(73).wrapping_add(0xa5);
    }
    key
}

fn fixture_chain() -> [u8; 32] {
    let mut chain = [0u8; 32];
    for (i, byte) in chain.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(41).wrapping_add(0x53);
    }
    chain
}

fn append_field(message: &mut [u8; 1656], used: &mut usize, field: &[u8]) {
    let length = u32::try_from(field.len()).unwrap().to_be_bytes();
    let end = used.checked_add(4).unwrap();
    message[*used..end].copy_from_slice(&length);
    *used = end;
    let end = used.checked_add(field.len()).unwrap();
    assert!(end <= message.len());
    message[*used..end].copy_from_slice(field);
    *used = end;
}

// This frame is assembled from bytes, without consulting candidate framing.
fn expected_digest(kind: RecipientKind, key: &[u8; KEY_BYTES], chain: &[u8; 32]) -> [u8; 64] {
    let mut message = [0u8; 1656];
    let mut used = 0;
    match kind {
        RecipientKind::Envelope => {
            append_field(&mut message, &mut used, b"z0.lab.crypto-lab.recipient-key.v1");
            append_field(&mut message, &mut used, key);
            assert_eq!(used, 1610);
        }
        RecipientKind::Note => {
            append_field(&mut message, &mut used, b"z0.lab.relation-lab.recipient-key-binding.v2");
            append_field(&mut message, &mut used, chain);
            append_field(&mut message, &mut used, key);
            assert_eq!(used, 1656);
        }
    }
    reference::word_hash(&message[..used])
}

fn bit(bytes: &[u8], index: usize) -> u8 { (bytes[index / 8] >> (7 - index % 8)) & 1 }

fn set_prefix(
    kind: RecipientKind, sources: &Sources, values: &mut [u8],
    key: &[u8; KEY_BYTES], chain: &[u8; 32],
) {
    values[ZERO.index()] = 0;
    values[ONE.index()] = 1;
    for (i, wire) in sources.key.iter().enumerate() { values[wire.index()] = bit(key, i); }
    if kind == RecipientKind::Note {
        for (i, wire) in sources.chain.iter().enumerate() { values[wire.index()] = bit(chain, i); }
    }
}

fn evaluate_range(schedule: &RecipientSchedule<'_>, values: &mut [u8], start: u32, end: u32) {
    assert!(start <= end && end <= schedule.operation_count());
    assert_eq!(values.len(), schedule.logical_nodes() as usize);
    for operation in start..end {
        let gate = schedule.gate_at(operation).unwrap();
        let left = values[gate.left.index()];
        let right = values[gate.right.index()];
        assert!(left <= 1 && right <= 1);
        values[gate.output.index()] = match gate.kind {
            GateKind::Xor => left ^ right, GateKind::And => left & right,
        };
    }
}

fn trace(
    schedule: &RecipientSchedule<'_>, sources: &Sources, key: &[u8; KEY_BYTES], chain: &[u8; 32],
    other_live_elements: usize,
) -> Vec<u8> {
    let length = schedule.logical_nodes() as usize;
    assert!(length <= MAX_LOGICAL_NODES as usize && length <= VECTOR_ELEMENT_CAP);
    let bytes = length.checked_mul(core::mem::size_of::<u8>()).unwrap();
    let simultaneous = bytes.checked_add(other_live_elements).unwrap();
    // The caller counts any other witness. The retained word reference adds
    // at most 1728 padding bytes, including when both witnesses are live.
    assert!(simultaneous.checked_add(1728).unwrap() <= HEAP_ELEMENT_CAP);
    let mut values = Vec::new();
    values.try_reserve_exact(length).expect("bounded witness allocation");
    values.resize(length, 0u8);
    set_prefix(schedule.kind(), sources, &mut values, key, chain);
    evaluate_range(schedule, &mut values, 0, schedule.operation_count());
    values
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rejection {
    Length, Constant, Bitness(usize), Input(usize), Descriptor,
    Equation(u32), Digest(usize), Residual(usize),
}

// The stored assignment is immutable. All sources, every equation, and all
// actual digest and required-zero producers belong to this one assignment.
fn check(
    schedule: &RecipientSchedule<'_>, sources: &Sources, key: &[u8; KEY_BYTES], chain: &[u8; 32],
    expected: &[u8; 64], values: &[u8],
) -> Result<(), Rejection> {
    if values.len() != schedule.logical_nodes() as usize { return Err(Rejection::Length); }
    if values[ZERO.index()] != 0 || values[ONE.index()] != 1 { return Err(Rejection::Constant); }
    for (i, value) in values.iter().enumerate() {
        if *value > 1 { return Err(Rejection::Bitness(i)); }
    }
    for (i, wire) in sources.key.iter().enumerate() {
        if values[wire.index()] != bit(key, i) { return Err(Rejection::Input(wire.index())); }
    }
    if schedule.kind() == RecipientKind::Note {
        for (i, wire) in sources.chain.iter().enumerate() {
            if values[wire.index()] != bit(chain, i) { return Err(Rejection::Input(wire.index())); }
        }
    }
    for (operation, result) in schedule.iter().enumerate() {
        let gate = result.map_err(|_| Rejection::Descriptor)?;
        if gate.output.id() != schedule.first_output() + operation as u32
            || gate.left.id() >= gate.output.id() || gate.right.id() >= gate.output.id()
        { return Err(Rejection::Descriptor); }
        let actual = match gate.kind {
            GateKind::Xor => values[gate.left.index()] ^ values[gate.right.index()],
            GateKind::And => values[gate.left.index()] & values[gate.right.index()],
        };
        if values[gate.output.index()] != actual { return Err(Rejection::Equation(operation as u32)); }
    }
    for (i, wire) in schedule.digest_wires().iter().enumerate() {
        if values[wire.index()] != bit(expected, i) { return Err(Rejection::Digest(i)); }
    }
    for coefficient in 0..COEFFICIENTS {
        let wire = schedule.residual_at(coefficient).map_err(|_| Rejection::Descriptor)?;
        if values[wire.index()] != 0 { return Err(Rejection::Residual(coefficient)); }
    }
    Ok(())
}

fn assert_hash_equation_failure(result: Result<(), Rejection>, hash_operations: u32) {
    assert!(matches!(result, Err(Rejection::Equation(operation)) if operation < hash_operations));
}

#[test]
fn joined_namespace_and_source_boundaries_are_exact() {
    assert_eq!((KEY_BYTES, KEY_BITS, ENCODED_BYTES, SEED_BYTES), (1568, 12544, 1536, 32));
    assert_eq!((COEFFICIENTS, CHAIN_BITS, MAX_LOGICAL_NODES), (1024, 256, 5_000_000));
    assert_eq!((ZERO.id(), ONE.id()), (0, 1));
    assert_eq!(core::mem::size_of::<Wire>(), 4);
    assert_eq!(core::mem::size_of::<GateSpec>(), 16);
    for kind in [RecipientKind::Envelope, RecipientKind::Note] {
        let mut sources = Sources::new(kind);
        let (hash, operations, xor, and, nodes, latest_first) = match kind {
            RecipientKind::Envelope => (4_431_226, 4_453_754, 3_559_290, 894_464, 4_466_300, 546_246),
            RecipientKind::Note => (4_623_888, 4_646_416, 3_713_552, 932_864, 4_659_218, 353_584),
        };
        {
            let schedule = construct(kind, &sources, sources.first).unwrap();
            assert_eq!(schedule.kind(), kind);
            assert_eq!(schedule.first_output(), sources.first);
            assert_eq!(schedule.hash_operation_count(), hash);
            assert_eq!(schedule.operation_count(), operations);
            assert_eq!(schedule.logical_nodes(), nodes);
            assert_eq!(schedule.encoding_first_output(), sources.first + hash);
            assert_eq!(operations - hash, ENCODING_OPERATIONS);
            assert_eq!(hash, if kind == RecipientKind::Envelope {
                ENVELOPE_HASH_OPERATIONS
            } else { NOTE_HASH_OPERATIONS });
            for operation in [0, hash - 1, hash, operations - 1] {
                assert_eq!(schedule.gate_at(operation).unwrap().output.id(), sources.first + operation);
            }
            assert!(matches!(schedule.gate_at(operations), Err(Error::Index)));
            assert!(matches!(schedule.gate_at(u32::MAX), Err(Error::Index)));
            let digest = schedule.digest_wires();
            for (i, wire) in digest.iter().enumerate() {
                assert!(wire.id() >= sources.first && wire.id() < schedule.encoding_first_output());
                assert_eq!(schedule.gate_at(wire.id() - sources.first).unwrap().output, *wire);
                for previous in &digest[..i] { assert_ne!(previous, wire); }
            }
            for coefficient in 0..COEFFICIENTS {
                let residual = schedule.residual_at(coefficient).unwrap();
                let operation = hash + coefficient as u32 * 22 + 21;
                assert_eq!(residual.id(), sources.first + operation);
                let gate = schedule.gate_at(operation).unwrap();
                assert_eq!(gate.output, residual);
                assert_eq!(gate.kind, GateKind::And);
                // Independent explicit even/odd byte layout, not the packed
                // bit-index expression used by the candidate encoding.
                for coefficient_bit in 0..12 {
                    let byte_start = 3 * (coefficient / 2);
                    let (byte, byte_bit) = if coefficient % 2 == 0 {
                        if coefficient_bit < 8 { (byte_start, coefficient_bit) }
                        else { (byte_start + 1, coefficient_bit - 8) }
                    } else if coefficient_bit < 4 { (byte_start + 1, coefficient_bit + 4) }
                    else { (byte_start + 2, coefficient_bit - 4) };
                    let source = sources.key[8 * byte + 7 - byte_bit];
                    assert_eq!(schedule.coefficient_bit(coefficient, coefficient_bit).unwrap(), source);
                }
            }
            assert!(matches!(schedule.residual_at(COEFFICIENTS), Err(Error::Index)));
            assert!(matches!(schedule.coefficient_bit(COEFFICIENTS, 0), Err(Error::Index)));
            assert!(matches!(schedule.coefficient_bit(0, 12), Err(Error::Index)));
            let mut iterator = schedule.iter();
            assert_eq!(iterator.len(), operations as usize);
            assert_eq!(iterator.size_hint(), (operations as usize, Some(operations as usize)));
            let mut counts = [0u32; 2];
            for operation in 0..operations {
                let gate = iterator.next().unwrap().unwrap();
                assert_eq!(gate.output.id(), sources.first + operation);
                assert!(gate.left.id() < gate.output.id() && gate.right.id() < gate.output.id());
                counts[match gate.kind { GateKind::Xor => 0, GateKind::And => 1 }] += 1;
            }
            assert_eq!(counts, [xor, and]);
            assert_eq!(iterator.len(), 0);
            assert_eq!(iterator.size_hint(), (0, Some(0)));
            assert!(iterator.next().is_none());
            assert!(iterator.next().is_none());
        }
        assert_eq!(construct(kind, &sources, latest_first).unwrap().logical_nodes(), MAX_LOGICAL_NODES);
        assert!(matches!(construct(kind, &sources, latest_first + 1), Err(Error::Limit)));
        assert!(matches!(construct(kind, &sources, u32::MAX), Err(Error::Arithmetic)));
        for first in [0, 1] {
            assert!(matches!(construct(kind, &sources, first), Err(Error::Namespace)));
        }
        // Coefficient and rho endpoints must all use the original prefix.
        // A later encoding prefix must not legitimize any hash output as input.
        for index in [0, ENCODED_BYTES * 8 - 1, ENCODED_BYTES * 8, KEY_BITS - 1] {
            let original = sources.key[index];
            for id in [sources.first, sources.first + hash - 1, sources.first + hash, u32::MAX] {
                sources.key[index] = Wire::new(id);
                assert!(matches!(construct(kind, &sources, sources.first), Err(Error::Source)));
            }
            sources.key[index] = original;
        }
        if kind == RecipientKind::Note {
            for index in [0, CHAIN_BITS - 1] {
                let original = sources.chain[index];
                for id in [sources.first, sources.first + hash - 1, u32::MAX] {
                    sources.chain[index] = Wire::new(id);
                    assert!(matches!(construct(kind, &sources, sources.first), Err(Error::Source)));
                }
                sources.chain[index] = original;
            }
        }
        assert!(construct(kind, &sources, sources.first).is_ok());
    }
}

#[test]
fn canonical_joined_recipients_match_independent_references() {
    let key = fixture_key();
    let mut chain = fixture_chain();
    for kind in [RecipientKind::Envelope, RecipientKind::Note] {
        let sources = Sources::new(kind);
        let schedule = construct(kind, &sources, sources.first).unwrap();
        let expected = expected_digest(kind, &key, &chain);
        let mut values = trace(&schedule, &sources, &key, &chain, 0);
        assert_eq!(check(&schedule, &sources, &key, &chain, &expected, &values), Ok(()));
        for coefficient in 0..COEFFICIENTS {
            let independent = decoded_coefficient(&key, coefficient);
            assert!(independent < 3329);
            let mut from_borrowed_sources = 0u16;
            for weight in 0..12 {
                let wire = schedule.coefficient_bit(coefficient, weight).unwrap();
                from_borrowed_sources |= u16::from(values[wire.index()]) << weight;
            }
            assert_eq!(from_borrowed_sources, independent);
            assert_eq!(values[schedule.residual_at(coefficient).unwrap().index()], 0);
        }
        if kind == RecipientKind::Note {
            // Chain is part of this closed note hash, even with unchanged key.
            chain[31] ^= 0x80;
            set_prefix(kind, &sources, &mut values, &key, &chain);
            let changed = expected_digest(kind, &key, &chain);
            assert_ne!(changed, expected);
            assert_hash_equation_failure(check(&schedule, &sources, &key, &chain, &changed, &values),
                schedule.hash_operation_count());
            evaluate_range(&schedule, &mut values, 0, schedule.hash_operation_count());
            assert_eq!(check(&schedule, &sources, &key, &chain, &changed, &values), Ok(()));
        }
    }
}

#[test]
fn detached_key_traces_are_rejected() {
    let kind = RecipientKind::Envelope;
    let sources = Sources::new(kind);
    let schedule = construct(kind, &sources, sources.first).unwrap();
    let mut key_a = fixture_key();
    let mut key_b = key_a;
    put_pair(&mut key_b, 0, 1, 1);
    assert_eq!((decoded_coefficient(&key_a, 0), decoded_coefficient(&key_b, 0)), (0, 1));
    let chain = fixture_chain();
    let digest_a = expected_digest(kind, &key_a, &chain);
    let digest_b = expected_digest(kind, &key_b, &chain);
    assert_ne!(digest_a, digest_b);
    let mut a = trace(&schedule, &sources, &key_a, &chain, 0);
    let mut b = trace(&schedule, &sources, &key_b, &chain, a.len());
    assert_eq!(check(&schedule, &sources, &key_a, &chain, &digest_a, &a), Ok(()));
    assert_eq!(check(&schedule, &sources, &key_b, &chain, &digest_b, &b), Ok(()));
    let hash = schedule.hash_operation_count();
    let end = schedule.operation_count();
    let encoding_start = schedule.encoding_first_output() as usize;

    // Both source keys are canonical, yet another key's entire valid encoding
    // trace cannot be spliced beside the original hash in the common witness.
    a[encoding_start..].copy_from_slice(&b[encoding_start..]);
    assert_eq!(check(&schedule, &sources, &key_a, &chain, &digest_a, &a), Err(Rejection::Equation(hash)));
    evaluate_range(&schedule, &mut a, hash, end);

    // Changing the authoritative key and recomputing only its complete hash
    // leaves a stale encoding trace, despite both keys passing byte decoding.
    set_prefix(kind, &sources, &mut a, &key_b, &chain);
    evaluate_range(&schedule, &mut a, 0, hash);
    assert_eq!(check(&schedule, &sources, &key_b, &chain, &digest_b, &a), Err(Rejection::Equation(hash)));
    evaluate_range(&schedule, &mut a, hash, end);
    assert_eq!(check(&schedule, &sources, &key_b, &chain, &digest_b, &a), Ok(()));

    // The converse repair also fails: encoding for A with the retained B hash.
    set_prefix(kind, &sources, &mut a, &key_a, &chain);
    evaluate_range(&schedule, &mut a, hash, end);
    assert_hash_equation_failure(check(&schedule, &sources, &key_a, &chain, &digest_a, &a), hash);
    evaluate_range(&schedule, &mut a, 0, hash);
    assert_eq!(check(&schedule, &sources, &key_a, &chain, &digest_a, &a), Ok(()));

    // rho is unrestricted by modulus equations but remains hash-bound to the
    // same key. Save the full current assignment in the already allocated b.
    b.copy_from_slice(&a);
    key_a[KEY_BYTES - 1] ^= 0x80;
    set_prefix(kind, &sources, &mut a, &key_a, &chain);
    let rho_digest = expected_digest(kind, &key_a, &chain);
    assert_ne!(rho_digest, digest_a);
    assert_eq!(&a[encoding_start..], &b[encoding_start..]);
    assert_hash_equation_failure(check(&schedule, &sources, &key_a, &chain, &rho_digest, &a), hash);
    evaluate_range(&schedule, &mut a, 0, hash);
    assert_eq!(&a[encoding_start..], &b[encoding_start..]);
    assert_eq!(check(&schedule, &sources, &key_a, &chain, &rho_digest, &a), Ok(()));
}

#[test]
fn noncanonical_and_corrupted_assignments_are_rejected() {
    let kind = RecipientKind::Envelope;
    let sources = Sources::new(kind);
    let schedule = construct(kind, &sources, sources.first).unwrap();
    let mut key = fixture_key();
    let chain = fixture_chain();
    let expected = expected_digest(kind, &key, &chain);
    let mut values = trace(&schedule, &sources, &key, &chain, 0);
    assert_eq!(check(&schedule, &sources, &key, &chain, &expected, &values), Ok(()));
    assert_eq!(check(&schedule, &sources, &key, &chain, &expected, &values[..values.len() - 1]),
        Err(Rejection::Length));
    for wire in [ZERO, ONE] {
        let index = wire.index();
        let saved = values[index];
        values[index] ^= 1;
        assert_eq!(check(&schedule, &sources, &key, &chain, &expected, &values), Err(Rejection::Constant));
        values[index] = saved;
    }
    let input = sources.key[0].index();
    values[input] ^= 1;
    assert_eq!(check(&schedule, &sources, &key, &chain, &expected, &values), Err(Rejection::Input(input)));
    values[input] ^= 1;
    let first = schedule.first_output() as usize;
    let saved = values[first];
    values[first] = 2;
    assert_eq!(check(&schedule, &sources, &key, &chain, &expected, &values), Err(Rejection::Bitness(first)));
    values[first] = saved;

    // Three distinct stored producers: first hash gate, actual digest output,
    // and final encoding zero. Restore explicitly; check never mutates values.
    let digest_wire = schedule.digest_wires()[511];
    let last_zero = schedule.residual_at(COEFFICIENTS - 1).unwrap();
    for wire in [Wire::new(schedule.first_output()), digest_wire, last_zero] {
        let index = wire.index();
        values[index] ^= 1;
        assert_eq!(check(&schedule, &sources, &key, &chain, &expected, &values),
            Err(Rejection::Equation(wire.id() - schedule.first_output())));
        values[index] ^= 1;
    }
    let mut wrong_digest = expected;
    wrong_digest[63] ^= 1;
    assert_eq!(check(&schedule, &sources, &key, &chain, &wrong_digest, &values), Err(Rejection::Digest(511)));
    assert_eq!(check(&schedule, &sources, &key, &chain, &expected, &values), Ok(()));

    // This assignment has all correct gate values and its correct independently
    // hashed digest. Only the mandatory coefficient-zero constraint rejects it.
    put_pair(&mut key, 0, 3329, 1);
    assert_eq!(decoded_coefficient(&key, 0), 3329);
    for coefficient in 1..COEFFICIENTS { assert!(decoded_coefficient(&key, coefficient) < 3329); }
    set_prefix(kind, &sources, &mut values, &key, &chain);
    evaluate_range(&schedule, &mut values, 0, schedule.operation_count());
    let noncanonical_digest = expected_digest(kind, &key, &chain);
    assert_eq!(check(&schedule, &sources, &key, &chain, &noncanonical_digest, &values),
        Err(Rejection::Residual(0)));
    let bad_zero = schedule.residual_at(0).unwrap();
    assert_eq!(values[bad_zero.index()], 1);
    values[bad_zero.index()] = 0;
    assert_eq!(check(&schedule, &sources, &key, &chain, &noncanonical_digest, &values),
        Err(Rejection::Equation(schedule.hash_operation_count() + 21)));
    values[bad_zero.index()] = 1;

    // Restoring the authoritative canonical key and both equation regions is
    // sufficient to restore acceptance; erasing a residual alone was not.
    put_pair(&mut key, 0, 0, 1);
    set_prefix(kind, &sources, &mut values, &key, &chain);
    evaluate_range(&schedule, &mut values, 0, schedule.operation_count());
    assert_eq!(check(&schedule, &sources, &key, &chain, &expected, &values), Ok(()));
}
