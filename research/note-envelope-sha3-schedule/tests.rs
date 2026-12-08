//! Five finite tests for the separate indexed schedule component.
//!
//! No previous test module is registered here. The largest literal recorder is
//! 1,348,634 GateSpec elements (21,578,144 element bytes). Full recipient hashes
//! are evaluated serially with at most 4,636,690 u8 assignment cells. These are
//! test data bounds, not measurements of compiler or process memory.
#![forbid(unsafe_code)]

use super::*;

#[path = "reference.rs"]
mod reference;

const ENVELOPE_DOMAIN: &[u8] = b"z0.lab.crypto-lab.recipient-key.v1";
const NOTE_DOMAIN: &[u8] = b"z0.lab.relation-lab.recipient-key-binding.v2";
const KDF_DOMAIN: &[u8] = b"z0.lab.crypto-lab.experimental-sha3-kdf.v1";

fn zeros(length: usize) -> Vec<u8> {
    assert!(length <= MAX_LOGICAL_NODES as usize);
    let mut out = Vec::new();
    out.try_reserve_exact(length).expect("bounded test assignment allocation");
    out.resize(length, 0);
    out
}

fn raw_wires(bytes: usize) -> Vec<Wire> {
    assert!(bytes <= MAX_MESSAGE_BYTES + 1);
    let count = bytes * 8;
    let mut out = Vec::new();
    out.try_reserve_exact(count).expect("bounded test message allocation");
    for i in 0..count { out.push(Wire::new(2 + i as u32)); }
    out
}

fn put_bytes(values: &mut [u8], wires: &[Wire], bytes: &[u8]) {
    assert_eq!(wires.len(), bytes.len() * 8);
    assert!(bytes.len() <= 1789);
    for (i, wire) in wires.iter().enumerate() {
        assert!(wire.id() >= 2 && wire.index() < values.len());
        values[wire.index()] = (bytes[i / 8] >> (7 - i % 8)) & 1;
    }
}

fn digest_bytes(values: &[u8], wires: &[Wire; 512]) -> [u8; 64] {
    let mut out = [0; 64];
    for (i, wire) in wires.iter().enumerate() {
        assert!(wire.index() < values.len() && values[wire.index()] <= 1);
        out[i / 8] |= values[wire.index()] << (7 - i % 8);
    }
    out
}

fn evaluate(schedule: &Sha3Schedule<'_>, prefix: &[u8]) -> Vec<u8> {
    assert_eq!(prefix.len(), schedule.first_output() as usize);
    assert!(prefix.len() >= 2 && prefix[0] == 0 && prefix[1] == 1);
    assert!(prefix.iter().all(|value| *value <= 1));
    let mut values = zeros(schedule.total_nodes() as usize);
    values[..prefix.len()].copy_from_slice(prefix);
    let mut next = schedule.first_output();
    for result in schedule.iter() {
        let gate = result.expect("admitted schedule descriptor");
        assert_eq!(gate.output.id(), next);
        assert!(gate.left.id() < next && gate.right.id() < next);
        let a = values[gate.left.index()];
        let b = values[gate.right.index()];
        values[gate.output.index()] = match gate.kind {
            GateKind::Xor => a ^ b,
            GateKind::And => a & b,
        };
        next += 1;
    }
    assert_eq!(next, schedule.total_nodes());
    values
}

fn compare_sequence(mut actual: GateIter<'_, '_>, expected: &[GateSpec], first: u32) {
    assert!(expected.len() <= 1_348_634);
    assert_eq!(actual.len(), expected.len());
    assert_eq!(actual.size_hint(), (expected.len(), Some(expected.len())));
    for (i, wanted) in expected.iter().enumerate() {
        assert_eq!(wanted.output.id(), first + i as u32);
        assert!(wanted.left.id() < wanted.output.id());
        assert!(wanted.right.id() < wanted.output.id());
        assert_eq!(actual.next(), Some(Ok(*wanted)), "descriptor {i}");
    }
    assert_eq!(actual.len(), 0);
    assert_eq!(actual.size_hint(), (0, Some(0)));
    assert_eq!(actual.next(), None);
    assert_eq!(actual.next(), None);
}

fn framed_bytes(domain: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    assert!(domain.len() <= 44 && fields.len() <= 2);
    let mut out = Vec::new();
    out.try_reserve_exact(1875).expect("bounded reference frame allocation");
    for field in std::iter::once(domain).chain(fields.iter().copied()) {
        assert!(field.len() <= 1789 && out.len() + 4 + field.len() <= 1875);
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn assert_constant_bytes(message: &Message<'_>, start_byte: usize, bytes: &[u8]) {
    assert!(bytes.len() <= 44 && start_byte + bytes.len() <= message.len_bytes());
    for (byte, value) in bytes.iter().enumerate() {
        for bit in 0..8 {
            assert_eq!(
                message.wire((start_byte + byte) * 8 + bit),
                Ok(Wire::new(((value >> (7 - bit)) & 1) as u32)),
            );
        }
    }
}

fn assert_source_slice(message: &Message<'_>, start_byte: usize, expected: &[Wire]) {
    assert!(expected.len() <= AAD_BITS);
    assert!(start_byte * 8 + expected.len() <= message.len_bytes() * 8);
    for (bit, wire) in expected.iter().enumerate() {
        assert_eq!(message.wire(start_byte * 8 + bit), Ok(*wire));
    }
}

fn assert_rate(schedule: &Sha3Schedule<'_>, block: u32, expected: &[Wire; 576]) {
    assert!(block < schedule.shape().blocks);
    for (bit, right) in expected.iter().enumerate() {
        let operation = block * BLOCK_OPERATIONS + bit as u32;
        let gate = schedule.gate_at(operation).expect("rate descriptor");
        assert_eq!(gate.kind, GateKind::Xor);
        assert_eq!(gate.output.id(), schedule.first_output() + operation);
        assert_eq!(gate.right, *right, "block {block} rate bit {bit}");
        assert!(gate.left.id() < gate.output.id());
    }
}

#[test]
fn indexed_schedule_matches_literal_gates_and_outputs() {
    assert_eq!(std::mem::size_of::<GateSpec>(), 16);
    let mut visited = 0usize;
    // Fourteen absorbed blocks total. Each recorder is dropped at loop end.
    for bytes in [0, 1, 71, 72, 73, 464] {
        let wires = raw_wires(bytes);
        // A prefix gap checks that no gate assumes sources end at its start.
        let first = 2 + wires.len() as u32 + 17;
        let schedule = Sha3Schedule::new(Message::raw(&wires).unwrap(), first).unwrap();
        let (expected, digest) = reference::literal_hash(&wires, first);
        assert_eq!(schedule.operation_count() as usize, expected.len());
        assert_eq!(schedule.total_nodes(), first + expected.len() as u32);
        assert_eq!(schedule.digest_wires(), digest);
        compare_sequence(schedule.iter(), &expected, first);
        // Explicit random access exercises both sides of operation boundaries.
        for index in [0, 575, 576, 1855, 2175, 3775, 8575, expected.len() - 1] {
            assert_eq!(schedule.gate_at(index as u32), Ok(expected[index]));
        }
        let xor_count = expected.iter().filter(|g| g.kind == GateKind::Xor).count();
        let and_count = expected.iter().filter(|g| g.kind == GateKind::And).count();
        assert_eq!(xor_count, (bytes / 72 + 1) * 154_262);
        assert_eq!(and_count, (bytes / 72 + 1) * 38_400);
        visited += expected.len();
    }
    assert_eq!(visited, 2_697_268);

    // The standalone permutation API has no absorption or byte-order adapter.
    let state: [Wire; 1600] = std::array::from_fn(|i| Wire::new(2 + i as u32));
    let first = 1619;
    let schedule = KeccakSchedule::new(&state, first).unwrap();
    let (expected, output) = reference::literal_permutation(&state, first);
    assert_eq!(schedule.state_wires(), output);
    assert_eq!(schedule.operation_count(), 192_086);
    assert_eq!(schedule.first_output(), first);
    assert_eq!(schedule.total_nodes(), first + 192_086);
    compare_sequence(schedule.iter(), &expected, first);
    for index in [0, 1279, 1280, 1599, 1600, 3199, 3200, 7999, 8000, 192_085] {
        assert_eq!(schedule.gate_at(index), Ok(expected[index as usize]));
    }
}

#[test]
fn canonical_recipient_hashes_match_word_reference() {
    let key: [u8; 1568] = std::array::from_fn(|i| ((i * 37 + (i >> 3) + 11) & 255) as u8);
    let chain: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(19) ^ 0xa6);
    let key_wires: [Wire; RECIPIENT_KEY_BITS] = std::array::from_fn(|i| Wire::new(2 + i as u32));
    let chain_wires: [Wire; CHAIN_BITS] = std::array::from_fn(|i| Wire::new(12_546 + i as u32));
    let envelope = framed_bytes(ENVELOPE_DOMAIN, &[key.as_slice()]);
    let note = framed_bytes(NOTE_DOMAIN, &[chain.as_slice(), key.as_slice()]);
    assert_eq!(envelope.len(), 1610);
    assert_eq!(note.len(), 1656);
    let cases = [
        (Message::envelope_recipient(&key_wires), envelope.as_slice(), 12_546, 4_443_772),
        (Message::note_recipient(&chain_wires, &key_wires), note.as_slice(), 12_802, 4_636_690),
    ];
    let mut digests = [[0u8; 64]; 2];
    for (case, (message, bytes, first, total)) in cases.into_iter().enumerate() {
        let schedule = Sha3Schedule::new(message, first).unwrap();
        assert_eq!(schedule.total_nodes(), total);
        assert!(total <= MAX_LOGICAL_NODES);
        let mut prefix = zeros(first as usize);
        prefix[1] = 1;
        put_bytes(&mut prefix, &key_wires, &key);
        if case == 1 { put_bytes(&mut prefix, &chain_wires, &chain); }
        let values = evaluate(&schedule, &prefix);
        digests[case] = digest_bytes(&values, &schedule.digest_wires());
        assert_eq!(digests[case], reference::word_hash(bytes));
        // values and prefix drop before the next complete graph is evaluated.
    }
    assert_ne!(digests[0], digests[1]);
}

#[test]
fn canonical_frames_share_sources_and_pad_full_rates() {
    assert_eq!((RECIPIENT_KEY_BITS, CHAIN_BITS, SHARED_BITS, AAD_BITS), (12_544, 256, 256, 14_312));
    let key: [Wire; RECIPIENT_KEY_BITS] = std::array::from_fn(|i| Wire::new(2 + i as u32));
    let chain: [Wire; CHAIN_BITS] = std::array::from_fn(|i| Wire::new(12_546 + i as u32));
    let shared: [Wire; SHARED_BITS] = std::array::from_fn(|i| Wire::new(12_802 + i as u32));
    let aad: [Wire; AAD_BITS] = std::array::from_fn(|i| Wire::new(13_058 + i as u32));
    let envelope = Message::envelope_recipient(&key);
    let note = Message::note_recipient(&chain, &key);
    let kdf = Message::kdf(&shared, &aad);

    assert_eq!(envelope.len_bytes(), 1610);
    assert_constant_bytes(&envelope, 0, &34u32.to_be_bytes());
    assert_constant_bytes(&envelope, 4, ENVELOPE_DOMAIN);
    assert_constant_bytes(&envelope, 38, &1568u32.to_be_bytes());
    assert_source_slice(&envelope, 42, &key);
    assert_eq!(note.len_bytes(), 1656);
    assert_constant_bytes(&note, 0, &44u32.to_be_bytes());
    assert_constant_bytes(&note, 4, NOTE_DOMAIN);
    assert_constant_bytes(&note, 48, &32u32.to_be_bytes());
    assert_source_slice(&note, 52, &chain);
    assert_constant_bytes(&note, 84, &1568u32.to_be_bytes());
    assert_source_slice(&note, 88, &key);
    // The same complete key source slice is used in both distinct hashes.
    for bit in 0..RECIPIENT_KEY_BITS {
        assert_eq!(envelope.wire(42 * 8 + bit), note.wire(88 * 8 + bit));
    }

    assert_eq!(kdf.len_bytes(), 1875);
    assert_constant_bytes(&kdf, 0, &42u32.to_be_bytes());
    assert_constant_bytes(&kdf, 4, KDF_DOMAIN);
    assert_constant_bytes(&kdf, 46, &32u32.to_be_bytes());
    assert_source_slice(&kdf, 50, &shared);
    assert_constant_bytes(&kdf, 82, &1789u32.to_be_bytes());
    assert_source_slice(&kdf, 86, &aad);
    for message in [envelope, note, kdf] {
        assert_eq!(message.wire(message.len_bytes() * 8), Err(Error::Index));
        assert_eq!(message.wire(usize::MAX), Err(Error::Index));
    }
    assert_eq!(kdf.shape().unwrap(), Shape { message_bytes: 1875, blocks: 27, operations: 5_201_874 });
    assert!(matches!(Sha3Schedule::new(kdf, 0), Err(Error::Limit)));
    assert!(matches!(Sha3Schedule::new(kdf, 27_370), Err(Error::Limit)));

    let envelope_schedule = Sha3Schedule::new(envelope, 12_546).unwrap();
    assert_eq!(envelope_schedule.shape().blocks, 23);
    // The final block has 26 source bytes, suffix byte 0x06 and final 0x80.
    let mut envelope_rate = [ZERO; 576];
    for byte in 0..26 {
        for bit in 0..8 {
            envelope_rate[byte * 8 + bit] = key[(1542 + byte) * 8 + 7 - bit];
        }
    }
    envelope_rate[26 * 8 + 1] = ONE;
    envelope_rate[26 * 8 + 2] = ONE;
    envelope_rate[71 * 8 + 7] = ONE;
    assert_rate(&envelope_schedule, 22, &envelope_rate);

    let note_schedule = Sha3Schedule::new(note, 12_802).unwrap();
    assert_eq!(note_schedule.shape().blocks, 24);
    // Exactly 23 data blocks require an additional, otherwise empty block.
    let mut last_data = [ZERO; 576];
    for byte in 0..72 {
        for bit in 0..8 { last_data[byte * 8 + bit] = key[(1496 + byte) * 8 + 7 - bit]; }
    }
    assert_rate(&note_schedule, 22, &last_data);
    let mut padding = [ZERO; 576];
    padding[1] = ONE;
    padding[2] = ONE;
    padding[71 * 8 + 7] = ONE;
    assert_rate(&note_schedule, 23, &padding);
}

#[test]
fn schedule_bounds_and_kdf_refusal_are_exact() {
    assert_eq!(MAX_LOGICAL_NODES, 5_000_000);
    assert_eq!(MAX_MESSAGE_BYTES, 1875);
    for (bytes, blocks, operations) in [
        (0, 1, 192_662), (71, 1, 192_662), (72, 2, 385_324),
        (464, 7, 1_348_634), (1610, 23, 4_431_226),
        (1656, 24, 4_623_888), (1799, 25, 4_816_550),
        (1800, 26, 5_009_212), (1875, 27, 5_201_874),
    ] {
        let shape = Shape::for_message_bytes(bytes).unwrap();
        assert_eq!(shape, Shape { message_bytes: bytes, blocks, operations });
        assert_eq!(shape.required_end(0), Ok(operations));
        assert_eq!(shape.required_end(u32::MAX), Err(Error::Arithmetic));
    }
    assert_eq!(Shape::for_message_bytes(1876), Err(Error::Length));
    assert_eq!(Shape::for_message_bytes(usize::MAX), Err(Error::Length));
    let short = [ZERO];
    assert!(matches!(Message::raw(&short), Err(Error::Length)));
    let overlong = raw_wires(1876);
    assert!(matches!(Message::raw(&overlong), Err(Error::Length)));
    drop(overlong);
    let empty = Message::raw(&[]).unwrap();
    assert!(matches!(Sha3Schedule::new(empty, 0), Err(Error::Namespace)));
    assert!(matches!(Sha3Schedule::new(empty, 1), Err(Error::Namespace)));
    assert!(matches!(Sha3Schedule::new(empty, u32::MAX), Err(Error::Arithmetic)));

    let boundary = MAX_LOGICAL_NODES - BLOCK_OPERATIONS;
    let exact = Sha3Schedule::new(empty, boundary).unwrap();
    assert_eq!(exact.total_nodes(), MAX_LOGICAL_NODES);
    assert_eq!(exact.operation_count(), BLOCK_OPERATIONS);
    assert!(matches!(Sha3Schedule::new(empty, boundary + 1), Err(Error::Limit)));
    assert_eq!(exact.gate_at(BLOCK_OPERATIONS), Err(Error::Index));
    assert_eq!(exact.gate_at(u32::MAX), Err(Error::Index));
    for operation in [0, 575, 576, BLOCK_OPERATIONS - 1] {
        let gate = exact.gate_at(operation).unwrap();
        assert_eq!(gate.output.id(), boundary + operation);
        assert!(gate.left.id() < gate.output.id() && gate.right.id() < gate.output.id());
    }
    assert!(exact.digest_wires().iter().all(|w| w.id() >= boundary && w.id() < MAX_LOGICAL_NODES));
    let bad = [Wire::new(2); 8];
    assert!(matches!(Sha3Schedule::new(Message::raw(&bad).unwrap(), 2), Err(Error::Source)));
    let maximum_id = [Wire::new(u32::MAX); 8];
    assert!(matches!(Sha3Schedule::new(Message::raw(&maximum_id).unwrap(), 10), Err(Error::Source)));
    let constants = [ZERO, ONE, ZERO, ONE, ONE, ZERO, ONE, ZERO];
    assert!(Sha3Schedule::new(Message::raw(&constants).unwrap(), 2).is_ok());

    // Recipient source checks reach the last bit of both key and chain fields.
    let mut canonical_key = [ZERO; RECIPIENT_KEY_BITS];
    canonical_key[RECIPIENT_KEY_BITS - 1] = Wire::new(2);
    assert!(matches!(Sha3Schedule::new(Message::envelope_recipient(&canonical_key), 2), Err(Error::Source)));
    canonical_key[RECIPIENT_KEY_BITS - 1] = ZERO;
    let mut canonical_chain = [ZERO; CHAIN_BITS];
    canonical_chain[CHAIN_BITS - 1] = Wire::new(2);
    assert!(matches!(Sha3Schedule::new(Message::note_recipient(&canonical_chain, &canonical_key), 2), Err(Error::Source)));
    canonical_chain[CHAIN_BITS - 1] = ZERO;
    canonical_key[RECIPIENT_KEY_BITS - 1] = Wire::new(2);
    assert!(matches!(Sha3Schedule::new(Message::note_recipient(&canonical_chain, &canonical_key), 2), Err(Error::Source)));

    let state = [ZERO; 1600];
    let permutation_start = MAX_LOGICAL_NODES - PERMUTATION_OPERATIONS;
    let permutation = KeccakSchedule::new(&state, permutation_start).unwrap();
    assert_eq!(permutation.total_nodes(), MAX_LOGICAL_NODES);
    assert!(matches!(KeccakSchedule::new(&state, permutation_start + 1), Err(Error::Limit)));
    assert!(matches!(KeccakSchedule::new(&state, 1), Err(Error::Namespace)));
    assert!(matches!(KeccakSchedule::new(&state, u32::MAX), Err(Error::Arithmetic)));
    assert_eq!(permutation.gate_at(PERMUTATION_OPERATIONS), Err(Error::Index));
    assert_eq!(permutation.gate_at(u32::MAX), Err(Error::Index));
    assert!(permutation.state_wires().iter().all(|w| w.id() >= permutation_start && w.id() < MAX_LOGICAL_NODES));
    let bad_state = [Wire::new(2); 1600];
    assert!(matches!(KeccakSchedule::new(&bad_state, 2), Err(Error::Source)));

    // The canonical KDF and an equal raw shape both refuse before any schedule
    // iterator or assignment can exist. Zero offset does not bypass the cap.
    let shared = [ZERO; SHARED_BITS];
    let aad = [ZERO; AAD_BITS];
    let kdf = Message::kdf(&shared, &aad);
    assert_eq!(kdf.shape().unwrap().required_end(0), Ok(5_201_874));
    for first in [0, 2, 38_290] {
        assert!(matches!(Sha3Schedule::new(kdf, first), Err(Error::Limit)));
    }
    let raw_kdf = raw_wires(1875);
    assert!(matches!(Sha3Schedule::new(Message::raw(&raw_kdf).unwrap(), 15_002), Err(Error::Limit)));
    drop(raw_kdf);
    let raw_26_blocks = raw_wires(1800);
    assert!(matches!(Sha3Schedule::new(Message::raw(&raw_26_blocks).unwrap(), 0), Err(Error::Limit)));
}

#[derive(Debug, PartialEq, Eq)]
enum AssignmentFault {
    Length,
    Constant,
    NonBoolean(usize),
    Input(usize),
    Schedule,
    Equation(u32),
    Digest,
}

// This finite test scanner reads the stored assignment. It never fills a gate,
// changes the expected descriptor function, or repairs a failing assignment.
// A successful scan is only a local component check, not a private proof.
fn check_assignment(
    schedule: &Sha3Schedule<'_>, values: &[u8], prefix: &[u8], digest: &[u8; 64],
) -> Result<(), AssignmentFault> {
    if values.len() != schedule.total_nodes() as usize
        || prefix.len() != schedule.first_output() as usize
    { return Err(AssignmentFault::Length); }
    if values[0] != 0 || values[1] != 1 || prefix[0] != 0 || prefix[1] != 1 {
        return Err(AssignmentFault::Constant);
    }
    for (i, value) in values.iter().enumerate() {
        if *value > 1 { return Err(AssignmentFault::NonBoolean(i)); }
    }
    for (i, expected) in prefix.iter().enumerate() {
        if *expected > 1 { return Err(AssignmentFault::NonBoolean(i)); }
        if values[i] != *expected { return Err(AssignmentFault::Input(i)); }
    }
    let mut next = schedule.first_output();
    for result in schedule.iter() {
        let gate = result.map_err(|_| AssignmentFault::Schedule)?;
        if gate.output.id() != next || gate.left.id() >= next || gate.right.id() >= next {
            return Err(AssignmentFault::Schedule);
        }
        let a = values[gate.left.index()];
        let b = values[gate.right.index()];
        let expected = match gate.kind { GateKind::Xor => a ^ b, GateKind::And => a & b };
        if values[gate.output.index()] != expected {
            return Err(AssignmentFault::Equation(gate.output.id()));
        }
        next += 1;
    }
    if next != schedule.total_nodes() { return Err(AssignmentFault::Schedule); }
    if digest_bytes(values, &schedule.digest_wires()) != *digest { return Err(AssignmentFault::Digest); }
    Ok(())
}

#[test]
fn assignment_corruption_and_restore_are_checked() {
    let bytes: [u8; 72] = std::array::from_fn(|i| (i as u8).wrapping_mul(43) ^ 0x9d);
    let wires = raw_wires(bytes.len());
    let first = 2 + wires.len() as u32;
    let schedule = Sha3Schedule::new(Message::raw(&wires).unwrap(), first).unwrap();
    assert_eq!(schedule.operation_count(), 385_324);
    assert_eq!(schedule.total_nodes(), 385_902);
    let mut prefix = zeros(first as usize);
    prefix[1] = 1;
    put_bytes(&mut prefix, &wires, &bytes);
    let digest = reference::word_hash(&bytes);
    let mut values = evaluate(&schedule, &prefix);
    assert_eq!(check_assignment(&schedule, &values, &prefix, &digest), Ok(()));

    // Six fixed corruptions cover absorption, the first round, a block
    // transition and an actual digest producer. Each bad stored value must
    // fail its own fixed equation. The complete final restoration is checked.
    let targets = [
        first, first + 575, first + 576,
        first + BLOCK_OPERATIONS - 1, first + BLOCK_OPERATIONS,
        schedule.digest_wires()[0].id(),
    ];
    for wire in targets {
        values[wire as usize] ^= 1;
        assert_eq!(
            check_assignment(&schedule, &values, &prefix, &digest),
            Err(AssignmentFault::Equation(wire)),
        );
        values[wire as usize] ^= 1;
    }
    assert_eq!(check_assignment(&schedule, &values, &prefix, &digest), Ok(()));

    let nonboolean = (first + 576) as usize;
    let saved = values[nonboolean];
    values[nonboolean] = 2;
    assert_eq!(check_assignment(&schedule, &values, &prefix, &digest), Err(AssignmentFault::NonBoolean(nonboolean)));
    values[nonboolean] = saved;
    values[2] ^= 1;
    assert_eq!(check_assignment(&schedule, &values, &prefix, &digest), Err(AssignmentFault::Input(2)));
    values[2] ^= 1;
    prefix[2] ^= 1;
    assert_eq!(check_assignment(&schedule, &values, &prefix, &digest), Err(AssignmentFault::Input(2)));
    prefix[2] ^= 1;
    for index in [0, 1] {
        values[index] ^= 1;
        assert_eq!(check_assignment(&schedule, &values, &prefix, &digest), Err(AssignmentFault::Constant));
        values[index] ^= 1;
    }
    assert_eq!(check_assignment(&schedule, &values[..values.len() - 1], &prefix, &digest), Err(AssignmentFault::Length));
    assert_eq!(check_assignment(&schedule, &values, &prefix[..prefix.len() - 1], &digest), Err(AssignmentFault::Length));
    let mut different_digest = digest;
    different_digest[0] ^= 1;
    assert_eq!(check_assignment(&schedule, &values, &prefix, &different_digest), Err(AssignmentFault::Digest));
    assert_eq!(check_assignment(&schedule, &values, &prefix, &digest), Ok(()));
}
