use super::*;

fn serial_multiply(x: [u8; 16], h: [u8; 16]) -> [u8; 16] {
    // Independent right-shift recurrence, not the circuit's Karatsuba schedule.
    let x = u128::from_be_bytes(x);
    let mut v = u128::from_be_bytes(h);
    let mut z = 0u128;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        let low = v & 1;
        v >>= 1;
        if low != 0 {
            v ^= 0xe1000000000000000000000000000000;
        }
    }
    z.to_be_bytes()
}

fn frames(aad: &[u8], body: &[u8]) -> Vec<[u8; 16]> {
    assert!(aad.len() <= 1789 && body.len() <= 418);
    let mut blocks = Vec::new();
    for domain in [aad, body] {
        for chunk in domain.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            blocks.push(block);
        }
    }
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lengths[8..].copy_from_slice(&((body.len() as u64) * 8).to_be_bytes());
    blocks.push(lengths);
    assert!(blocks.len() <= 140);
    blocks
}

fn serial_states(
    h: [u8; 16],
    aad: &[u8],
    body: &[u8],
) -> (Vec<[u8; 16]>, [u8; 16]) {
    let mut state = [0u8; 16];
    let mut checkpoints = Vec::new();
    for block in frames(aad, body) {
        checkpoints.push(state);
        for i in 0..16 {
            state[i] ^= block[i];
        }
        state = serial_multiply(state, h);
    }
    (checkpoints, state)
}

fn read_block(values: &[u8], wires: &[Wire; 128]) -> [u8; 16] {
    let mut block = [0u8; 16];
    for i in 0..128 {
        assert!(values[wires[i].index()] <= 1);
        block[i / 8] |= values[wires[i].index()] << (7 - i % 8);
    }
    block
}

fn checked_case(h: [u8; 16], aad: &[u8], body: &[u8]) {
    let circuit = build(aad.len(), body.len()).unwrap();
    let (checkpoints, expected) = serial_states(h, aad, body);
    let values = circuit.assign(&h, aad, body, &checkpoints).unwrap();
    assert_eq!(circuit.check_assignment(&values), Ok(()));
    assert_eq!(read_block(&values, circuit.output_wires()), expected);
    assert!(circuit.residual_wires().iter().all(|w| values[w.index()] == 0));
}

#[test]
fn manual_monomials_bind_msb_bit_order() {
    let mut one = [0u8; 16];
    one[0] = 0x80;
    let mut x = [0u8; 16];
    x[0] = 0x40;
    let mut x2 = [0u8; 16];
    x2[0] = 0x20;
    let mut x127 = [0u8; 16];
    x127[15] = 1;
    let mut reduced = [0u8; 16];
    reduced[0] = 0xe1;
    let other = [0x13, 0x25, 0x47, 0x89, 0xab, 0xcd, 0xef, 0x01,
                 0x72, 0x36, 0x54, 0x98, 0xba, 0xdc, 0xfe, 0x10];
    let cases = [
        (one, other, other),
        (other, one, other),
        (x, x, x2),
        (x127, x, reduced),
        (x, x127, reduced),
        ([0u8; 16], other, [0u8; 16]),
    ];
    let circuit = build(0, 16).unwrap();
    for (body, h, first_product) in cases {
        // The first link is fixed by a manual literal, not by circuit evaluation.
        let checkpoints = [[0u8; 16], first_product];
        let values = circuit.assign(&h, &[], &body, &checkpoints).unwrap();
        assert_eq!(circuit.check_assignment(&values), Ok(()));
        assert_eq!(serial_multiply(body, h), first_product);
        let (_, expected) = serial_states(h, &[], &body);
        assert_eq!(read_block(&values, circuit.output_wires()), expected);
    }
}

#[test]
fn separate_padding_and_bit_lengths_match_literal() {
    let mut h = [0u8; 16];
    h[0] = 0x80;
    let aad = [1u8];
    let body = [2u8];
    let expected = [3, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 8];
    let (checkpoints, control) = serial_states(h, &aad, &body);
    assert_eq!(control, expected);
    let circuit = build(1, 1).unwrap();
    assert_eq!(circuit.block_count(), 3);
    let values = circuit.assign(&h, &aad, &body, &checkpoints).unwrap();
    assert_eq!(circuit.check_assignment(&values), Ok(()));
    assert_eq!(read_block(&values, circuit.output_wires()), expected);
    // Combining the domains puts 02 in byte1 and must differ from the literal.
    let combined = serial_states(h, &[], &[1, 2]).1;
    assert_ne!(combined, expected);
    // Byte counts in the final block would produce these different end bytes.
    let mut byte_lengths = expected;
    byte_lengths[7] = 1;
    byte_lengths[15] = 1;
    assert_ne!(byte_lengths, read_block(&values, circuit.output_wires()));
}

#[test]
fn independent_serial_reference_matches_partial_frames() {
    let h = [0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b,
             0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b, 0x2e];
    for (a, b) in [(0, 0), (0, 1), (1, 0), (15, 17), (16, 16), (17, 31)] {
        let aad: Vec<u8> = (0..a).map(|i| (5 * i + 3) as u8).collect();
        let body: Vec<u8> = (0..b).map(|i| (11 * i + 7) as u8).collect();
        checked_case(h, &aad, &body);
    }
}

#[test]
fn maximum_shape_has_expected_graph_and_links() {
    assert_eq!(std::mem::size_of::<Gate>(), 12);
    let circuit = build(1789, 418).unwrap();
    assert_eq!(circuit.aad_len(), 1789);
    assert_eq!(circuit.ciphertext_len(), 418);
    assert_eq!(circuit.block_count(), 140);
    assert_eq!(circuit.input_count(), 35_704);
    assert_eq!(circuit.gate_count(), 2_142_718);
    assert_eq!(circuit.residual_wires().len(), 17_920);
    assert_eq!(circuit.checkpoint_wires().len(), 140);
    let mut ands = 0usize;
    let mut xors = 0usize;
    for (i, gate) in circuit.gates().iter().enumerate() {
        if let Some((a, b)) = gate.operands() {
            assert!(a.index() < i && b.index() < i);
        }
        match gate.kind() {
            Kind::And => ands += 1,
            Kind::Xor => xors += 1,
            _ => {}
        }
    }
    assert_eq!(ands, 2187 * 140);
    assert_eq!(xors, 12_736 * 140 + 128 * 139);
    let aad: Vec<u8> = (0..1789).map(|i| (5 * i + 3) as u8).collect();
    let body: Vec<u8> = (0..418).map(|i| (11 * i + 7) as u8).collect();
    let h = [0x6du8; 16];
    let (checkpoints, expected) = serial_states(h, &aad, &body);
    let values = circuit.assign(&h, &aad, &body, &checkpoints).unwrap();
    assert_eq!(circuit.check_assignment(&values), Ok(()));
    assert_eq!(read_block(&values, circuit.output_wires()), expected);
}

#[test]
fn assignment_corruption_and_restore_are_checked() {
    let circuit = build(1, 1).unwrap();
    let h = [0x5au8; 16];
    let aad = [0xa3];
    let body = [0x7c];
    let (checkpoints, _) = serial_states(h, &aad, &body);
    let mut values = circuit.assign(&h, &aad, &body, &checkpoints).unwrap();
    let internal = circuit.gates().iter().position(|g| g.kind() == Kind::And).unwrap();
    let output = circuit.output_wires()[0].index();
    let zero = circuit.gates().iter().position(|g| g.kind() == Kind::Zero).unwrap();
    for index in [internal, output, zero] {
        let old = values[index];
        values[index] ^= 1;
        assert_eq!(circuit.check_assignment(&values), Err(Error::GateMismatch));
        values[index] = old;
        assert_eq!(circuit.check_assignment(&values), Ok(()));
    }
}

#[test]
fn inconsistent_checkpoints_and_nonbits_are_refused() {
    let circuit = build(1, 1).unwrap();
    let h = [0x5au8; 16];
    let aad = [0xa3];
    let body = [0x7c];
    let (mut checkpoints, _) = serial_states(h, &aad, &body);
    checkpoints[0][0] ^= 0x80;
    let values = circuit.assign(&h, &aad, &body, &checkpoints).unwrap();
    assert_eq!(circuit.check_assignment(&values), Err(Error::Residual));
    checkpoints[0][0] ^= 0x80;
    checkpoints[1][0] ^= 0x80;
    let values = circuit.assign(&h, &aad, &body, &checkpoints).unwrap();
    assert_eq!(circuit.check_assignment(&values), Err(Error::Residual));
    checkpoints[1][0] ^= 0x80;
    let mut values = circuit.assign(&h, &aad, &body, &checkpoints).unwrap();
    let source = circuit.input_wires()[0].index();
    values[source] = 2;
    assert_eq!(circuit.check_assignment(&values), Err(Error::NonBoolean));
    values[source] = (h[0] >> 7) & 1;
    assert_eq!(circuit.check_assignment(&values), Ok(()));
}

#[test]
fn lengths_and_bounds_are_checked() {
    assert!(matches!(build(1790, 0), Err(Error::Limit)));
    assert!(matches!(build(0, 419), Err(Error::Limit)));
    assert!(matches!(build(usize::MAX, 0), Err(Error::Limit)));
    let circuit = build(0, 0).unwrap();
    let h = [0x71u8; 16];
    assert_eq!(circuit.block_count(), 1);
    assert_eq!(circuit.assign(&h, &[1], &[], &[[0; 16]]), Err(Error::Length));
    assert_eq!(circuit.assign(&h, &[], &[], &[]), Err(Error::Length));
    let values = circuit.assign(&h, &[], &[], &[[0; 16]]).unwrap();
    assert_eq!(circuit.check_assignment(&values[..values.len() - 1]),
               Err(Error::AssignmentLength));
    let mut suffix = values;
    suffix.push(0);
    assert_eq!(circuit.check_assignment(&suffix), Err(Error::AssignmentLength));
}

#[test]
fn zero_hash_key_is_supported() {
    checked_case([0u8; 16], &[0xa3; 17], &[0x7c; 31]);
}
