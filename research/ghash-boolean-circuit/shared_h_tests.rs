use super::*;
use super::super::{Gate, Kind};

// Independent serial field multiplication from the retained GHASH tests.
fn serial_multiply(x: [u8; 16], h: [u8; 16]) -> [u8; 16] {
    let x = u128::from_be_bytes(x);
    let mut v = u128::from_be_bytes(h);
    let mut z = 0u128;
    for bit in 0..128 {
        if (x >> (127 - bit)) & 1 == 1 { z ^= v; }
        let low = v & 1;
        v >>= 1;
        if low != 0 { v ^= 0xe1000000000000000000000000000000; }
    }
    z.to_be_bytes()
}

fn serial_states(h: [u8; 16], aad: &[u8], body: &[u8])
    -> (Vec<[u8; 16]>, [u8; 16])
{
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
    let mut state = [0u8; 16];
    let mut checkpoints = Vec::new();
    for block in blocks {
        checkpoints.push(state);
        for bit in 0..16 { state[bit] ^= block[bit]; }
        state = serial_multiply(state, h);
    }
    (checkpoints, state)
}

fn read_block(values: &[u8], wires: &[Wire; 128]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for bit in 0..128 {
        out[bit / 8] |= values[wires[bit].index()] << (7 - bit % 8);
    }
    out
}

#[test]
fn shared_h_maximum_shape_and_changed_key_match_serial_reference() {
    let circuit = build_shared_h(1789, 418).unwrap();
    assert_eq!(std::mem::size_of::<Gate>(), 12);
    assert_eq!(circuit.gate_count(), 1_856_517);
    assert_eq!(circuit.gate_count() * std::mem::size_of::<Gate>(), 22_278_204);
    assert_eq!(circuit.input_count(), 35_704);
    assert_eq!(circuit.block_count(), 140);
    assert_eq!(circuit.residual_wires().len(), 17_920);

    let mut only_h = vec![false; circuit.gate_count()];
    for wire in circuit.h_wires() { only_h[wire.index()] = true; }
    let mut preparation_xors = 0usize;
    let mut xors = 0usize;
    let mut ands = 0usize;
    for (index, gate) in circuit.gates().iter().copied().enumerate() {
        if let Some((a, b)) = gate.operands() {
            assert!(a.index() < index && b.index() < index);
            if gate.kind() == Kind::Xor {
                xors += 1;
                only_h[index] = only_h[a.index()] && only_h[b.index()];
                if only_h[index] {
                    assert_eq!(ands, 0);
                    preparation_xors += 1;
                }
            } else {
                assert_eq!(gate.kind(), Kind::And);
                assert!(only_h[b.index()]);
                assert!(!only_h[a.index()]);
                ands += 1;
            }
        }
    }
    assert_eq!(preparation_xors, 2059);
    assert_eq!(ands, 2187 * 140);
    assert_eq!(xors, 1_514_631);
    drop(only_h);

    let aad: Vec<u8> = (0..1789).map(|i| (5 * i + 3) as u8).collect();
    let body: Vec<u8> = (0..418).map(|i| (11 * i + 7) as u8).collect();
    let h = [0x6du8; 16];
    let (checkpoints, expected) = serial_states(h, &aad, &body);
    let values = circuit.assign(&h, &aad, &body, &checkpoints).unwrap();
    assert_eq!(circuit.check_assignment(&values), Ok(()));
    assert_eq!(read_block(&values, circuit.output_wires()), expected);
    drop(values);

    let mut changed_h = h;
    changed_h[0] ^= 0x80;
    let (changed_checkpoints, changed_expected) = serial_states(changed_h, &aad, &body);
    assert_ne!(changed_checkpoints[1], checkpoints[1]);
    let changed = circuit.assign(&changed_h, &aad, &body, &changed_checkpoints).unwrap();
    assert_eq!(circuit.check_assignment(&changed), Ok(()));
    assert_eq!(read_block(&changed, circuit.output_wires()), changed_expected);
    drop(changed);

    // Recomputing every gate cannot repair checkpoints for a different H.
    let stale = circuit.assign(&changed_h, &aad, &body, &checkpoints).unwrap();
    assert_eq!(circuit.check_assignment(&stale), Err(Error::Residual));
}

#[test]
fn shared_h_empty_partial_and_zero_key_boundaries() {
    let h = [0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b,
             0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b, 0x2e];
    for (a, b, expected_nodes) in [(0, 0, 15_181), (1, 0, 28_309),
                                  (0, 1, 28_309), (17, 19, 67_949)] {
        let aad: Vec<u8> = (0..a).map(|i| (5 * i + 3) as u8).collect();
        let body: Vec<u8> = (0..b).map(|i| (11 * i + 7) as u8).collect();
        let circuit = build_shared_h(a, b).unwrap();
        assert_eq!(circuit.gate_count(), expected_nodes);
        let (checkpoints, expected) = serial_states(h, &aad, &body);
        let values = circuit.assign(&h, &aad, &body, &checkpoints).unwrap();
        assert_eq!(circuit.check_assignment(&values), Ok(()));
        assert_eq!(read_block(&values, circuit.output_wires()), expected);
    }

    let circuit = build_shared_h(1, 1).unwrap();
    let mut one = [0u8; 16];
    one[0] = 0x80;
    let expected = [3, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 8];
    let (checkpoints, serial) = serial_states(one, &[1], &[2]);
    assert_eq!(serial, expected);
    let values = circuit.assign(&one, &[1], &[2], &checkpoints).unwrap();
    assert_eq!(circuit.check_assignment(&values), Ok(()));
    assert_eq!(read_block(&values, circuit.output_wires()), expected);

    let zero = [0u8; 16];
    let zero_checkpoints = [[0u8; 16]; 3];
    let values = circuit.assign(&zero, &[1], &[2], &zero_checkpoints).unwrap();
    assert_eq!(circuit.check_assignment(&values), Ok(()));
    assert_eq!(read_block(&values, circuit.output_wires()), zero);
}

#[test]
fn shared_h_assignment_gate_corruption_and_shape_refusals() {
    let mut circuit = build_shared_h(17, 19).unwrap();
    let h = [0x5au8; 16];
    let aad = [0xa3u8; 17];
    let body = [0x7cu8; 19];
    let (checkpoints, _) = serial_states(h, &aad, &body);
    let mut values = circuit.assign(&h, &aad, &body, &checkpoints).unwrap();
    assert_eq!(circuit.check_assignment(&values), Ok(()));
    let preparation = 2 + circuit.input_count();
    assert_eq!(circuit.gates[preparation].kind, Kind::Xor);
    values[preparation] ^= 1;
    assert_eq!(circuit.check_assignment(&values), Err(Error::GateMismatch));
    values[preparation] ^= 1;
    assert_eq!(circuit.check_assignment(&values), Ok(()));

    // Corrupt actual source edges, then restore the original gate.
    let saved = circuit.gates[preparation];
    circuit.gates[preparation].left = preparation as u32;
    assert_eq!(circuit.check_assignment(&values), Err(Error::InvalidGraph));
    circuit.gates[preparation] = saved;
    assert_eq!(circuit.check_assignment(&values), Ok(()));
    let product = circuit.gates().iter().enumerate()
        .position(|(i, gate)| gate.kind() == Kind::And && values[i] == 1).unwrap();
    let saved = circuit.gates[product];
    circuit.gates[product].right = 0;
    assert_eq!(circuit.check_assignment(&values), Err(Error::GateMismatch));
    circuit.gates[product] = saved;
    assert_eq!(circuit.check_assignment(&values), Ok(()));

    let saved = values[preparation];
    values[preparation] = 2;
    assert_eq!(circuit.check_assignment(&values), Err(Error::NonBoolean));
    values[preparation] = saved;
    assert_eq!(circuit.check_assignment(&values[..values.len() - 1]), Err(Error::AssignmentLength));
    assert_eq!(build_shared_h(MAX_AAD_BYTES + 1, 0).err(), Some(Error::Limit));
    assert_eq!(build_shared_h(0, MAX_CIPHERTEXT_BYTES + 1).err(), Some(Error::Limit));
    assert_eq!(build_shared_h(usize::MAX, usize::MAX).err(), Some(Error::Limit));

    let mut builder = Builder::new(16, 2).unwrap();
    let wires = builder.inputs(2).unwrap();
    let mut malformed = [Wire(0); 2];
    assert_eq!(prepare_factors(&mut builder, &wires, &mut malformed, 0), Err(Error::InvalidGraph));
    assert_eq!(karatsuba(&mut builder, &wires, &malformed, 0), Err(Error::InvalidGraph));
}
