use super::*;

#[path = "context_tests.rs"]
mod context;

// Independent byte arithmetic, not the candidate's fixsliced AES equations.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0;
    for _ in 0..8 {
        if b & 1 != 0 { out ^= a; }
        a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
        b >>= 1;
    }
    out
}

fn sub_byte(x: u8) -> u8 {
    let mut power = x;
    let mut inverse = 1u8;
    let mut exponent = 254u8;
    for _ in 0..8 {
        if exponent & 1 != 0 { inverse = gf_mul(inverse, power); }
        power = gf_mul(power, power);
        exponent >>= 1;
    }
    inverse ^ inverse.rotate_left(1) ^ inverse.rotate_left(2)
        ^ inverse.rotate_left(3) ^ inverse.rotate_left(4) ^ 0x63
}

fn byte_aes(key: &[u8; 32], block: &[u8; 16]) -> [u8; 16] {
    let mut schedule = [0u8; 240];
    schedule[..32].copy_from_slice(key);
    let mut rcon = 1u8;
    for word in 8..60 {
        let mut temp = [0u8; 4];
        temp.copy_from_slice(&schedule[4 * (word - 1)..4 * word]);
        if word % 8 == 0 {
            temp.rotate_left(1);
            temp = temp.map(sub_byte);
            temp[0] ^= rcon;
            rcon = gf_mul(rcon, 2);
        } else if word % 8 == 4 {
            temp = temp.map(sub_byte);
        }
        for j in 0..4 { schedule[4 * word + j] = schedule[4 * (word - 8) + j] ^ temp[j]; }
    }
    let mut state = *block;
    for j in 0..16 { state[j] ^= schedule[j]; }
    for round in 1..=14 {
        state = state.map(sub_byte);
        let old = state;
        for c in 0..4 {
            for r in 0..4 { state[4 * c + r] = old[4 * ((c + r) % 4) + r]; }
        }
        if round != 14 {
            let old = state;
            for c in 0..4 {
                let at = 4 * c;
                for r in 0..4 {
                    state[at + r] = gf_mul(old[at + r], 2)
                        ^ gf_mul(old[at + (r + 1) % 4], 3)
                        ^ old[at + (r + 2) % 4] ^ old[at + (r + 3) % 4];
                }
            }
        }
        for j in 0..16 { state[j] ^= schedule[16 * round + j]; }
    }
    state
}

fn serial_multiply(x: [u8; 16], h: [u8; 16]) -> [u8; 16] {
    let x = u128::from_be_bytes(x);
    let mut v = u128::from_be_bytes(h);
    let mut z = 0u128;
    for bit in 0..128 {
        if (x >> (127 - bit)) & 1 != 0 { z ^= v; }
        let low = v & 1;
        v >>= 1;
        if low != 0 { v ^= 0xe1000000000000000000000000000000; }
    }
    z.to_be_bytes()
}

struct Reference {
    ciphertext: Vec<u8>,
    tag: [u8; 16],
    h: [u8; 16],
    ghash: [u8; 16],
    checkpoints: Vec<[u8; 16]>,
}

fn reference(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Reference {
    assert!(aad.len() <= 1789 && plaintext.len() <= 418);
    let h = byte_aes(key, &[0; 16]);
    let mut counter = [0u8; 16];
    counter[..12].copy_from_slice(nonce);
    counter[12..].copy_from_slice(&1u32.to_be_bytes());
    let mask = byte_aes(key, &counter);
    let mut ciphertext = Vec::with_capacity(plaintext.len());
    for (i, part) in plaintext.chunks(16).enumerate() {
        counter[12..].copy_from_slice(&(2 + i as u32).to_be_bytes());
        let pad = byte_aes(key, &counter);
        for j in 0..part.len() { ciphertext.push(part[j] ^ pad[j]); }
    }
    let mut blocks = Vec::new();
    for domain in [aad, ciphertext.as_slice()] {
        for part in domain.chunks(16) {
            let mut block = [0u8; 16];
            block[..part.len()].copy_from_slice(part);
            blocks.push(block);
        }
    }
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lengths[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    blocks.push(lengths);
    assert!(blocks.len() <= 140);
    let mut state = [0u8; 16];
    let mut checkpoints = Vec::with_capacity(blocks.len());
    for block in blocks {
        checkpoints.push(state);
        for j in 0..16 { state[j] ^= block[j]; }
        state = serial_multiply(state, h);
    }
    let tag = std::array::from_fn(|j| state[j] ^ mask[j]);
    Reference { ciphertext, tag, h, ghash: state, checkpoints }
}


// Retained RustCrypto/XKCP whole-state literals. Original notices are in NOTICE.
const ROUND_CONSTANTS: [u64; 24] = [0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000, 0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a, 0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008];
const ROTATIONS: [[u32; 5]; 5] = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]];
const STATE_1: [u64; 25] = [0xf1258f7940e1dde7, 0x84d5ccf933c0478a, 0xd598261ea65aa9ee, 0xbd1547306f80494d, 0x8b284e056253d057, 0xff97a42d7f8e6fd4, 0x90fee5a0a44647c4, 0x8c5bda0cd6192e76, 0xad30a6f71b19059c, 0x30935ab7d08ffc64, 0xeb5aa93f2317d635, 0xa9a6e6260d712103, 0x81a57c16dbcf555f, 0x43b831cd0347c826, 0x01f22f1a11a5569f, 0x05e5635a21d9ae61, 0x64befef28cc970f2, 0x613670957bc46611, 0xb87c5a554fd00ecb, 0x8c3ee88a1ccf32c8, 0x940c7922ae3a2614, 0x1841f924a2c509e4, 0x16f53526e70465c2, 0x75f644e97f30a13b, 0xeaf1ff7b5ceca249];
const STATE_2: [u64; 25] = [0x2d5c954df96ecb3c, 0x6a332cd07057b56d, 0x093d8d1270d76b6c, 0x8a20d9b25569d094, 0x4f9c4f99e5e7f156, 0xf957b9a2da65fb38, 0x85773dae1275af0d, 0xfaf4f247c3d810f7, 0x1f1b9ee6f79a8759, 0xe4fecc0fee98b425, 0x68ce61b6b9ce68a1, 0xdeea66c4ba8f974f, 0x33c43d836eafb1f5, 0xe00654042719dbd9, 0x7cf8a9f009831265, 0xfd5449a6bf174743, 0x97ddad33d8994b40, 0x48ead5fc5d0be774, 0xe3b8c8ee55b7b03c, 0x91a0226e649e42e9, 0x900e3129e7badd7b, 0x202a9ec5faa3cce8, 0x5b3402464e1c3db6, 0x609f4e62a44c1059, 0x20d06cd26a8fbf5c];

fn word_permute(mut a: [u64; 25]) -> [u64; 25] {
    for rc in ROUND_CONSTANTS {
        let mut columns = [0u64; 5];
        for x in 0..5 {
            for y in 0..5 { columns[x] ^= a[x + 5 * y]; }
        }
        let mut theta = a;
        for x in 0..5 {
            let d = columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
            for y in 0..5 { theta[x + 5 * y] ^= d; }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = theta[x + 5 * y].rotate_left(ROTATIONS[x][y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
    a
}

fn word_hash_variant(message: &[u8], suffix: u8, little_endian: bool) -> [u8; 64] {
    assert!(message.len() <= 464);
    let mut padded = vec![0u8; (message.len() / 72 + 1) * 72];
    padded[..message.len()].copy_from_slice(message);
    padded[message.len()] ^= suffix;
    let last = padded.len() - 1;
    padded[last] ^= 0x80;
    let mut state = [0u64; 25];
    for block in padded.chunks_exact(72) {
        for (i, lane) in block.chunks_exact(8).enumerate() {
            let v: [u8; 8] = lane.try_into().unwrap();
            state[i] ^= if little_endian { u64::from_le_bytes(v) } else { u64::from_be_bytes(v) };
        }
        state = word_permute(state);
    }
    let mut out = [0u8; 64];
    for i in 0..8 { out[8 * i..8 * i + 8].copy_from_slice(&state[i].to_le_bytes()); }
    out
}

fn word_hash(message: &[u8]) -> [u8; 64] {
    word_hash_variant(message, 0x06, true)
}

fn framed(out: &mut Vec<u8>, field: &[u8]) {
    assert!(field.len() <= 1789 && out.len() + field.len() + 4 <= 1875);
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

fn opening(fields: &[u8; 332]) -> [u8; 418] {
    let mut out = Vec::with_capacity(418);
    framed(&mut out, b"z0.lab.relation-lab.note-opening.v2");
    framed(&mut out, &2u16.to_be_bytes());
    for (start, end) in [(0, 32), (32, 36), (36, 68), (68, 76), (76, 140),
                         (140, 204), (204, 268), (268, 300), (300, 332)] {
        framed(&mut out, &fields[start..end]);
    }
    framed(&mut out, &[0]);
    out.try_into().unwrap()
}

fn commitment(fields: &[u8; 332]) -> [u8; 64] {
    let mut message = Vec::with_capacity(464);
    framed(&mut message, b"z0.lab.relation-lab.note-commitment.v2");
    framed(&mut message, &opening(fields));
    assert_eq!(message.len(), 464);
    word_hash(&message)
}

fn read_bytes(values: &[u8], wires: &[Wire]) -> Vec<u8> {
    assert_eq!(wires.len() % 8, 0);
    wires.chunks_exact(8).map(|part| part.iter().fold(0u8, |v, w| {
        assert!(values[w.index()] <= 1);
        (v << 1) | values[w.index()]
    })).collect()
}

struct Fixture {
    fields: [u8; 332],
    key: [u8; 32],
    nonce: [u8; 12],
    aad: [u8; 1789],
    ciphertext: [u8; 418],
    tag: [u8; 16],
    commitment: [u8; 64],
    checkpoints: Vec<[u8; 16]>,
}

fn fixture() -> Fixture {
    let mut fields = std::array::from_fn(|i| (i as u8).wrapping_mul(23).wrapping_add(5));
    fields[32..36].copy_from_slice(&1u32.to_be_bytes());
    fields[68..76].copy_from_slice(&12345u64.to_be_bytes());
    let key = std::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(3));
    let nonce = std::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(11));
    let cm = commitment(&fields);
    let mut context_preimage = Vec::new();
    framed(&mut context_preimage, b"z0.lab.relation-lab.output-encryption-context.v1");
    framed(&mut context_preimage, &fields[..32]);
    framed(&mut context_preimage, &7u32.to_be_bytes());
    framed(&mut context_preimage, &[0x31; 32]);
    framed(&mut context_preimage, &3u32.to_be_bytes());
    framed(&mut context_preimage, &cm);
    assert_eq!(context_preimage.len(), 208);
    let tag = word_hash(&context_preimage);
    let mut context = Vec::new();
    framed(&mut context, &fields[..32]);
    framed(&mut context, &7u32.to_be_bytes());
    framed(&mut context, &tag[..32]);
    assert_eq!(context.len(), 80);
    // The recipient digest and KEM bytes are synthetic public fixture data.
    // This component does not prove their ML-KEM or key-binding provenance.
    let kem: Vec<u8> = (0..1568).map(|i| (i as u8).wrapping_mul(7).wrapping_add(9)).collect();
    let mut aad = Vec::new();
    framed(&mut aad, b"z0.lab.crypto-lab.recipient-envelope.v1");
    framed(&mut aad, &1u16.to_be_bytes());
    framed(&mut aad, &context);
    framed(&mut aad, &[0x51; 64]);
    framed(&mut aad, &kem);
    framed(&mut aad, &nonce);
    assert_eq!(aad.len(), 1789);
    let aad: [u8; 1789] = aad.try_into().unwrap();
    let r = reference(&key, &nonce, &aad, &opening(&fields));
    Fixture {
        fields, key, nonce, aad, ciphertext: r.ciphertext.try_into().unwrap(),
        tag: r.tag, commitment: cm, checkpoints: r.checkpoints,
    }
}

fn assign(c: &Circuit, f: &Fixture) -> Vec<u8> {
    c.assign(&f.fields, &f.key, &f.nonce, &f.aad, &f.ciphertext, &f.tag,
        &f.commitment, &f.checkpoints).unwrap()
}

fn good(c: &Circuit, f: &Fixture, values: &[u8]) {
    assert_eq!(c.check_assignment(values), Ok(()));
    assert_eq!(read_bytes(values, c.opening_wires()), opening(&f.fields));
    assert_eq!(read_bytes(values, c.commitment_wires()), f.commitment);
    assert_eq!(read_bytes(values, c.ciphertext_wires()), f.ciphertext);
    assert_eq!(read_bytes(values, c.tag_wires()), f.tag);
    assert!(c.residual_wires().iter().all(|w| values[w.index()] == 0));
}

#[test]
fn primary_keccak_permutations_match() {
    assert_eq!(word_permute([0u64; 25]), STATE_1);
    assert_eq!(word_permute(STATE_1), STATE_2);
    assert_eq!(keccak_permute_for_test(&[0u64; 25]), Ok(STATE_1));
    assert_eq!(keccak_permute_for_test(&STATE_1), Ok(STATE_2));
    let mut changed = STATE_1;
    changed[17] ^= 1;
    assert_ne!(word_permute(changed), STATE_2);
    assert_eq!(keccak_permute_for_test(&changed), Ok(word_permute(changed)));
}

#[test]
fn sha3_padding_and_lane_order_match_reference() {
    for n in [0usize, 1, 71, 72, 73, 463, 464] {
        let message: Vec<u8> = (0..n).map(|i| (i as u8).wrapping_mul(43).wrapping_add(13)).collect();
        let expected = word_hash(&message);
        assert_eq!(sha3_for_test(&message), Ok(expected));
        assert_ne!(word_hash_variant(&message, 0x1f, true), expected);
        if n > 8 { assert_ne!(word_hash_variant(&message, 0x06, false), expected); }
    }
    assert_eq!(sha3_for_test(&[0u8; 465]), Err(Error::Length));
    // These digest expectations come from a distinct word model, not saved SHA3 KATs.
}

#[test]
fn canonical_payment_opening_matches_fields() {
    let f = fixture();
    let encoded = opening(&f.fields);
    assert_eq!(&encoded[..4], &35u32.to_be_bytes());
    assert_eq!(&encoded[4..39], b"z0.lab.relation-lab.note-opening.v2");
    assert_eq!(&encoded[39..43], &2u32.to_be_bytes());
    assert_eq!(&encoded[43..45], &2u16.to_be_bytes());
    assert_eq!(&encoded[85..89], &1u32.to_be_bytes());
    assert_eq!(&f.aad[93..97], &7u32.to_be_bytes());
    assert_eq!(&encoded[413..418], &[0, 0, 0, 1, 0]);
    for (from, to, length) in [(0, 49, 32), (32, 85, 4), (36, 93, 32), (68, 129, 8),
        (76, 141, 64), (140, 209, 64), (204, 277, 64), (268, 345, 32), (300, 381, 32)] {
        assert_eq!(&encoded[to..to + length], &f.fields[from..from + length]);
    }
    let c = build().unwrap();
    good(&c, &f, &assign(&c, &f));
}

#[test]
fn full_commitment_and_envelope_share_one_opening() {
    let c = build().unwrap();
    assert_eq!(c.gate_count(), 4_486_815);
    assert_eq!(c.input_count(), 39_224);
    assert_eq!(c.public_input_wires().len(), 18_392);
    assert_eq!(c.private_input_wires().len(), 20_832);
    assert_eq!(c.residual_wires().len(), 21_904);
    assert_eq!(c.block_count(), 140);
    assert_eq!(c.aes_calls(), 29);
    assert_eq!(std::mem::size_of::<Gate>(), 12);
    assert_eq!(c.gate_count() * std::mem::size_of::<Gate>(), 53_841_780);
    let f = fixture();
    good(&c, &f, &assign(&c, &f));
}

#[test]
fn changed_fields_cannot_reuse_commitment_or_ciphertext() {
    let c = build().unwrap();
    let f = fixture();
    for at in [0usize, 32, 36, 68, 76, 140, 204, 268, 300] {
        let mut fields = f.fields;
        fields[at] ^= 1;
        let cm = commitment(&fields);
        let r = reference(&f.key, &f.nonce, &f.aad, &opening(&fields));
        let ciphertext: [u8; 418] = r.ciphertext.try_into().unwrap();
        let values = c.assign(&fields, &f.key, &f.nonce, &f.aad, &ciphertext, &r.tag,
            &f.commitment, &r.checkpoints).unwrap();
        assert_eq!(c.check_assignment(&values), Err(Error::Residual));
        let values = c.assign(&fields, &f.key, &f.nonce, &f.aad, &f.ciphertext, &f.tag,
            &cm, &r.checkpoints).unwrap();
        assert_eq!(c.check_assignment(&values), Err(Error::Residual));
        good(&c, &f, &assign(&c, &f));
    }
}

#[test]
fn public_commitment_ciphertext_and_tag_are_bound() {
    let c = build().unwrap();
    let f = fixture();
    for at in [0usize, 63] {
        let mut cm = f.commitment;
        cm[at] ^= 1;
        let v = c.assign(&f.fields, &f.key, &f.nonce, &f.aad, &f.ciphertext, &f.tag,
            &cm, &f.checkpoints).unwrap();
        assert_eq!(c.check_assignment(&v), Err(Error::Residual));
        good(&c, &f, &assign(&c, &f));
    }
    for choice in 0..5 {
        let mut key = f.key;
        let mut nonce = f.nonce;
        let mut aad = f.aad;
        let mut ciphertext = f.ciphertext;
        let mut tag = f.tag;
        match choice {
            0 => ciphertext[417] ^= 1,
            1 => tag[15] ^= 1,
            2 => key[31] ^= 1,
            3 => nonce[11] ^= 1,
            _ => aad[1788] ^= 1,
        }
        let r = reference(&key, &nonce, &aad, &opening(&f.fields));
        let v = c.assign(&f.fields, &key, &nonce, &aad, &ciphertext, &tag,
            &f.commitment, &r.checkpoints).unwrap();
        assert_eq!(c.check_assignment(&v), Err(Error::Residual));
        good(&c, &f, &assign(&c, &f));
    }
}

#[test]
fn global_sources_visibility_and_corruption_are_exact() {
    let c = build().unwrap();
    let mut seen = vec![false; c.gate_count()];
    for (wires, visibility) in [(c.public_input_wires(), Visibility::Public),
                               (c.private_input_wires(), Visibility::Private)] {
        for w in wires {
            assert!(!seen[w.index()]);
            seen[w.index()] = true;
            assert_eq!(c.gates()[w.index()].visibility(), Some(visibility));
        }
    }
    for (i, gate) in c.gates().iter().enumerate() {
        if let Some((left, right)) = gate.operands() {
            assert!(left.index() < i && right.index() < i);
        }
        if let Some(input) = gate.input_index() {
            assert!(seen[i]);
            assert_eq!(c.input_wires()[input].index(), i);
        } else { assert!(!seen[i]); }
    }
    let mut field_ids = vec![false; c.gate_count()];
    for w in c.private_fields_wires() {
        assert!(!field_ids[w.index()]);
        field_ids[w.index()] = true;
        assert_eq!(c.gates()[w.index()].visibility(), Some(Visibility::Private));
    }
    let mut field_bits_in_opening = 0;
    for w in c.opening_wires() {
        match c.gates()[w.index()].kind() {
            Kind::Input => { assert!(field_ids[w.index()]); field_bits_in_opening += 1; }
            Kind::Zero | Kind::One => {},
            _ => panic!("canonical encoding must route constants or actual field inputs"),
        }
    }
    assert_eq!(field_bits_in_opening, 332 * 8);
    for wires in [c.commitment_wires().as_slice(), c.ciphertext_wires(),
                  c.tag_wires().as_slice(), c.h_wires().as_slice()] {
        for w in wires { assert_ne!(c.gates()[w.index()].kind(), Kind::Input); }
    }
    let f = fixture();
    let mut values = assign(&c, &f);
    for at in [c.commitment_wires()[0].index(), c.ciphertext_wires()[0].index(),
        c.tag_wires()[0].index(), c.opening_wires()[0].index()] {
        values[at] ^= 1;
        assert_eq!(c.check_assignment(&values), Err(Error::GateMismatch));
        values[at] ^= 1;
        good(&c, &f, &values);
    }
}

#[test]
fn assignment_bounds_and_checkpoints_are_checked() {
    let c = build().unwrap();
    let f = fixture();
    assert!(matches!(c.assign(&f.fields, &f.key, &f.nonce, &f.aad, &f.ciphertext, &f.tag,
        &f.commitment, &f.checkpoints[..139]), Err(Error::AssignmentLength)));
    let mut extra = f.checkpoints.clone();
    extra.push([0u8; 16]);
    assert!(matches!(c.assign(&f.fields, &f.key, &f.nonce, &f.aad, &f.ciphertext, &f.tag,
        &f.commitment, &extra), Err(Error::AssignmentLength)));
    let mut values = assign(&c, &f);
    assert_eq!(c.check_assignment(&values[..values.len() - 1]), Err(Error::AssignmentLength));
    values.push(0);
    assert_eq!(c.check_assignment(&values), Err(Error::AssignmentLength));
    values.pop();
    let at = c.private_fields_wires()[0].index();
    let original = values[at];
    values[at] = 2;
    assert_eq!(c.check_assignment(&values), Err(Error::NonBoolean));
    values[at] = original;
    good(&c, &f, &values);
    for at in [0usize, 70, 139] {
        let mut checkpoints = f.checkpoints.clone();
        checkpoints[at][0] ^= 1;
        let v = c.assign(&f.fields, &f.key, &f.nonce, &f.aad, &f.ciphertext, &f.tag,
            &f.commitment, &checkpoints).unwrap();
        assert_eq!(c.check_assignment(&v), Err(Error::Residual));
        good(&c, &f, &assign(&c, &f));
    }
}
