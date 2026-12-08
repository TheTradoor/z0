use super::*;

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

fn hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    assert!(s.len() <= 1789 * 2);
    fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("invalid saved hex"),
        }
    }
    s.as_bytes().chunks_exact(2).map(|p| (nibble(p[0]) << 4) | nibble(p[1])).collect()
}

fn bytes(values: &[u8], wires: &[Wire]) -> Vec<u8> {
    assert_eq!(wires.len() % 8, 0);
    wires.chunks_exact(8).map(|part| {
        part.iter().fold(0u8, |v, w| {
            assert!(values[w.index()] <= 1);
            (v << 1) | values[w.index()]
        })
    }).collect()
}

fn sample(aad_len: usize, p_len: usize) -> ([u8; 32], [u8; 12], Vec<u8>, Vec<u8>) {
    let key = std::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(3));
    let nonce = std::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(11));
    let aad = (0..aad_len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(19)).collect();
    let p = (0..p_len).map(|i| (i as u8).wrapping_mul(53).wrapping_add(7)).collect();
    (key, nonce, aad, p)
}

fn assignment(c: &Circuit, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], p: &[u8], r: &Reference) -> Vec<u8> {
    c.assign(key, nonce, aad, p, &r.ciphertext, &r.tag, &r.checkpoints).unwrap()
}

fn assert_outputs(c: &Circuit, values: &[u8], r: &Reference) {
    assert_eq!(c.check_assignment(values), Ok(()));
    assert_eq!(bytes(values, c.h_wires()), r.h);
    assert_eq!(bytes(values, c.ciphertext_wires()), r.ciphertext);
    assert_eq!(bytes(values, c.tag_wires()), r.tag);
    assert_eq!(bytes(values, c.ghash_wires()), r.ghash);
    assert!(c.residual_wires().iter().all(|w| values[w.index()] == 0));
}

// Six complete saved RustCrypto AES256GCM records, attributed there to NIST CAVS.
// These expected literals predate this circuit and this independent byte model.
const PRIMARY: [[&str; 6]; 6] = [
    ["b52c505a37d78eda5dd34f20c22540ea1b58963cf8e5bf8ffa85f9f2492505b4", "516c33929df5a3284ff463d7", "", "", "", "bdc1ac884d332457a1d2664f168c76f0"],
    ["78dc4e0aaf52d935c3c01eea57428f00ca1fd475f5da86a49c8dd73d68c8e223", "d79cf22d504cc793c3fb6c8a", "b96baa8c1c75a671bfb2d08d06be5f36", "", "", "3e5d486aa2e30b22e040b85723a06e76"],
    ["31bdadd96698c204aa9ce1448ea94ae1fb4a9a0b3c9d773b51bb1822666b8f22", "0d18e06c7c725ac9e362e1ce", "", "2db5168e932556f8089a0622981d017d", "fa4362189661d163fcd6a56d8bf0405a", "d636ac1bbedd5cc3ee727dc2ab4a9489"],
    ["dad89d9be9bba138cdcf8752c45b579d7e27c3dbb40f53e771dd8cfd500aa2d5", "cfb2aec82cfa6c7d89ee72ff", "6e43784a91851a77667a02198e28dc32", "b526ba1050177d05b0f72f8d67", "8b29e66e924ecae84f6d8f7d68", "1e365805c8f28b2ed8a5cadfd9079158"],
    ["1c7690d5d845fceabba227b11ca221f4d6d302233641016d9cd3a158c3e36017", "93bca8de6b11a4830c5f5f64", "", "3c79a39878a605f3ac63a256f68c8a66369cc3cd7af680d19692b485a7ba58ce1d536707c55eda5b256c8b29bbf0b4cbeb4fc4", "c9e48684df13afccdb1d9ceaa483759022e59c3111188c1eceb02eaf308035b0428db826de862d925a3c55af0b61fd8f09a74d", "8f577e8730c19858cad8e0124f311dd9"],
    ["6be7f4d18ff0fbdd9b3b3cacaba4629a0c617387079add62f6ce1584b33faad1", "fda568c9cb13d9c176bcef03", "11ebeb97dd4a9925c1fbe2b9af77392058d2d971e42db15da39f090d7bc132573c34bf7d92a2d72dc66ee6840c3ff07985b8976ee8d8f36bf47ae330b899fdc60652dd5a23c45f3680f11951f019e0697c8acfcaa95f01b9c7dd", "4df668e99d5068604a48bcca5baa8245435928558a83d68d7b0b081861224e9bd39ea8f2d55a635949e66c6f6a7ff5cc34dd94", "488b40ad594e1845ccdd9e9467fc5e1afbbfde34e57d45bfcd30b61cc326d57fe8e3f31a39cdebf00f60bbd2c3cdf69f756eff", "3bf3fbab9b48486fd08a5552604df639"]
];

#[test]
fn primary_complete_gcm_records_match() {
    for record in PRIMARY {
        let key: [u8; 32] = hex(record[0]).try_into().unwrap();
        let nonce: [u8; 12] = hex(record[1]).try_into().unwrap();
        let aad = hex(record[2]);
        let p = hex(record[3]);
        let ciphertext = hex(record[4]);
        let tag: [u8; 16] = hex(record[5]).try_into().unwrap();
        let r = reference(&key, &nonce, &aad, &p);
        assert_eq!(r.ciphertext, ciphertext);
        assert_eq!(r.tag, tag);
        let c = build(aad.len(), p.len()).unwrap();
        let values = c.assign(&key, &nonce, &aad, &p, &ciphertext, &tag, &r.checkpoints).unwrap();
        assert_outputs(&c, &values, &r);
        assert_eq!(aes256_block_for_test(&key, &[0; 16]), Ok(r.h));
    }
}

#[test]
fn ordinary_full_size_graph_matches_reference() {
    let (key, nonce, aad, p) = sample(1789, 418);
    let r = reference(&key, &nonce, &aad, &p);
    let c = build(aad.len(), p.len()).unwrap();
    assert_eq!(c.aad_len(), 1789);
    assert_eq!(c.plaintext_len(), 418);
    assert_eq!(c.block_count(), 140);
    assert_eq!(c.aes_calls(), 29);
    assert_eq!(c.gate_count(), 3_137_845);
    assert_eq!(c.input_count(), 39_400);
    assert_eq!(c.residual_wires().len(), 21_392);
    assert_eq!(c.public_input_wires().len(), 17_880);
    assert_eq!(c.private_input_wires().len(), 21_520);
    assert_eq!(std::mem::size_of::<Gate>(), 12);
    assert_eq!(c.gate_count() * std::mem::size_of::<Gate>(), 37_654_140);
    let values = assignment(&c, &key, &nonce, &aad, &p, &r);
    assert_outputs(&c, &values, &r);
    // This is a distinct implementation comparison, not a saved maximum-size KAT.
}

#[test]
fn shared_key_nonce_and_statement_are_bound() {
    let (key, nonce, aad, p) = sample(17, 17);
    let c = build(aad.len(), p.len()).unwrap();
    let r = reference(&key, &nonce, &aad, &p);
    let good = assignment(&c, &key, &nonce, &aad, &p, &r);
    assert_outputs(&c, &good, &r);
    for choice in 0..4 {
        let mut k = key;
        let mut n = nonce;
        let mut a = aad.clone();
        let mut body = p.clone();
        match choice {
            0 => k[0] ^= 1,
            1 => n[11] ^= 1,
            2 => a[16] ^= 1,
            _ => body[16] ^= 1,
        }
        let changed = reference(&k, &n, &a, &body);
        let values = c.assign(&k, &n, &a, &body, &r.ciphertext, &r.tag, &changed.checkpoints).unwrap();
        assert_eq!(c.check_assignment(&values), Err(Error::Residual));
        let restored = assignment(&c, &key, &nonce, &aad, &p, &r);
        assert_outputs(&c, &restored, &r);
    }
}

#[test]
fn ciphertext_and_tag_mismatches_are_refused() {
    let (key, nonce, aad, p) = sample(1, 17);
    let r = reference(&key, &nonce, &aad, &p);
    let c = build(aad.len(), p.len()).unwrap();
    for at in [0, 16] {
        let mut ciphertext = r.ciphertext.clone();
        ciphertext[at] ^= 1;
        let values = c.assign(&key, &nonce, &aad, &p, &ciphertext, &r.tag, &r.checkpoints).unwrap();
        assert_eq!(c.check_assignment(&values), Err(Error::Residual));
        assert_outputs(&c, &assignment(&c, &key, &nonce, &aad, &p, &r), &r);
    }
    for at in [0, 15] {
        let mut tag = r.tag;
        tag[at] ^= 1;
        let values = c.assign(&key, &nonce, &aad, &p, &r.ciphertext, &tag, &r.checkpoints).unwrap();
        assert_eq!(c.check_assignment(&values), Err(Error::Residual));
        assert_outputs(&c, &assignment(&c, &key, &nonce, &aad, &p, &r), &r);
    }
}

#[test]
fn checkpoint_and_gate_corruption_are_refused() {
    let (key, nonce, aad, p) = sample(17, 17);
    let r = reference(&key, &nonce, &aad, &p);
    let c = build(aad.len(), p.len()).unwrap();
    for at in [0, 1, r.checkpoints.len() - 1] {
        let mut checkpoints = r.checkpoints.clone();
        checkpoints[at][15] ^= 1;
        let values = c.assign(&key, &nonce, &aad, &p, &r.ciphertext, &r.tag, &checkpoints).unwrap();
        assert_eq!(c.check_assignment(&values), Err(Error::Residual));
        assert_outputs(&c, &assignment(&c, &key, &nonce, &aad, &p, &r), &r);
    }
    let mut values = assignment(&c, &key, &nonce, &aad, &p, &r);
    let internal = c.gates().iter().position(|g| g.operands().is_some()).unwrap();
    for at in [c.h_wires()[0].index(), c.ciphertext_wires()[0].index(),
               c.tag_wires()[0].index(), internal] {
        values[at] ^= 1;
        assert_eq!(c.check_assignment(&values), Err(Error::GateMismatch));
        values[at] ^= 1;
        assert_outputs(&c, &values, &r);
    }
}

#[test]
fn visibility_and_global_sources_are_exact() {
    let c = build(1, 17).unwrap();
    assert_eq!(c.input_count(), 256 + 96 + 8 + 136 + 136 + 128 + c.block_count() * 128);
    assert_eq!(c.private_input_wires().len(), 256 + 136 + c.block_count() * 128);
    assert_eq!(c.public_input_wires().len(), 96 + 8 + 136 + 128);
    let mut seen = vec![false; c.gate_count()];
    for (wires, visibility) in [(c.public_input_wires(), Visibility::Public),
                               (c.private_input_wires(), Visibility::Private)] {
        for w in wires {
            assert!(!seen[w.index()]);
            seen[w.index()] = true;
            assert_eq!(c.gates()[w.index()].kind(), Kind::Input);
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
        } else {
            assert!(!seen[i]);
        }
    }
    for wires in [c.h_wires().as_slice(), c.ciphertext_wires(), c.tag_wires().as_slice(), c.ghash_wires().as_slice()] {
        for w in wires { assert_ne!(c.gates()[w.index()].kind(), Kind::Input); }
    }
    for w in c.key_wires().iter().chain(c.plaintext_wires()) {
        assert_eq!(c.gates()[w.index()].visibility(), Some(Visibility::Private));
    }
    for w in c.nonce_wires().iter().chain(c.aad_wires()).chain(c.expected_ciphertext_wires()).chain(c.expected_tag_wires()) {
        assert_eq!(c.gates()[w.index()].visibility(), Some(Visibility::Public));
    }
}

#[test]
fn lengths_and_nonbits_are_checked() {
    for (aad, p) in [(1789 + 1, 0), (0, 418 + 1), (usize::MAX, 0), (0, usize::MAX)] {
        assert!(matches!(build(aad, p), Err(Error::Length)));
    }
    let (key, nonce, aad, p) = sample(1, 1);
    let r = reference(&key, &nonce, &aad, &p);
    let c = build(1, 1).unwrap();
    assert!(matches!(c.assign(&key, &nonce, &[], &p, &r.ciphertext, &r.tag, &r.checkpoints), Err(Error::AssignmentLength)));
    assert!(matches!(c.assign(&key, &nonce, &aad, &[], &r.ciphertext, &r.tag, &r.checkpoints), Err(Error::AssignmentLength)));
    assert!(matches!(c.assign(&key, &nonce, &aad, &p, &[], &r.tag, &r.checkpoints), Err(Error::AssignmentLength)));
    assert!(matches!(c.assign(&key, &nonce, &aad, &p, &r.ciphertext, &r.tag, &r.checkpoints[..1]), Err(Error::AssignmentLength)));
    let mut values = assignment(&c, &key, &nonce, &aad, &p, &r);
    assert_eq!(c.check_assignment(&values[..values.len() - 1]), Err(Error::AssignmentLength));
    values.push(0);
    assert_eq!(c.check_assignment(&values), Err(Error::AssignmentLength));
    values.pop();
    let at = c.key_wires()[0].index();
    values[at] = 2;
    assert_eq!(c.check_assignment(&values), Err(Error::NonBoolean));
    values[at] = (key[0] >> 7) & 1;
    assert_outputs(&c, &values, &r);
}

#[test]
fn zero_length_and_partial_blocks_match() {
    for (aad_len, p_len) in [(0, 0), (1, 1), (15, 15), (16, 16), (17, 17), (0, 418)] {
        let (key, nonce, aad, p) = sample(aad_len, p_len);
        let r = reference(&key, &nonce, &aad, &p);
        let c = build(aad_len, p_len).unwrap();
        assert_eq!(c.aes_calls(), 2 + (p_len + 15) / 16);
        assert_eq!(c.block_count(), (aad_len + 15) / 16 + (p_len + 15) / 16 + 1);
        assert_outputs(&c, &assignment(&c, &key, &nonce, &aad, &p, &r), &r);
    }
}
