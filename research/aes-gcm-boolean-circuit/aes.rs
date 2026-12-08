//! Projected portable AES256 equations. Attribution is retained in NOTICE.
#![forbid(unsafe_code)]

use super::{Builder, Error, Wire};

type Word = [Wire; 16];
type State = [Word; 8];
pub(super) type Schedule = [Word; 120];

fn xor(builder: &mut Builder, a: Word, b: Word) -> Result<Word, Error> {
    let mut out = [builder.zero(); 16];
    for i in 0..16 { out[i] = builder.xor(a[i], b[i])?; }
    Ok(out)
}

fn and(builder: &mut Builder, a: Word, b: Word) -> Result<Word, Error> {
    let mut out = [builder.zero(); 16];
    for i in 0..16 { out[i] = builder.and(a[i], b[i])?; }
    Ok(out)
}

fn xor_mask(builder: &mut Builder, word: Word, mask: u16) -> Result<Word, Error> {
    let mut out = word;
    let one = builder.one();
    for bit in 0..16 {
        if mask >> bit & 1 == 1 { out[bit] = builder.xor(word[bit], one)?; }
    }
    Ok(out)
}

fn masked(word: Word, mask: u16, zero: Wire) -> Word {
    std::array::from_fn(|i| if mask >> i & 1 == 1 { word[i] } else { zero })
}

fn shl(word: Word, distance: usize, zero: Wire) -> Word {
    std::array::from_fn(|i| if i >= distance { word[i - distance] } else { zero })
}

fn ror(word: Word, distance: usize) -> Word {
    std::array::from_fn(|i| word[(i + distance) % 16])
}

// Fixed disjoint delta swaps are wire permutations, not witness operations.
fn delta(word: Word, distance: usize, mask: u16) -> Word {
    let mut out = word;
    for bit in 0..16 {
        if mask >> bit & 1 == 1 {
            out[bit] = word[bit + distance];
            out[bit + distance] = word[bit];
        }
    }
    out
}

// Plane b and position 4r+c contain bit b of input byte 4c+r.
// External byte wires are in MSB order. The original lane is full bit 4j.
fn bitslice(block: &[Wire; 128]) -> State {
    let mut state = [[block[0]; 16]; 8];
    for bit in 0..8 {
        for row in 0..4 {
            for column in 0..4 {
                state[bit][4 * row + column] = block[(4 * column + row) * 8 + 7 - bit];
            }
        }
    }
    state
}

fn inv_bitslice(state: State) -> [Wire; 128] {
    let mut out = [state[0][0]; 128];
    for bit in 0..8 {
        for row in 0..4 {
            for column in 0..4 {
                out[(4 * column + row) * 8 + 7 - bit] = state[bit][4 * row + column];
            }
        }
    }
    out
}

// 81 XOR and 32 AND equations, each over sixteen projected positions.
fn sub_bytes(builder: &mut Builder, state: State) -> Result<State, Error> {
    let [u7, u6, u5, u4, u3, u2, u1, u0] = state;
    let y14 = xor(builder, u3, u5)?;
    let y13 = xor(builder, u0, u6)?;
    let y12 = xor(builder, y13, y14)?;
    let t1 = xor(builder, u4, y12)?;
    let y15 = xor(builder, t1, u5)?;
    let t2 = and(builder, y12, y15)?;
    let y6 = xor(builder, y15, u7)?;
    let y20 = xor(builder, t1, u1)?;
    let y9 = xor(builder, u0, u3)?;
    let y11 = xor(builder, y20, y9)?;
    let t12 = and(builder, y9, y11)?;
    let y7 = xor(builder, u7, y11)?;
    let y8 = xor(builder, u0, u5)?;
    let t0 = xor(builder, u1, u2)?;
    let y10 = xor(builder, y15, t0)?;
    let y17 = xor(builder, y10, y11)?;
    let t13 = and(builder, y14, y17)?;
    let t14 = xor(builder, t13, t12)?;
    let y19 = xor(builder, y10, y8)?;
    let t15 = and(builder, y8, y10)?;
    let t16 = xor(builder, t15, t12)?;
    let y16 = xor(builder, t0, y11)?;
    let y21 = xor(builder, y13, y16)?;
    let t7 = and(builder, y13, y16)?;
    let y18 = xor(builder, u0, y16)?;
    let y1 = xor(builder, t0, u7)?;
    let y4 = xor(builder, y1, u3)?;
    let t5 = and(builder, y4, u7)?;
    let t6 = xor(builder, t5, t2)?;
    let t18 = xor(builder, t6, t16)?;
    let t22 = xor(builder, t18, y19)?;
    let y2 = xor(builder, y1, u0)?;
    let t10 = and(builder, y2, y7)?;
    let t11 = xor(builder, t10, t7)?;
    let t20 = xor(builder, t11, t16)?;
    let t24 = xor(builder, t20, y18)?;
    let y5 = xor(builder, y1, u6)?;
    let t8 = and(builder, y5, y1)?;
    let t9 = xor(builder, t8, t7)?;
    let t19 = xor(builder, t9, t14)?;
    let t23 = xor(builder, t19, y21)?;
    let y3 = xor(builder, y5, y8)?;
    let t3 = and(builder, y3, y6)?;
    let t4 = xor(builder, t3, t2)?;
    let t17 = xor(builder, t4, y20)?;
    let t21 = xor(builder, t17, t14)?;
    let t26 = and(builder, t21, t23)?;
    let t27 = xor(builder, t24, t26)?;
    let t31 = xor(builder, t22, t26)?;
    let t25 = xor(builder, t21, t22)?;
    let t28 = and(builder, t25, t27)?;
    let t29 = xor(builder, t28, t22)?;
    let z14 = and(builder, t29, y2)?;
    let z5 = and(builder, t29, y7)?;
    let t30 = xor(builder, t23, t24)?;
    let t32 = and(builder, t31, t30)?;
    let t33 = xor(builder, t32, t24)?;
    let t35 = xor(builder, t27, t33)?;
    let t36 = and(builder, t24, t35)?;
    let t38 = xor(builder, t27, t36)?;
    let t39 = and(builder, t29, t38)?;
    let t40 = xor(builder, t25, t39)?;
    let t43 = xor(builder, t29, t40)?;
    let z3 = and(builder, t43, y16)?;
    let tc12 = xor(builder, z3, z5)?;
    let z12 = and(builder, t43, y13)?;
    let z13 = and(builder, t40, y5)?;
    let z4 = and(builder, t40, y1)?;
    let tc6 = xor(builder, z3, z4)?;
    let t34 = xor(builder, t23, t33)?;
    let t37 = xor(builder, t36, t34)?;
    let t41 = xor(builder, t40, t37)?;
    let z8 = and(builder, t41, y10)?;
    let z17 = and(builder, t41, y8)?;
    let t44 = xor(builder, t33, t37)?;
    let z0 = and(builder, t44, y15)?;
    let z9 = and(builder, t44, y12)?;
    let z10 = and(builder, t37, y3)?;
    let z1 = and(builder, t37, y6)?;
    let tc5 = xor(builder, z1, z0)?;
    let tc11 = xor(builder, tc6, tc5)?;
    let z11 = and(builder, t33, y4)?;
    let t42 = xor(builder, t29, t33)?;
    let t45 = xor(builder, t42, t41)?;
    let z7 = and(builder, t45, y17)?;
    let tc8 = xor(builder, z7, tc6)?;
    let z16 = and(builder, t45, y14)?;
    let z6 = and(builder, t42, y11)?;
    let tc16 = xor(builder, z6, tc8)?;
    let z15 = and(builder, t42, y9)?;
    let tc20 = xor(builder, z15, tc16)?;
    let tc1 = xor(builder, z15, z16)?;
    let tc2 = xor(builder, z10, tc1)?;
    let tc21 = xor(builder, tc2, z11)?;
    let tc3 = xor(builder, z9, tc2)?;
    let s0 = xor(builder, tc3, tc16)?;
    let s3 = xor(builder, tc3, tc11)?;
    let s1 = xor(builder, s3, tc16)?;
    let tc13 = xor(builder, z13, tc1)?;
    let z2 = and(builder, t33, u7)?;
    let tc4 = xor(builder, z0, z2)?;
    let tc7 = xor(builder, z12, tc4)?;
    let tc9 = xor(builder, z8, tc7)?;
    let tc10 = xor(builder, tc8, tc9)?;
    let tc17 = xor(builder, z14, tc10)?;
    let s5 = xor(builder, tc21, tc17)?;
    let tc26 = xor(builder, tc17, tc20)?;
    let s2 = xor(builder, tc26, z17)?;
    let tc14 = xor(builder, tc4, tc12)?;
    let tc18 = xor(builder, tc13, tc14)?;
    let s6 = xor(builder, tc10, tc18)?;
    let s7 = xor(builder, z12, tc18)?;
    let s4 = xor(builder, tc14, s3)?;

    Ok([s7, s6, s5, s4, s3, s2, s1, s0])
}

fn nots(builder: &mut Builder, state: State) -> Result<State, Error> {
    let mut out = state;
    for i in [0, 1, 5, 6] { out[i] = xor_mask(builder, state[i], 0xffff)?; }
    Ok(out)
}

fn shift_rows(state: State, times: usize) -> State {
    std::array::from_fn(|i| match times {
        1 => delta(delta(state[i], 2, 0x2310), 1, 0x5050),
        2 => delta(state[i], 2, 0x3030),
        3 => delta(delta(state[i], 2, 0x1320), 1, 0x5050),
        _ => state[i],
    })
}

fn get_state(keys: &Schedule, offset: usize) -> State {
    std::array::from_fn(|i| keys[offset + i])
}

fn put_state(keys: &mut Schedule, offset: usize, state: State) {
    keys[offset..offset + 8].copy_from_slice(&state);
}

pub(super) fn expand_key(builder: &mut Builder, key: &[Wire; 256])
    -> Result<Schedule, Error>
{
    let zero = builder.zero();
    let mut keys = [[zero; 16]; 120];
    let first: [Wire; 128] = key[..128].try_into().map_err(|_| Error::InvalidGraph)?;
    let second: [Wire; 128] = key[128..].try_into().map_err(|_| Error::InvalidGraph)?;
    put_state(&mut keys, 0, bitslice(&first));
    put_state(&mut keys, 8, bitslice(&second));
    let mut offset = 8;
    for rcon in 0..7 {
        for first in [true, false] {
            if !first && rcon == 6 { break; }
            let copied = get_state(&keys, offset);
            put_state(&mut keys, offset + 8, copied);
            offset += 8;
            let substituted = sub_bytes(builder, get_state(&keys, offset))?;
            let substituted = nots(builder, substituted)?;
            put_state(&mut keys, offset, substituted);
            if first { keys[offset + rcon] = xor_mask(builder, keys[offset + rcon], 0x0080)?; }
            let distance = if first { 7 } else { 3 };
            for i in 0..8 {
                let j = offset + i;
                let rotated = masked(ror(keys[j], distance), 0x1111, zero);
                let rk = xor(builder, keys[j - 16], rotated)?;
                let next = xor(builder, rk, masked(shl(rk, 1, zero), 0xeeee, zero))?;
                let next = xor(builder, next, masked(shl(rk, 2, zero), 0xcccc, zero))?;
                keys[j] = xor(builder, next, masked(shl(rk, 3, zero), 0x8888, zero))?;
            }
        }
    }
    if offset != 112 { return Err(Error::InvalidGraph); }
    for i in (8..104).step_by(32) {
        let a = shift_rows(get_state(&keys, i), 3);
        let b = shift_rows(get_state(&keys, i + 8), 2);
        let c = shift_rows(get_state(&keys, i + 16), 1);
        put_state(&mut keys, i, a);
        put_state(&mut keys, i + 8, b);
        put_state(&mut keys, i + 16, c);
    }
    let state = shift_rows(get_state(&keys, 104), 3);
    put_state(&mut keys, 104, state);
    for i in (8..120).step_by(8) {
        let state = nots(builder, get_state(&keys, i))?;
        put_state(&mut keys, i, state);
    }
    Ok(keys)
}

fn rotate_first(word: Word, kind: usize) -> Word {
    if kind == 0 { return ror(word, 4); }
    let mask = [0, 0x7777u16, 0x3333, 0x1111][kind];
    let a = ror(word, 4 + kind);
    let b = ror(word, kind);
    std::array::from_fn(|i| if mask >> i & 1 == 1 { a[i] } else { b[i] })
}

fn rotate_second(word: Word, kind: usize) -> Word {
    if kind == 0 || kind == 2 { return ror(word, 8); }
    let a = ror(word, 10);
    let b = ror(word, 6);
    std::array::from_fn(|i| if 0x3333u16 >> i & 1 == 1 { a[i] } else { b[i] })
}

fn mix(builder: &mut Builder, state: State, kind: usize) -> Result<State, Error> {
    let original = state;
    let rotated: State = std::array::from_fn(|i| rotate_first(original[i], kind));
    let mut c = state;
    for i in 0..8 { c[i] = xor(builder, original[i], rotated[i])?; }
    let mut out = state;
    for i in 0..8 {
        let mut value = xor(builder, rotated[i], rotate_second(c[i], kind))?;
        if i != 0 { value = xor(builder, value, c[i - 1])?; }
        if matches!(i, 0 | 1 | 3 | 4) { value = xor(builder, value, c[7])?; }
        out[i] = value;
    }
    Ok(out)
}

fn add_key(builder: &mut Builder, state: State, keys: State) -> Result<State, Error> {
    let mut out = state;
    for i in 0..8 { out[i] = xor(builder, state[i], keys[i])?; }
    Ok(out)
}

pub(super) fn encrypt(builder: &mut Builder, keys: &Schedule, block: &[Wire; 128])
    -> Result<[Wire; 128], Error>
{
    let mut state = add_key(builder, bitslice(block), get_state(keys, 0))?;
    for round in 1..14 {
        state = sub_bytes(builder, state)?;
        state = mix(builder, state, round % 4)?;
        state = add_key(builder, state, get_state(keys, 8 * round))?;
    }
    // Key expansion folds the affine complements into every noninitial key.
    // Encryption deliberately has no extra nots after its substitutions.
    state = sub_bytes(builder, shift_rows(state, 2))?;
    state = add_key(builder, state, get_state(keys, 112))?;
    Ok(inv_bitslice(state))
}
