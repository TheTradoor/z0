//! GHASH with one shared key factor preparation for all block products.
//!
//! The relation retains the original Boolean gates and all checkpoint equations.
#![forbid(unsafe_code)]

use super::{
    append_domain_blocks, padded_blocks, wire_vec, Builder, Circuit, Error, Wire,
    BITS, BLOCK_GATES, MAX_AAD_BYTES, MAX_BLOCKS, MAX_CIPHERTEXT_BYTES, MAX_NODES,
};

const H_FACTORS: usize = 2187;
pub const SHARED_H_PREPARATION_GATES: usize = 2059;
const SHARED_BLOCK_GATES: usize = BLOCK_GATES - SHARED_H_PREPARATION_GATES;

// K(1) = 0 and K(n) = 3 K(n/2) + n/2. Thus K(128) = 2059.
// The factor order is low, high, then the XOR of the two halves.
fn prepare_factors(
    builder: &mut Builder, h: &[Wire], factors: &mut [Wire], depth: usize,
) -> Result<(), Error> {
    let n = h.len();
    if n == 0 || n > BITS || !n.is_power_of_two() || depth > 7 {
        return Err(Error::InvalidGraph);
    }
    if n == 1 {
        if factors.len() != 1 { return Err(Error::InvalidGraph); }
        factors[0] = h[0];
        return Ok(());
    }
    if factors.is_empty() || factors.len() % 3 != 0 {
        return Err(Error::InvalidGraph);
    }
    let m = n / 2;
    let part = factors.len() / 3;
    let (low, rest) = factors.split_at_mut(part);
    let (high, middle) = rest.split_at_mut(part);
    prepare_factors(builder, &h[..m], low, depth + 1)?;
    prepare_factors(builder, &h[m..], high, depth + 1)?;
    let mut sum = wire_vec(m, Wire(0))?;
    for i in 0..m { sum[i] = builder.xor(h[i], h[m + i])?; }
    prepare_factors(builder, &sum, middle, depth + 1)
}

fn karatsuba(
    builder: &mut Builder, a: &[Wire], factors: &[Wire], depth: usize,
) -> Result<Vec<Wire>, Error> {
    let n = a.len();
    if n == 0 || n > BITS || !n.is_power_of_two() || depth > 7 {
        return Err(Error::InvalidGraph);
    }
    if n == 1 {
        if factors.len() != 1 { return Err(Error::InvalidGraph); }
        let mut result = wire_vec(1, Wire(0))?;
        result[0] = builder.and(a[0], factors[0])?;
        return Ok(result);
    }
    if factors.is_empty() || factors.len() % 3 != 0 {
        return Err(Error::InvalidGraph);
    }
    let m = n / 2;
    let part = factors.len() / 3;
    let low = karatsuba(builder, &a[..m], &factors[..part], depth + 1)?;
    let high = karatsuba(builder, &a[m..], &factors[part..2 * part], depth + 1)?;
    let mut sum = wire_vec(m, Wire(0))?;
    for i in 0..m { sum[i] = builder.xor(a[i], a[m + i])?; }
    let mut middle = karatsuba(builder, &sum, &factors[2 * part..], depth + 1)?;
    for i in 0..n - 1 {
        middle[i] = builder.xor(middle[i], low[i])?;
        middle[i] = builder.xor(middle[i], high[i])?;
    }
    let mut result = wire_vec(2 * n - 1, Wire(0))?;
    result[..n - 1].copy_from_slice(&low);
    result[n..].copy_from_slice(&high);
    for i in 0..n - 1 {
        let target = m + i;
        if target == n - 1 {
            result[target] = middle[i];
        } else {
            result[target] = builder.xor(result[target], middle[i])?;
        }
    }
    Ok(result)
}

fn multiply(
    builder: &mut Builder, a: &[Wire; BITS], factors: &[Wire],
) -> Result<[Wire; BITS], Error> {
    if factors.len() != H_FACTORS { return Err(Error::InvalidGraph); }
    let mut product = karatsuba(builder, a, factors, 0)?;
    for high in (BITS..2 * BITS - 1).rev() {
        let term = product[high];
        for shift in [0, 1, 2, 7] {
            let target = high - BITS + shift;
            product[target] = builder.xor(product[target], term)?;
        }
    }
    product[..BITS].try_into().map_err(|_| Error::InvalidGraph)
}

/// Build the original fixed GHASH relation with shared key factor wires.
/// Input order and residual meaning are identical to the original build entry.
pub fn build_shared_h(aad_len: usize, ciphertext_len: usize) -> Result<Circuit, Error> {
    if aad_len > MAX_AAD_BYTES || ciphertext_len > MAX_CIPHERTEXT_BYTES {
        return Err(Error::Limit);
    }
    let blocks = padded_blocks(aad_len)?
        .checked_add(padded_blocks(ciphertext_len)?)
        .and_then(|n| n.checked_add(1)).ok_or(Error::Limit)?;
    if blocks > MAX_BLOCKS { return Err(Error::Limit); }
    let input_count = aad_len.checked_add(ciphertext_len)
        .and_then(|n| n.checked_mul(8))
        .and_then(|n| n.checked_add(BITS))
        .and_then(|n| blocks.checked_mul(BITS).and_then(|s| n.checked_add(s)))
        .ok_or(Error::Limit)?;
    let expected = blocks.checked_mul(SHARED_BLOCK_GATES)
        .and_then(|n| n.checked_add(SHARED_H_PREPARATION_GATES))
        .and_then(|n| (blocks - 1).checked_mul(BITS).and_then(|s| n.checked_add(s)))
        .and_then(|n| n.checked_add(input_count))
        .and_then(|n| n.checked_add(2)).ok_or(Error::Limit)?;
    if expected > MAX_NODES { return Err(Error::Limit); }
    let mut builder = Builder::new(expected, input_count)?;
    let h: [Wire; BITS] = builder.inputs(BITS)?.try_into()
        .map_err(|_| Error::InvalidGraph)?;
    let aad = builder.inputs(aad_len * 8)?;
    let ciphertext = builder.inputs(ciphertext_len * 8)?;
    let mut checkpoints: Vec<[Wire; BITS]> = Vec::new();
    checkpoints.try_reserve_exact(blocks).map_err(|_| Error::Allocation)?;
    for _ in 0..blocks {
        checkpoints.push(builder.inputs(BITS)?.try_into()
            .map_err(|_| Error::InvalidGraph)?);
    }

    let mut factors = wire_vec(H_FACTORS, Wire(0))?;
    prepare_factors(&mut builder, &h, &mut factors, 0)?;
    if builder.gates.len() != 2 + input_count + SHARED_H_PREPARATION_GATES {
        return Err(Error::InvalidGraph);
    }

    let mut messages = Vec::new();
    messages.try_reserve_exact(blocks).map_err(|_| Error::Allocation)?;
    append_domain_blocks(&mut messages, &aad, aad_len)?;
    append_domain_blocks(&mut messages, &ciphertext, ciphertext_len)?;
    if messages.len() >= MAX_BLOCKS { return Err(Error::Limit); }
    let mut lengths = [Wire(0); BITS];
    for (side, length) in [aad_len, ciphertext_len].into_iter().enumerate() {
        let bit_length = (length as u64).checked_mul(8).ok_or(Error::Limit)?;
        for bit in 0..64 {
            if (bit_length >> (63 - bit)) & 1 == 1 {
                lengths[side * 64 + bit] = Wire(1);
            }
        }
    }
    messages.push(lengths);
    if messages.len() != blocks { return Err(Error::InvalidGraph); }
    let mut residuals = Vec::new();
    residuals.try_reserve_exact(blocks * BITS).map_err(|_| Error::Allocation)?;
    residuals.extend_from_slice(&checkpoints[0]);
    let mut output = [Wire(0); BITS];
    for block in 0..blocks {
        let mut mixed = [Wire(0); BITS];
        for bit in 0..BITS {
            mixed[bit] = builder.xor(checkpoints[block][bit], messages[block][bit])?;
        }
        output = multiply(&mut builder, &mixed, &factors)?;
        if block + 1 < blocks {
            for bit in 0..BITS {
                residuals.push(builder.xor(output[bit], checkpoints[block + 1][bit])?);
            }
        }
    }
    if builder.gates.len() != expected || builder.inputs.len() != input_count
        || residuals.len() != blocks * BITS
    { return Err(Error::InvalidGraph); }
    Ok(Circuit {
        gates: builder.gates, inputs: builder.inputs, h, aad, ciphertext,
        checkpoints, residuals, output, aad_len, ciphertext_len,
    })
}

#[cfg(test)]
#[path = "shared_h_tests.rs"]
mod tests;
