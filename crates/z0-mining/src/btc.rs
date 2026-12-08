//! Strict reader for Bitcoin-family wire data: CompactSize, transactions (legacy, segwit and
//! Litecoin's MWEB flag) and whole blocks (Dogecoin: AuxPoW after the header; Litecoin: the
//! MWEB block after the transactions).
//!
//! Consensus reads parent headers, AuxPoW proofs and coinbases. The block reader serves header
//! feeds and the real-block tests (`vectors/parent-blocks`). The rules are those of the chains'
//! own deserializers (dogecoin src/serialize.h and src/primitives/transaction.h, litecoin
//! src/primitives/block.h and transaction.h, read 2026-12-05): shortest-form CompactSize, no
//! unknown transaction flags, nothing left over. A count is checked against the bytes present
//! before anything is allocated.

use crate::header::sha256d;

/// `MAX_SIZE` of the reference nodes: the largest CompactSize they read.
pub const MAX_SIZE: u64 = 0x0200_0000;
pub const HEADER_BYTES: usize = 80;
/// Bytes of the smallest input (outpoint, empty script, sequence) and output (value, empty script).
const MIN_INPUT_BYTES: usize = 41;
const MIN_OUTPUT_BYTES: usize = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Fewer bytes than a field needs.
    Short,
    /// A CompactSize not in its shortest form or above `MAX_SIZE`, or an overlong VARINT.
    NonCanonical,
    /// A count the remaining bytes cannot hold.
    Count,
    /// The segwit marker where only the legacy form is allowed.
    Witness,
    /// Unknown transaction flags, or a witness flag without witness data.
    Flags,
    NoInputs,
    /// Bytes left after the last field.
    Trailing,
    /// A block without transactions, or whose first transaction is not a coinbase.
    NotCoinbase,
    /// The transactions do not hash to the header's merkle root.
    MerkleRoot,
    /// MWEB data where Litecoin does not allow it, or malformed.
    Mweb,
}

pub struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    pub fn position(&self) -> usize {
        self.at
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len() - self.at
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.at.checked_add(n).ok_or(WireError::Short)?;
        let out = self.bytes.get(self.at..end).ok_or(WireError::Short)?;
        self.at = end;
        Ok(out)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        Ok(self.take(N)?.try_into().expect("N bytes taken"))
    }

    pub fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// `ReadCompactSize`.
    pub fn compact_size(&mut self) -> Result<u64, WireError> {
        let (value, min) = match self.take(1)?[0] {
            0xfd => (u16::from_le_bytes(self.array()?) as u64, 0xfd),
            0xfe => (u32::from_le_bytes(self.array()?) as u64, 0x1_0000),
            0xff => (u64::from_le_bytes(self.array()?), 0x1_0000_0000),
            v => return Ok(v as u64),
        };
        if value < min || value > MAX_SIZE {
            return Err(WireError::NonCanonical);
        }
        Ok(value)
    }

    /// A CompactSize count of items of at least `min_item` bytes each.
    pub fn count(&mut self, min_item: usize) -> Result<usize, WireError> {
        let n = self.compact_size()?;
        if n > (self.remaining() / min_item) as u64 {
            return Err(WireError::Count);
        }
        Ok(n as usize)
    }

    /// A CompactSize length followed by that many bytes.
    pub fn var_bytes(&mut self) -> Result<&'a [u8], WireError> {
        let n = self.count(1)?;
        self.take(n)
    }

    /// A CompactSize count followed by that many 32-byte hashes.
    pub fn hashes(&mut self) -> Result<Vec<[u8; 32]>, WireError> {
        let n = self.count(32)?;
        (0..n).map(|_| self.array()).collect()
    }

    /// `ReadVarInt` (MSB base-128, one encoding per value), at most a u64.
    pub fn var_int(&mut self) -> Result<u64, WireError> {
        let mut n = 0u64;
        loop {
            let b = self.take(1)?[0];
            if n > u64::MAX >> 7 {
                return Err(WireError::NonCanonical);
            }
            n = (n << 7) | (b & 0x7f) as u64;
            if b & 0x80 == 0 {
                return Ok(n);
            }
            n = n.checked_add(1).ok_or(WireError::NonCanonical)?;
        }
    }

    pub fn finish(&self) -> Result<(), WireError> {
        if self.remaining() != 0 {
            return Err(WireError::Trailing);
        }
        Ok(())
    }
}

pub fn put_compact_size(out: &mut Vec<u8>, n: u64) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

/// Which transaction serializations a reader takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxForm {
    /// Legacy only; the segwit marker is refused.
    Legacy,
    /// Legacy or segwit as Dogecoin reads it (Bitcoin 0.14: empty witness stacks allowed).
    Dogecoin,
    /// Legacy or segwit; a witness flag needs at least one witness item (DigiByte, Bitcoin).
    Segwit,
    /// As `Segwit`, plus Litecoin's MWEB flag on the HogEx transaction.
    Litecoin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    /// Previous transaction id and output index.
    pub prevout: [u8; 36],
    pub script_sig: Vec<u8>,
    pub sequence: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tx {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    /// (value, scriptPubKey).
    pub outputs: Vec<(u64, Vec<u8>)>,
    pub lock_time: u32,
    /// The bytes read were the segwit serialization.
    pub witness: bool,
    /// Litecoin's HogEx: the MWEB flag without an MWEB transaction.
    pub hogex: bool,
}

impl Tx {
    /// Read one transaction; the reader is left after its lock time.
    pub fn read(r: &mut Reader<'_>, form: TxForm) -> Result<Self, WireError> {
        let version = r.u32()?;
        let mut flags = 0u8;
        let mut n_in = r.count(MIN_INPUT_BYTES)?;
        if n_in == 0 {
            if form == TxForm::Legacy {
                return Err(WireError::Witness);
            }
            flags = r.take(1)?[0];
            if flags == 0 {
                return Err(WireError::NoInputs);
            }
            n_in = r.count(MIN_INPUT_BYTES)?;
            if n_in == 0 {
                return Err(WireError::NoInputs);
            }
        }
        let mut inputs = Vec::with_capacity(n_in);
        for _ in 0..n_in {
            let prevout = r.array()?;
            let script_sig = r.var_bytes()?.to_vec();
            inputs.push(TxIn { prevout, script_sig, sequence: r.u32()? });
        }
        let n_out = r.count(MIN_OUTPUT_BYTES)?;
        let mut outputs = Vec::with_capacity(n_out);
        for _ in 0..n_out {
            let value = r.u64()?;
            outputs.push((value, r.var_bytes()?.to_vec()));
        }
        let witness = flags & 1 != 0;
        if witness {
            flags ^= 1;
            let mut items = 0usize;
            for _ in 0..n_in {
                let n = r.count(1)?;
                for _ in 0..n {
                    r.var_bytes()?;
                }
                items += n;
            }
            if items == 0 && form != TxForm::Dogecoin {
                return Err(WireError::Flags);
            }
        }
        let mut hogex = false;
        if flags & 8 != 0 && form == TxForm::Litecoin {
            flags ^= 8;
            // An MWEB transaction body travels only outside blocks.
            if r.take(1)?[0] != 0 || outputs.is_empty() {
                return Err(WireError::Mweb);
            }
            hogex = true;
        }
        if flags != 0 {
            return Err(WireError::Flags);
        }
        Ok(Self { version, inputs, outputs, lock_time: r.u32()?, witness, hogex })
    }

    /// Read a transaction that is the whole of `bytes`.
    pub fn from_bytes(bytes: &[u8], form: TxForm) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let tx = Self::read(&mut r, form)?;
        r.finish()?;
        Ok(tx)
    }

    /// The legacy serialization: what the txid hashes.
    pub fn legacy_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        put_compact_size(&mut out, self.inputs.len() as u64);
        for i in &self.inputs {
            out.extend_from_slice(&i.prevout);
            put_compact_size(&mut out, i.script_sig.len() as u64);
            out.extend_from_slice(&i.script_sig);
            out.extend_from_slice(&i.sequence.to_le_bytes());
        }
        put_compact_size(&mut out, self.outputs.len() as u64);
        for (value, script) in &self.outputs {
            out.extend_from_slice(&value.to_le_bytes());
            put_compact_size(&mut out, script.len() as u64);
            out.extend_from_slice(script);
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        out
    }

    /// Transaction id, internal byte order.
    pub fn txid(&self) -> [u8; 32] {
        sha256d(&self.legacy_bytes())
    }

    /// One input with the null outpoint.
    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1 && self.inputs[0].prevout[..32] == [0u8; 32] && self.inputs[0].prevout[32..] == [0xff; 4]
    }
}

/// Merkle root over transaction ids as Bitcoin computes it (an odd level repeats its last id).
pub fn merkle_root(txids: &[[u8; 32]]) -> [u8; 32] {
    let mut level = txids.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| {
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(&pair[0]);
                buf[32..].copy_from_slice(pair.last().expect("non-empty chunk"));
                sha256d(&buf)
            })
            .collect();
    }
    level.first().copied().unwrap_or([0; 32])
}

/// Sibling hashes from leaf 0 to the root.
pub fn coinbase_branch(txids: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut branch = Vec::new();
    let mut level = txids.to_vec();
    while level.len() > 1 {
        branch.push(*level.get(1).unwrap_or(&level[0]));
        level = level
            .chunks(2)
            .map(|pair| {
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(&pair[0]);
                buf[32..].copy_from_slice(pair.last().expect("non-empty chunk"));
                sha256d(&buf)
            })
            .collect();
    }
    branch
}

/// The block layouts of the parent chains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockFormat {
    /// Header, transactions (legacy or segwit).
    DigiByte,
    /// Header, AuxPoW when `version & 0x100`, transactions.
    Dogecoin,
    /// Header, transactions, and the MWEB block when the last transaction is the HogEx.
    Litecoin,
}

/// Litecoin's extension block. The header fields are read; the body (inputs, outputs, kernels)
/// is kept as bytes and not interpreted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MwebBlock {
    pub height: u64,
    pub output_mmr_size: u64,
    pub kernel_mmr_size: u64,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub header: [u8; HEADER_BYTES],
    /// Dogecoin: the AuxPoW bytes as the block carries them.
    pub auxpow: Option<Vec<u8>>,
    pub txs: Vec<Tx>,
    pub mweb: Option<MwebBlock>,
}

impl Block {
    /// Read a whole block. The first transaction must be a coinbase and the transaction ids
    /// must hash to the header's merkle root.
    pub fn from_bytes(format: BlockFormat, bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let header: [u8; HEADER_BYTES] = r.array()?;
        let version = u32::from_le_bytes(header[0..4].try_into().expect("4 bytes"));
        let auxpow = if format == BlockFormat::Dogecoin && version & 0x100 != 0 {
            let start = r.position();
            skip_auxpow(&mut r)?;
            Some(bytes[start..r.position()].to_vec())
        } else {
            None
        };
        let form = match format {
            BlockFormat::DigiByte => TxForm::Segwit,
            BlockFormat::Dogecoin => TxForm::Dogecoin,
            BlockFormat::Litecoin => TxForm::Litecoin,
        };
        let n = r.count(MIN_INPUT_BYTES + MIN_OUTPUT_BYTES)?;
        let txs = (0..n).map(|_| Tx::read(&mut r, form)).collect::<Result<Vec<_>, _>>()?;
        if !txs.first().is_some_and(Tx::is_coinbase) {
            return Err(WireError::NotCoinbase);
        }
        let txids: Vec<[u8; 32]> = txs.iter().map(Tx::txid).collect();
        if merkle_root(&txids)[..] != header[36..68] {
            return Err(WireError::MerkleRoot);
        }
        // Only the last of two or more transactions may be the HogEx.
        if txs.iter().rev().skip(1).any(|t| t.hogex) || (txs.len() == 1 && txs[0].hogex) {
            return Err(WireError::Mweb);
        }
        let mweb = if txs.last().is_some_and(|t| t.hogex) { read_mweb(&mut r)? } else { None };
        r.finish()?;
        Ok(Self { header, auxpow, txs, mweb })
    }

    /// Block hash, internal byte order.
    pub fn hash(&self) -> [u8; 32] {
        sha256d(&self.header)
    }
}

/// Step over a `CAuxPow` (coinbase in any form Dogecoin reads).
fn skip_auxpow(r: &mut Reader<'_>) -> Result<(), WireError> {
    Tx::read(r, TxForm::Dogecoin)?;
    r.take(32)?;
    r.hashes()?;
    r.take(4)?;
    r.hashes()?;
    r.take(4 + HEADER_BYTES)?;
    Ok(())
}

/// `OptionalPtr<mw::Block>`: a presence byte, the MWEB header, then the body to the end.
fn read_mweb(r: &mut Reader<'_>) -> Result<Option<MwebBlock>, WireError> {
    match r.take(1)?[0] {
        0 => return Ok(None),
        1 => {}
        _ => return Err(WireError::Mweb),
    }
    let height = r.var_int()?;
    // Output, kernel and leafset roots, kernel and stealth offsets.
    r.take(5 * 32)?;
    let output_mmr_size = r.var_int()?;
    let kernel_mmr_size = r.var_int()?;
    // Three vectors follow; each needs at least its count byte.
    let body = r.take(r.remaining())?.to_vec();
    if body.len() < 3 {
        return Err(WireError::Short);
    }
    Ok(Some(MwebBlock { height, output_mmr_size, kernel_mmr_size, body }))
}
