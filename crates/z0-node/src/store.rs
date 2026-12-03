//! Append-only block store.
//!
//! File: 16-byte header `Z0-BLOCKS-v1\n` + 3 zero bytes, then records:
//!
//!   len: u64 BE (payload length)
//!   payload: kind u8 (1 = block) | header [181] | seal_len u32 BE | seal | body (encode_body)
//!   check: [u8; 64] = SHA3-512("z0.node.block-record.v1" || len || payload)
//!
//! Every block the chain accepted (tip or side branch) is appended and fsynced, in arrival
//! order. Opening replays all records through full validation. An incomplete or checksum-
//! failing FINAL record is an interrupted append and is truncated; anything else refuses.
//! This detects accidental corruption, not a malicious rewrite of the file.
//!
//! Memory: opening streams the file one record at a time, and the node keeps only a
//! [`BlockRef`] (offset and length) per block; bodies are read back from disk on demand through
//! a [`BlockReader`], which needs no node lock (records are never rewritten once appended).

use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

use sha3::{Digest, Sha3_512};
use z0_mining::header::HEADER_BYTES;

pub const MAGIC: &[u8; 16] = b"Z0-BLOCKS-v1\n\0\0\0";
const KIND_BLOCK: u8 = 1;
/// Upper bound on one record (a block with maximum proofs); refuses absurd lengths early.
const MAX_RECORD: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBlock {
    pub header: Vec<u8>,
    pub seal: Vec<u8>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    /// Damage before the final record, or an unknown header/kind.
    Corrupt(&'static str),
}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        StoreError::Io(e)
    }
}

/// Where one block's record payload lives in the store file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockRef {
    /// Offset of the payload (after the length field).
    pub offset: u64,
    /// Payload length (kind byte, header, seal length, seal, body).
    pub len: u64,
}

pub struct BlockStore {
    file: File,
    /// End of the last complete record (where the next one is appended).
    end: u64,
    reader: Arc<BlockReader>,
}

/// Reads stored blocks by [`BlockRef`] with positional reads on its own file handle: no lock,
/// safe beside appends.
pub struct BlockReader {
    file: File,
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buf, offset)
}

#[cfg(windows)]
fn read_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match std::os::windows::fs::FileExt::seek_read(file, buf, offset)? {
            0 => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read")),
            n => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
        }
    }
    Ok(())
}

impl BlockReader {
    /// The block whose record payload `r` points at.
    pub fn read(&self, r: BlockRef) -> io::Result<StoredBlock> {
        if r.len > MAX_RECORD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "block record too large"));
        }
        let mut payload = vec![0u8; r.len as usize];
        read_at(&self.file, &mut payload, r.offset)?;
        decode(&payload).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "stored block record does not decode"))
    }
}

fn checksum(len: &[u8; 8], payload: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.block-record.v1");
    h.update(len);
    h.update(payload);
    h.finalize().into()
}

pub fn encode(b: &StoredBlock) -> Vec<u8> {
    let mut p = Vec::with_capacity(1 + b.header.len() + 4 + b.seal.len() + b.body.len());
    p.push(KIND_BLOCK);
    p.extend_from_slice(&b.header);
    p.extend_from_slice(&(b.seal.len() as u32).to_be_bytes());
    p.extend_from_slice(&b.seal);
    p.extend_from_slice(&b.body);
    p
}

fn decode(p: &[u8]) -> Option<StoredBlock> {
    if p.first() != Some(&KIND_BLOCK) || p.len() < 1 + HEADER_BYTES + 4 {
        return None;
    }
    let header = p[1..1 + HEADER_BYTES].to_vec();
    let at = 1 + HEADER_BYTES;
    let seal_len = u32::from_be_bytes(p[at..at + 4].try_into().ok()?) as usize;
    let seal = p.get(at + 4..at + 4 + seal_len)?.to_vec();
    let body = p[at + 4 + seal_len..].to_vec();
    Some(StoredBlock { header, seal, body })
}

impl BlockStore {
    /// Open (creating if absent). Returns the stored blocks in order and whether a torn final
    /// record was truncated. Holds every block in memory: tests and tools; z0d uses
    /// [`BlockStore::open_with`].
    pub fn open(path: &Path) -> Result<(Self, Vec<StoredBlock>, bool), StoreError> {
        let mut blocks = Vec::new();
        let (store, truncated) = Self::open_with(path, |_, b| {
            blocks.push(b);
            Ok::<(), StoreError>(())
        })?;
        Ok((store, blocks, truncated))
    }

    /// Open (creating if absent), handing each stored block to `each` in order, one at a time
    /// (the file is streamed, never held whole). Returns whether a torn final record was
    /// truncated.
    pub fn open_with<E: From<StoreError>>(path: &Path, mut each: impl FnMut(BlockRef, StoredBlock) -> Result<(), E>) -> Result<(Self, bool), E> {
        let io = |e: io::Error| E::from(StoreError::Io(e));
        let mut file = OpenOptions::new().read(true).append(true).create(true).open(path).map_err(io)?;
        let size = file.metadata().map_err(io)?.len();
        if size == 0 {
            file.write_all(MAGIC).map_err(io)?;
            file.sync_data().map_err(io)?;
            let reader = Arc::new(BlockReader { file: File::open(path).map_err(io)? });
            return Ok((Self { file, end: MAGIC.len() as u64, reader }, false));
        }
        let mut magic = [0u8; 16];
        if size < MAGIC.len() as u64 || read_at(&file, &mut magic, 0).is_err() || &magic != MAGIC {
            return Err(StoreError::Corrupt("not a z0 block store").into());
        }
        let mut at = MAGIC.len() as u64;
        let mut truncated = false;
        while at < size {
            let start = at;
            // One record: (block, payload ref, next offset), or None when damaged or torn.
            let parsed = (|| -> Option<(Option<StoredBlock>, BlockRef, u64)> {
                let mut len_bytes = [0u8; 8];
                if at.checked_add(8)? > size {
                    return None;
                }
                read_at(&file, &mut len_bytes, at).ok()?;
                let len = u64::from_be_bytes(len_bytes);
                if len > MAX_RECORD {
                    return None;
                }
                let end = at.checked_add(8)?.checked_add(len)?;
                if end.checked_add(64)? > size {
                    return None;
                }
                let mut payload = vec![0u8; len as usize];
                read_at(&file, &mut payload, at + 8).ok()?;
                let mut check = [0u8; 64];
                read_at(&file, &mut check, end).ok()?;
                (check == checksum(&len_bytes, &payload)).then(|| (decode(&payload), BlockRef { offset: at + 8, len }, end + 64))
            })();
            match parsed {
                Some((Some(block), r, next)) => {
                    each(r, block)?;
                    at = next;
                }
                Some((None, _, _)) => return Err(StoreError::Corrupt("unknown record kind").into()),
                None => {
                    // Only a damaged FINAL record may be dropped: any later valid record means
                    // the damage is in the middle. (Error path: the tail is read whole.)
                    let mut tail = vec![0u8; (size - start) as usize];
                    read_at(&file, &mut tail, start).map_err(io)?;
                    if Self::any_valid_record_after(&tail, 0) {
                        return Err(StoreError::Corrupt("damaged record before the end").into());
                    }
                    file.set_len(start).map_err(io)?;
                    file.sync_data().map_err(io)?;
                    truncated = true;
                    break;
                }
            }
        }
        file.seek(SeekFrom::End(0)).map_err(io)?;
        let reader = Arc::new(BlockReader { file: File::open(path).map_err(io)? });
        Ok((Self { file, end: at, reader }, truncated))
    }

    /// The lock-free reader of this store's blocks.
    pub fn reader(&self) -> Arc<BlockReader> {
        self.reader.clone()
    }

    fn any_valid_record_after(bytes: &[u8], from: usize) -> bool {
        // Conservative: a record start is valid if its checksum verifies at some later offset.
        (from + 1..bytes.len()).any(|at| {
            let Some(len_bytes) = bytes.get(at..at + 8) else { return false };
            let len = u64::from_be_bytes(len_bytes.try_into().unwrap());
            if len == 0 || len > MAX_RECORD {
                return false;
            }
            let Some(end) = (at + 8).checked_add(len as usize) else { return false };
            match (bytes.get(at + 8..end), bytes.get(end..end + 64)) {
                (Some(p), Some(c)) => c == checksum(len_bytes.try_into().unwrap(), p),
                _ => false,
            }
        })
    }

    /// Append and fsync one block; returns where its payload lives.
    pub fn append(&mut self, block: &StoredBlock) -> Result<BlockRef, StoreError> {
        let payload = encode(block);
        let len = (payload.len() as u64).to_be_bytes();
        let mut rec = Vec::with_capacity(8 + payload.len() + 64);
        rec.extend_from_slice(&len);
        rec.extend_from_slice(&payload);
        rec.extend_from_slice(&checksum(&len, &payload));
        self.file.write_all(&rec)?;
        self.file.sync_data()?;
        let r = BlockRef { offset: self.end + 8, len: payload.len() as u64 };
        self.end += rec.len() as u64;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(n: u8, body: usize) -> StoredBlock {
        StoredBlock { header: vec![n; HEADER_BYTES], seal: vec![n ^ 0xFF; 7], body: vec![n; body] }
    }

    #[test]
    fn blocks_are_read_back_by_reference_and_reopened_streaming() {
        let path = std::env::temp_dir().join(format!("z0store-refs-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (mut store, blocks, _) = BlockStore::open(&path).unwrap();
        assert!(blocks.is_empty());
        let (a, b) = (block(1, 100), block(2, 5000));
        let (ra, rb) = (store.append(&a).unwrap(), store.append(&b).unwrap());
        let reader = store.reader();
        assert_eq!(reader.read(rb).unwrap(), b);
        assert_eq!(reader.read(ra).unwrap(), a);
        drop(store);
        let mut seen = vec![];
        let (store, truncated) = BlockStore::open_with(&path, |r, s| {
            seen.push((r, s));
            Ok::<(), StoreError>(())
        })
        .unwrap();
        assert!(!truncated);
        assert_eq!(seen, vec![(ra, a.clone()), (rb, b)]);
        // A torn final record is truncated; appends continue after the last whole record.
        drop(store);
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(&[0, 0, 0, 0, 0, 0, 1]).unwrap();
        let (mut store, blocks, truncated) = BlockStore::open(&path).unwrap();
        assert!(truncated && blocks.len() == 2);
        let rc = store.append(&block(3, 9)).unwrap();
        assert_eq!(store.reader().read(rc).unwrap(), block(3, 9));
        let _ = std::fs::remove_file(&path);
    }
}
