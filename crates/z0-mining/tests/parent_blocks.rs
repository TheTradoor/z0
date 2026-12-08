//! The wire reader against real mainnet blocks of DigiByte, Dogecoin and Litecoin
//! (vectors/parent-blocks): every block shape is read whole, its transactions hash to the
//! header's merkle root and its work meets its own bits.
mod parent_fixtures;

use parent_fixtures::{bytes, entries, hash};
use z0_mining::auxpow::PowHash;
use z0_mining::btc::{coinbase_branch, Block, BlockFormat, Reader, Tx, TxForm, WireError};
use z0_mining::header::sha256d;
use z0_mining::relay::{compact_to_target, DgbAlgo};
use z0_mining::U320;

const DGB_ODO_INTERVAL: u32 = 864_000;

fn field(raw: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(raw[at..at + 4].try_into().unwrap())
}

fn meets(pow: [u8; 32], bits: u32) -> bool {
    U320::from_le_bytes(&pow) <= compact_to_target(bits).expect("valid bits")
}

fn format_of(chain: &str) -> BlockFormat {
    match chain {
        "dgb" => BlockFormat::DigiByte,
        "doge" => BlockFormat::Dogecoin,
        "ltc" => BlockFormat::Litecoin,
        other => panic!("unknown chain {other}"),
    }
}

/// BIP34 height at the head of a coinbase scriptSig.
fn bip34(tx: &Tx) -> u64 {
    let s = &tx.inputs[0].script_sig;
    let n = s[0] as usize;
    s[1..1 + n].iter().rev().fold(0u64, |a, b| (a << 8) | *b as u64)
}

#[test]
fn every_stored_hash_is_the_hash_of_the_stored_header() {
    let mut blocks = 0;
    for e in entries() {
        if e.kind == "block" || e.kind == "header" {
            let raw = parent_fixtures::hex(&e.fields[0]);
            assert_eq!(sha256d(&raw[..80]), e.hash, "{} {}", e.chain, e.height);
            blocks += 1;
        }
    }
    assert_eq!(blocks, 11);
}

#[test]
fn every_whole_block_reads_exactly_and_only_in_its_own_format() {
    for e in entries().iter().filter(|e| e.kind == "block") {
        let raw = parent_fixtures::hex(&e.fields[0]);
        let label = format!("{} {}", e.chain, e.height);
        let b = Block::from_bytes(format_of(&e.chain), &raw).unwrap_or_else(|err| panic!("{label}: {err:?}"));
        assert_eq!(b.hash(), e.hash, "{label}");
        assert!(b.txs[0].is_coinbase(), "{label}");
        assert_eq!(bip34(&b.txs[0]), e.height, "{label}: BIP34 height");
        // The coinbase branch a merged-mining proof would carry.
        let txids: Vec<[u8; 32]> = b.txs.iter().map(Tx::txid).collect();
        assert_eq!(z0_mining::auxpow::merkle_root(txids[0], &coinbase_branch(&txids), 0)[..], b.header[36..68], "{label}");
        // One byte more or less is not this block.
        let mut longer = raw.clone();
        longer.push(0);
        if b.mweb.is_none() {
            assert_eq!(Block::from_bytes(format_of(&e.chain), &longer), Err(WireError::Trailing), "{label}");
        }
        for cut in [1, 2, 5, 33, 81] {
            assert!(Block::from_bytes(format_of(&e.chain), &raw[..raw.len() - cut]).is_err(), "{label}: cut {cut}");
        }
    }
}

#[test]
fn digibyte_one_block_per_algorithm_with_real_work() {
    let mut seen = Vec::new();
    for height in [24_683_603u64, 24_683_605, 24_683_610, 24_683_611, 24_683_612] {
        let raw = bytes("block", "dgb", height);
        let b = Block::from_bytes(BlockFormat::DigiByte, &raw).unwrap();
        let algo = DgbAlgo::from_version(field(&b.header, 0)).expect("known algo");
        assert!(meets(algo.pow_hash(&b.header, DGB_ODO_INTERVAL).unwrap(), field(&b.header, 72)), "{height}: {algo:?} work");
        assert!(b.auxpow.is_none() && b.mweb.is_none());
        seen.push(algo);
    }
    seen.sort_by_key(|a| a.version_bits());
    assert_eq!(seen, vec![DgbAlgo::Scrypt, DgbAlgo::Sha256d, DgbAlgo::Skein, DgbAlgo::Qubit, DgbAlgo::Odocrypt]);

    // The Scrypt block's pool merge-mines other chains: legacy coinbase with a merged-mining
    // marker of its own. The SHA256d block's coinbase is in segwit form with a commitment output.
    let scrypt = Block::from_bytes(BlockFormat::DigiByte, &bytes("block", "dgb", 24_683_603)).unwrap();
    assert!(!scrypt.txs[0].witness);
    assert_eq!(z0_mining::auxpow::merged_mining_commitment(&scrypt.txs[0].legacy_bytes()).map(|c| c.1), Ok(256));
    let sha = Block::from_bytes(BlockFormat::DigiByte, &bytes("block", "dgb", 24_683_605)).unwrap();
    assert!(sha.txs[0].witness);
    assert_eq!(sha.txs[0].outputs.len(), 2);
    assert_eq!(sha.txs[0].outputs[1].0, 0);
    assert!(sha.txs[0].outputs[1].1.starts_with(&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]));
    // The Odo block has two zero-value data outputs after the payout.
    let odo = Block::from_bytes(BlockFormat::DigiByte, &bytes("block", "dgb", 24_683_610)).unwrap();
    assert_eq!(odo.txs[0].outputs.iter().filter(|(v, _)| *v == 0).count(), 2);
}

#[test]
fn litecoin_blocks_carry_the_mweb_block_after_the_transactions() {
    for height in [3_224_748u64, 3_224_790] {
        let raw = bytes("block", "ltc", height);
        let b = Block::from_bytes(BlockFormat::Litecoin, &raw).unwrap();
        assert!(meets(PowHash::Scrypt.hash(&b.header), field(&b.header, 72)), "{height}: scrypt work");
        assert!(b.txs[0].witness && !b.txs[0].hogex);
        let last = b.txs.last().unwrap();
        assert!(last.hogex && b.txs.len() >= 2);
        assert_eq!(b.txs.iter().filter(|t| t.hogex).count(), 1);
        let mweb = b.mweb.as_ref().expect("MWEB block");
        assert_eq!(mweb.height, height);
        // Both blocks have an empty extension body: no inputs, outputs or kernels.
        assert_eq!(mweb.body, vec![0, 0, 0]);
        // A reader that does not know the MWEB flag refuses the HogEx, it does not misread it.
        assert_eq!(Block::from_bytes(BlockFormat::DigiByte, &raw), Err(WireError::Flags));
        // Without the extension block the bytes end early.
        let cut = raw.len() - 172;
        assert_eq!(Block::from_bytes(BlockFormat::Litecoin, &raw[..cut]), Err(WireError::Short));
        // A presence byte other than 0 or 1.
        let mut bad = raw.clone();
        bad[cut] = 2;
        assert_eq!(Block::from_bytes(BlockFormat::Litecoin, &bad), Err(WireError::Mweb));
    }
    // Both pools merge-mine: the coinbase carries one merged-mining marker and a 32-slot tree.
    let b = Block::from_bytes(BlockFormat::Litecoin, &bytes("block", "ltc", 3_224_748)).unwrap();
    let (_, size, _) = z0_mining::auxpow::merged_mining_commitment(&b.txs[0].legacy_bytes()).unwrap();
    assert_eq!(size, 32);
}

#[test]
fn dogecoin_blocks_with_and_without_auxpow() {
    for height in [6_485_093u64, 6_485_096] {
        let raw = bytes("block", "doge", height);
        let b = Block::from_bytes(BlockFormat::Dogecoin, &raw).unwrap();
        assert_eq!(field(&b.header, 0), 0x0062_0104, "{height}: chain id 0x62, AuxPoW flag, version 4");
        assert!(b.auxpow.is_some());
        // Read as a plain block the AuxPoW bytes are taken for the transaction list.
        assert!(Block::from_bytes(BlockFormat::DigiByte, &raw).is_err());
    }
    // 6473909 was mined directly: no AuxPoW, the header's own scrypt hash meets its bits.
    let header = bytes("header", "doge", 6_473_909);
    assert_eq!(header.len(), 80);
    assert_eq!(field(&header, 0), 0x0062_0004);
    assert!(meets(PowHash::Scrypt.hash(&header[..].try_into().unwrap()), field(&header, 72)));
    assert_eq!(hash("header", "doge", 6_473_909), sha256d(&header));
    let coinbase = Tx::from_bytes(&bytes("coinbase", "doge", 6_473_909), TxForm::Legacy).unwrap();
    assert!(coinbase.is_coinbase());
    assert_eq!(coinbase.outputs.len(), 2);
    assert_eq!(bip34(&coinbase), 6_473_909);
}

#[test]
fn transaction_forms() {
    // Dogecoin 6485095: the AuxPoW parent coinbase is in segwit serialization.
    let header = bytes("header", "doge", 6_485_095);
    let mut r = Reader::new(&header[80..]);
    assert_eq!(Tx::read(&mut Reader::new(&header[80..]), TxForm::Legacy), Err(WireError::Witness));
    let tx = Tx::read(&mut r, TxForm::Dogecoin).unwrap();
    assert!(tx.witness && tx.is_coinbase());
    let segwit_len = r.position();
    let legacy = tx.legacy_bytes();
    // Marker, flag, one stack of one 32-byte item.
    assert_eq!(segwit_len, legacy.len() + 2 + 1 + 1 + 32);
    assert_eq!(Tx::from_bytes(&legacy, TxForm::Legacy).unwrap().txid(), tx.txid());
    assert_eq!(Tx::from_bytes(&legacy, TxForm::Legacy).unwrap().legacy_bytes(), legacy);

    // A witness flag with every stack empty: Dogecoin reads it, the others refuse it.
    let mut empty_witness = legacy[..4].to_vec();
    empty_witness.extend_from_slice(&[0, 1]);
    empty_witness.extend_from_slice(&legacy[4..legacy.len() - 4]);
    empty_witness.push(0);
    empty_witness.extend_from_slice(&legacy[legacy.len() - 4..]);
    assert_eq!(Tx::from_bytes(&empty_witness, TxForm::Dogecoin).unwrap().txid(), tx.txid());
    assert_eq!(Tx::from_bytes(&empty_witness, TxForm::Segwit), Err(WireError::Flags));
    // Unknown flag bits, a zero flag, and a marker followed by no inputs.
    for flag in [2u8, 3, 8, 0x80] {
        let mut bad = empty_witness.clone();
        bad[5] = flag;
        assert!(Tx::from_bytes(&bad, TxForm::Dogecoin).is_err(), "flag {flag}");
    }
    let mut bad = empty_witness.clone();
    bad[5] = 0;
    assert_eq!(Tx::from_bytes(&bad, TxForm::Dogecoin), Err(WireError::NoInputs));
    assert_eq!(Tx::from_bytes(&[1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0], TxForm::Dogecoin), Err(WireError::NoInputs));
    // Trailing byte after the lock time.
    let mut longer = legacy.clone();
    longer.push(0);
    assert_eq!(Tx::from_bytes(&longer, TxForm::Legacy), Err(WireError::Trailing));
}

#[test]
fn compact_sizes_are_shortest_form_and_counts_fit_the_input() {
    let cs = |b: &[u8]| Reader::new(b).compact_size();
    assert_eq!(cs(&[0xfc]), Ok(0xfc));
    assert_eq!(cs(&[0xfd, 0xfd, 0x00]), Ok(0xfd));
    assert_eq!(cs(&[0xfd, 0xfc, 0x00]), Err(WireError::NonCanonical));
    assert_eq!(cs(&[0xfe, 0x00, 0x00, 0x01, 0x00]), Ok(0x1_0000));
    assert_eq!(cs(&[0xfe, 0xff, 0xff, 0x00, 0x00]), Err(WireError::NonCanonical));
    assert_eq!(cs(&[0xfe, 0x00, 0x00, 0x00, 0x02]), Ok(0x0200_0000));
    assert_eq!(cs(&[0xfe, 0x01, 0x00, 0x00, 0x02]), Err(WireError::NonCanonical));
    assert_eq!(cs(&[0xff, 0, 0, 0, 0, 1, 0, 0, 0]), Err(WireError::NonCanonical));
    assert_eq!(cs(&[0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]), Err(WireError::NonCanonical));
    assert_eq!(cs(&[0xfd, 0x00]), Err(WireError::Short));
    assert_eq!(cs(&[]), Err(WireError::Short));

    // Every CompactSize in a real transaction, widened by one step, is refused.
    let legacy = Tx::read(&mut Reader::new(&bytes("header", "doge", 6_485_095)[80..]), TxForm::Dogecoin).unwrap().legacy_bytes();
    let script_len_at = 4 + 1 + 36;
    let outputs_at = script_len_at + 1 + legacy[script_len_at] as usize + 4;
    for at in [4, script_len_at, outputs_at, outputs_at + 1 + 8] {
        let mut wide = legacy[..at].to_vec();
        wide.extend_from_slice(&[0xfd, legacy[at], 0]);
        wide.extend_from_slice(&legacy[at + 1..]);
        assert_eq!(Tx::from_bytes(&wide, TxForm::Legacy), Err(WireError::NonCanonical), "offset {at}");
    }
    // A count far above what the bytes can hold is refused before any read.
    let mut huge = legacy[..4].to_vec();
    huge.extend_from_slice(&[0xfe, 0x00, 0x00, 0x00, 0x02]);
    huge.extend_from_slice(&legacy[5..]);
    assert_eq!(Tx::from_bytes(&huge, TxForm::Legacy), Err(WireError::Count));

    // VARINT (MWEB header fields): one encoding per value, no overflow.
    assert_eq!(Reader::new(&[0x80, 0xc3, 0xe8, 0x2c]).var_int(), Ok(3_224_748));
    assert_eq!(Reader::new(&[0x7f]).var_int(), Ok(127));
    assert_eq!(Reader::new(&[0x80, 0x00]).var_int(), Ok(128));
    assert_eq!(Reader::new(&[0xff; 11]).var_int(), Err(WireError::NonCanonical));
    assert_eq!(Reader::new(&[0x80]).var_int(), Err(WireError::Short));
}
