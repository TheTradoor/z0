//! Litecoin mainnet headers through the relay store: real MWEB-era blocks around the retarget
//! at 3,223,584 (2016 x 1599), judged with the registry's Litecoin rule (2016 blocks, 3.5 days,
//! powLimit 0x1e0fffff, full-period look-back, 1-bit shift). Header fields from the
//! litecoinspace.org block API, 2026-12-07; each header is rebuilt and must hash to its id.

use z0_mining::auxpow::PowHash;
use z0_mining::header::sha256d;
use z0_mining::parents::ProofFamily;
use z0_mining::registry::*;
use z0_mining::relay::{compact_to_target, RelayError, RelayStore};
use z0_mining::U320;

const LTC_ID: u8 = 4;

// height id version time bits nonce merkle_root prev (hashes in display order)
const BLOCKS: &str = "
3221567 8e9f4fa9426cbc8dfeb84546313c170c98a767556b7ae43b87566e3d379f24ad 536870932 1795970113 422606424 966361183 55e418fcb3724d0313e6870bab985c5ddfe04d0b5f41ee8f24642434fb676c04 be7ffe13dc37f5cebabb5baeb192546e46649794da818e8db00777efc0215fa8
3223573 203919190db4616673c7c2fa32bf21fb20127f14cb2ec4f61610f85d45aaee3a 536870932 1796283544 422565652 1537168997 032573f1dbcb0fad48df9b5006043c7655f0a426063f89e4415cb597e1d9e836 4429c5834253f13e54f15d9021b1954bbac4be5216fa6201d16e80ebe0505667
3223574 ffd5215312dc63d3e5f336469227da179b5e43079d2bd463383130557adf0820 536870912 1796283628 422565652 2470424799 a2dc10b6f4841ce4985c77aee893d9eb77c543d9b3d939788511394e60895e8b 203919190db4616673c7c2fa32bf21fb20127f14cb2ec4f61610f85d45aaee3a
3223575 3decf7de3411ee02677fcf5aa54a525c1e78ac9d0701b429918b048ffcf810c2 536870912 1796283641 422565652 191807687 9e83e5f5b85566a17c5fad1073aceef3a7a7f51685f3770875bb0800bf5d8100 ffd5215312dc63d3e5f336469227da179b5e43079d2bd463383130557adf0820
3223576 5788b00139d974d19cce1838392cd49b084b5451afa4d1cfe6a9b81eb4eabed1 536870912 1796283905 422565652 2400469116 34277e734252aa862874c787b5a6c255ee8d7344ae0ba21b2a3ff2be0b18b3b5 3decf7de3411ee02677fcf5aa54a525c1e78ac9d0701b429918b048ffcf810c2
3223577 be3c5f7e60a93885f71f14d8a5da3c1f29eaee57f4f8dfd04f888b8305b1694f 536870912 1796284056 422565652 1116715 94ea2bd85cc0028747548dd2a4863d2d670bd5cc55b8916e1f5c5e53a112c625 5788b00139d974d19cce1838392cd49b084b5451afa4d1cfe6a9b81eb4eabed1
3223578 7b9e43193f92cb901f9292a5297039eab5d64e1ff3105158ae5c76d827d52b0b 536870932 1796284169 422565652 308519516 c04e5993c879c4047d1865aefb144b5e0b47d47bd1a58f202e5c584d1ed51c6a be3c5f7e60a93885f71f14d8a5da3c1f29eaee57f4f8dfd04f888b8305b1694f
3223579 045bf75265c2306c609e193ac7c0191176c5da8c7ae79175071f1d73757ac78e 536870912 1796284193 422565652 1589114234 c3742c3ef46df23dca706d5b1153e64105586004f10534dc975ba73a4315f548 7b9e43193f92cb901f9292a5297039eab5d64e1ff3105158ae5c76d827d52b0b
3223580 b447180935fca3c655f8570562514e0056320aad22f27273c6025bc4bff6b486 536870912 1796284628 422565652 3847273073 00e0b96da7dcd4875fc75d276594e911450905596066d22409a72be2085d168d 045bf75265c2306c609e193ac7c0191176c5da8c7ae79175071f1d73757ac78e
3223581 eb420fa4a56aee95beafe121dff97f748f434295d2efa84b8295f086370cd4a6 536870932 1796284695 422565652 88227927 9c0d8be844811f8f8e16f190168e2abe05d8dfff403c6fba91c7a5b3be45d57e b447180935fca3c655f8570562514e0056320aad22f27273c6025bc4bff6b486
3223582 bef3929ccc946674d80c84786add2dc085368fbc7b4883b62115e52ab8b338c8 536870912 1796284861 422565652 523111947 1be256fc6b666b0cfe54c512148a6b8cd4c2c95652ccc0604541a2256f3227cd eb420fa4a56aee95beafe121dff97f748f434295d2efa84b8295f086370cd4a6
3223583 3b12961343bdcad5090aa6272befec2fdb00e28352ceaf3e264448646eaaf247 536870932 1796285879 422565652 1237816476 6d6929698627dec54ee8dfdd31e03bb44cf670cbfe07b0471866be55028e8f9c bef3929ccc946674d80c84786add2dc085368fbc7b4883b62115e52ab8b338c8
3223584 6881f64f27c8d8e3c85e4da39eefd43def343cd7227fe7608f1471601fa20f14 536870912 1796286013 422704229 1352364060 6c8d5318c4c52cf1db30315966550b3a676eec62c3df47d47186c73ebca18069 3b12961343bdcad5090aa6272befec2fdb00e28352ceaf3e264448646eaaf247
3223585 af2d015878ed5ce20e9f657288c1969a997cc3af64d5c0ad72fb70b01dca9f95 536870912 1796286175 422704229 3446027409 ca7c3c5f093b12c72d675e7ef45d356e81d3b183c36764715702900115007c38 6881f64f27c8d8e3c85e4da39eefd43def343cd7227fe7608f1471601fa20f14
3223586 61143448122d94e12c66b7352bbd00ed209fc81a93074ca63194e84bf927e60f 536870912 1796286199 422704229 3547418404 850614fd53737933b936574ffb42ebdcbc53a4fa76e0004e70ed9f73f6f01eeb af2d015878ed5ce20e9f657288c1969a997cc3af64d5c0ad72fb70b01dca9f95
3223587 8808054df335057a1bc0404b623eb11d0178893d2054ba0de95598b52b6366be 536870932 1796286251 422704229 2051680881 8e92850a31fda9484819f08f1dd7312bf0ca2dc3cbe5e5a55d5c358e429ee9a3 61143448122d94e12c66b7352bbd00ed209fc81a93074ca63194e84bf927e60f
";

// The first three retargets of Litecoin mainnet (same columns, litecoinspace.org, 2026-12-07):
// 2016 looks back 2015 blocks to genesis, 4032 and 6048 a full 2016; 4032 takes the 1-bit
// shift, 6048 rounds into 0x1e00ffff.
const EARLY: &str = "
0 12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2 1 1317972665 504365040 2084524493 97ddfbbae6be97fd6cdf3e7ca13232a3afff2353e29badfab7f73011edd4ced9 0000000000000000000000000000000000000000000000000000000000000000
2015 6a54f87c0cf51d775c379aca1ac638410307fee52d953782537d6e64004768ee 1 1318480354 504365040 193 511acca13d4f0061c8e67cfc018408a5e7eb6a84ee766439dbc4d94541ecac29 24d0696a995ab2da8f05a20fa5ac7cc93f3f26626945ff7f6808f143f5eabcfa
2016 01240cad9f05740ee9e6aca62329d2f72fee0d0b260ca458e7dff018214d726b 1 1318480356 504365055 103 97292f729e799548bc1bbc9209c094857eea2d53d3043ca2859cab7608e76a01 6a54f87c0cf51d775c379aca1ac638410307fee52d953782537d6e64004768ee
4031 2a0e9522e06dd8385ad1904872319c041d9942932664846eac5fde8e1bbd4a8a 1 1318485419 504365055 183 79c4b2e945e008e122950510c1c4b634bb110038df3fb14caad261020069cb71 0bb53727fafdd098cbbb67b37ad59a45d4fc301e3eaccbb8962a964c0c8849bf
4032 9ce90e427198fc0ef05e5905ce3503725b80e26afd35a987965fd7e3d9cf0846 1 1318485420 503578623 2025 5f019968d990b26c2faf9fabb640130a05a86917055cb768dbfbab59058e835a 2a0e9522e06dd8385ad1904872319c041d9942932664846eac5fde8e1bbd4a8a
6047 22705f31f63836ee3e989e0f5cf24d56080fb97d287b94156426e2b3b6043487 1 1318492589 503578623 3899703718 fa8ccdc72cf0f8eb85820f54d91310f47b41d206d5936a9affb80e068a8cb58e 9c6ae74fe99a1394dad22316b1508a900623d17b4f26ff26bf9d59eadfc674b4
6048 3dd6e620060cf9c21aa4702413147329da0d1d6479dcca71076f5ba8d5fe00be 1 1318492594 503382015 900 32f3a0de283983acc98a1bbd6665ebcfe3ddc31f2c57c9f2a1f2df33fe0197ee 22705f31f63836ee3e989e0f5cf24d56080fb97d287b94156426e2b3b6043487
";

struct Block {
    height: u64,
    hash: [u8; 32],
    header: [u8; 80],
}

fn internal(display: &str) -> [u8; 32] {
    let mut h: [u8; 32] = hex::decode(display).unwrap().try_into().unwrap();
    h.reverse();
    h
}

fn blocks() -> Vec<Block> {
    table(BLOCKS)
}

fn table(rows: &str) -> Vec<Block> {
    rows.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let n = |i: usize| f[i].parse::<u32>().unwrap();
            let mut header = [0u8; 80];
            header[0..4].copy_from_slice(&n(2).to_le_bytes());
            header[4..36].copy_from_slice(&internal(f[7]));
            header[36..68].copy_from_slice(&internal(f[6]));
            header[68..72].copy_from_slice(&n(3).to_le_bytes());
            header[72..76].copy_from_slice(&n(4).to_le_bytes());
            header[76..80].copy_from_slice(&n(5).to_le_bytes());
            Block { height: f[0].parse().unwrap(), hash: internal(f[1]), header }
        })
        .collect()
}

fn block(height: u64) -> Block {
    blocks().into_iter().find(|b| b.height == height).unwrap()
}

fn field(h: &[u8; 80], at: usize) -> u32 {
    u32::from_le_bytes(h[at..at + 4].try_into().unwrap())
}

fn ancestor(b: &Block) -> AncestorInfo {
    AncestorInfo { height: b.height, time: field(&b.header, 68) as u64, bits: field(&b.header, 72), version: field(&b.header, 0) }
}

/// The registry's Litecoin entry (z0-node `approved_registry`), checkpoint at `height` with the
/// ten blocks below it and the start of the retarget period.
fn litecoin_from(height: u64) -> AnchorChain {
    litecoin_at(&blocks(), height)
}

fn litecoin_at(rows: &[Block], height: u64) -> AnchorChain {
    let cp = rows.iter().find(|b| b.height == height).unwrap();
    let history = rows.iter().filter(|b| b.height < height).map(ancestor).collect();
    let a = ancestor(cp);
    AnchorChain {
        id: LTC_ID,
        name: "Litecoin".into(),
        ticker: "LTC".into(),
        families: vec![ProofFamily::ScryptAuxPow],
        positions: Positions { parent: true, cochild: None },
        activation: 0,
        deactivation: None,
        format: HeaderFormat::Bitcoin80(PowHash::Scrypt),
        difficulty: DifficultyRule::Retarget { interval: 2016, timespan: 302_400, pow_limit: 0x1e0f_ffff, litecoin: true },
        checkpoint: RelayCheckpoint { hash: cp.hash, height, time: a.time, bits: a.bits, version: a.version, next_difficulty: None, cumulative_work: U320::from_u64(1), history },
        freshness_n: 3,
        max_tip_age: 7200,
        floor_target: compact_to_target(0x1e0f_ffff).unwrap(),
        max_headers_per_block: 32,
        treasury: AnchorTreasury { script: vec![0x51], share_ppm: 1_000_000, reduced: None, subsidy: Some(Subsidy { initial: 5_000_000_000, halving_interval: 840_000, tail: 0 }) },
        bip34: true,
    }
}

fn store(c: &AnchorChain) -> RelayStore {
    let p = AnchorParams { chains: vec![c.clone()], required_from: u64::MAX, dev_qpow_unanchored: false };
    p.validate(0x7A30).unwrap();
    RelayStore::new(&p)
}

#[test]
fn rebuilt_headers_hash_to_their_ids_and_meet_their_bits() {
    let all = blocks();
    assert_eq!(all.len(), 16);
    for b in &all {
        assert_eq!(sha256d(&b.header), b.hash, "{}", b.height);
        let work = U320::from_le_bytes(&PowHash::Scrypt.hash(&b.header));
        assert!(work <= compact_to_target(field(&b.header, 72)).unwrap(), "{}", b.height);
    }
    for w in all.windows(2).filter(|w| w[1].height == w[0].height + 1) {
        assert_eq!(w[1].header[4..36], w[0].hash);
    }
}

#[test]
fn real_headers_relay_across_a_retarget() {
    let c = litecoin_from(3_223_582);
    let mut s = store(&c);
    for h in 3_223_583..=3_223_587 {
        let b = block(h);
        let got = s.prevalidate(&c, &b.header).unwrap_or_else(|e| panic!("{h}: {e:?}"));
        assert_eq!(got.hash, b.hash);
        assert_eq!(s.get(LTC_ID, &b.hash).unwrap().height, h);
    }
    // The retarget at 3,223,584 is exact (full-period look-back to 3,221,567).
    let prev = block(3_223_583).hash;
    assert_eq!(s.required_bits(&c, &prev, 0x2000_0000, None), Ok(field(&block(3_223_584).header, 72)));
    // Inside the period the bits carry over.
    assert_eq!(s.required_bits(&c, &block(3_223_585).hash, 0x2000_0000, None), Ok(field(&block(3_223_584).header, 72)));
}

#[test]
fn a_retarget_header_with_the_old_bits_or_without_its_period_start_is_refused() {
    let c = litecoin_from(3_223_582);
    let mut s = store(&c);
    s.prevalidate(&c, &block(3_223_583).header).unwrap();
    let mut stale = block(3_223_584).header;
    stale[72..76].copy_from_slice(&field(&block(3_223_583).header, 72).to_le_bytes());
    assert!(s.prevalidate(&c, &stale).is_err());
    // Without the period start in the checkpoint history the rule cannot be computed.
    let mut thin = litecoin_from(3_223_582);
    thin.checkpoint.history.retain(|a| a.height != 3_221_567);
    let mut s = store(&thin);
    s.prevalidate(&thin, &block(3_223_583).header).unwrap();
    assert!(matches!(s.prevalidate(&thin, &block(3_223_584).header), Err(RelayError::MissingAncestor(_))));
}

#[test]
fn the_first_three_mainnet_retargets() {
    let early = table(EARLY);
    for b in &early {
        assert_eq!(sha256d(&b.header), b.hash, "{}", b.height);
    }
    let bits = |h: u64| field(&early.iter().find(|b| b.height == h).unwrap().header, 72);
    for next in [2016, 4032, 6048] {
        let c = litecoin_at(&early, next - 1);
        let s = store(&c);
        assert_eq!(s.required_bits(&c, &c.checkpoint.hash, 1, None), Ok(bits(next)), "{next}");
    }
    assert_eq!((bits(2016), bits(4032), bits(6048)), (0x1e0f_ffff, 0x1e03_ffff, 0x1e00_ffff));
    // Bitcoin's look-back would need the block after the period start.
    let thin: Vec<Block> = early.into_iter().filter(|b| b.height != 2016).collect();
    let mut btc = litecoin_at(&thin, 4031);
    btc.difficulty = DifficultyRule::Retarget { interval: 2016, timespan: 302_400, pow_limit: 0x1e0f_ffff, litecoin: false };
    assert_eq!(store(&btc).required_bits(&btc, &btc.checkpoint.hash, 1, None), Err(RelayError::MissingAncestor(2016)));
}
