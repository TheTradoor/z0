//! BIP-39 mnemonic encoding (English wordlist) of the wallet's 256-bit recovery entropy.
//!
//! Only the word encoding of BIP-39 is used: `entropy || SHA-256(entropy)[..ENT/32 bits]`
//! split into 11-bit indices into the official English wordlist (`bip39/english.txt`, MIT,
//! vendored byte for byte). The BIP-39 PBKDF2 seed and BIP-32 derivation are not used: z0 keys
//! are derived from the entropy itself with SHAKE256 (see [`crate::recovery`]). So the 24 words
//! restore a z0 wallet only; they are not interchangeable with Bitcoin wallets, and no
//! passphrase extension exists.
//!
//! Wallets use 24 words (256 bits of entropy plus an 8-bit checksum). The codec itself accepts
//! 12, 15, 18, 21 and 24 words so that it can be checked against every official English test
//! vector.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::WalletError;

/// The official BIP-39 English wordlist (2048 words, sorted).
const WORDLIST_TEXT: &str = include_str!("../bip39/english.txt");
/// Words in a wallet recovery phrase.
pub const PHRASE_WORDS: usize = 24;
/// Entropy bytes behind a wallet recovery phrase.
pub const ENTROPY_BYTES: usize = 32;

/// The 2048 words, in index order.
pub fn wordlist() -> Vec<&'static str> {
    let w: Vec<&str> = WORDLIST_TEXT.lines().collect();
    debug_assert_eq!(w.len(), 2048);
    w
}

fn index_of(words: &[&str], word: &str) -> Option<u16> {
    words.binary_search(&word).ok().map(|i| i as u16)
}

/// Encode 16, 20, 24, 28 or 32 bytes of entropy as 12..24 words (single spaces).
pub fn entropy_to_mnemonic(entropy: &[u8]) -> Result<Zeroizing<String>, WalletError> {
    if !(16..=32).contains(&entropy.len()) || entropy.len() % 4 != 0 {
        return Err(WalletError::Format("entropy must be 16..=32 bytes, a multiple of 4".into()));
    }
    let words = wordlist();
    let checksum = Sha256::digest(entropy);
    let ent_bits = entropy.len() * 8;
    let total = ent_bits + ent_bits / 32;
    let bit = |i: usize| -> u16 {
        let byte = if i < ent_bits { entropy[i / 8] } else { checksum[(i - ent_bits) / 8] };
        u16::from((byte >> (7 - (i % 8))) & 1)
    };
    let mut out = Zeroizing::new(String::with_capacity(total / 11 * 9));
    for w in 0..total / 11 {
        let idx = (0..11).fold(0u16, |acc, k| (acc << 1) | bit(w * 11 + k));
        if w > 0 {
            out.push(' ');
        }
        out.push_str(words[idx as usize]);
    }
    Ok(out)
}

/// Decode a phrase back to its entropy, checking every word and the checksum. Whitespace
/// (spaces, tabs, line breaks) separates words; upper case is accepted.
pub fn mnemonic_to_entropy(phrase: &str) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    let words = wordlist();
    let lower = Zeroizing::new(phrase.to_lowercase());
    let given: Vec<&str> = lower.split_whitespace().collect();
    if ![12, 15, 18, 21, 24].contains(&given.len()) {
        return Err(WalletError::Format(format!("a recovery phrase has 24 words (got {})", given.len())));
    }
    let mut bits = Zeroizing::new(Vec::with_capacity(given.len() * 11));
    for (n, w) in given.iter().enumerate() {
        let idx = index_of(&words, w).ok_or_else(|| WalletError::Format(format!("word {} is not in the BIP-39 English wordlist", n + 1)))?;
        for k in (0..11).rev() {
            bits.push(((idx >> k) & 1) as u8);
        }
    }
    let ent_bits = bits.len() * 32 / 33;
    let mut entropy = Zeroizing::new(vec![0u8; ent_bits / 8]);
    for (i, b) in bits[..ent_bits].iter().enumerate() {
        entropy[i / 8] |= b << (7 - (i % 8));
    }
    let checksum = Sha256::digest(&*entropy);
    for (i, b) in bits[ent_bits..].iter().enumerate() {
        if (checksum[i / 8] >> (7 - (i % 8))) & 1 != *b {
            return Err(WalletError::Format("recovery phrase checksum does not match (a word is wrong or out of order)".into()));
        }
    }
    Ok(entropy)
}

/// Decode a wallet phrase: exactly 24 words, 32 bytes of entropy.
pub fn phrase_to_entropy(phrase: &str) -> Result<Zeroizing<[u8; ENTROPY_BYTES]>, WalletError> {
    let e = mnemonic_to_entropy(phrase)?;
    if e.len() != ENTROPY_BYTES {
        return Err(WalletError::Format(format!("a wallet recovery phrase has {PHRASE_WORDS} words")));
    }
    let mut out = Zeroizing::new([0u8; ENTROPY_BYTES]);
    out.copy_from_slice(&e);
    Ok(out)
}

/// Fresh 256-bit entropy from the operating system.
pub fn generate_entropy() -> Result<Zeroizing<[u8; ENTROPY_BYTES]>, WalletError> {
    let mut e = Zeroizing::new([0u8; ENTROPY_BYTES]);
    getrandom::fill(e.as_mut_slice()).map_err(|_| WalletError::Keys("operating system entropy unavailable".into()))?;
    Ok(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordlist_is_the_official_one() {
        let w = wordlist();
        assert_eq!(w.len(), 2048);
        assert!(w.windows(2).all(|p| p[0] < p[1]), "sorted, unique");
        assert_eq!((w[0], w[2047]), ("abandon", "zoo"));
        let digest = Sha256::digest(WORDLIST_TEXT.as_bytes());
        assert_eq!(hex::encode(digest), "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
    }

    #[test]
    fn official_vectors() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../testdata/bip39-vectors.json")).unwrap();
        let list = v["vectors"].as_array().unwrap();
        assert_eq!(list.len(), 24);
        let mut twenty_four = 0;
        for pair in list {
            let (e, m) = (hex::decode(pair[0].as_str().unwrap()).unwrap(), pair[1].as_str().unwrap());
            assert_eq!(entropy_to_mnemonic(&e).unwrap().as_str(), m);
            assert_eq!(&*mnemonic_to_entropy(m).unwrap(), &e);
            if e.len() == 32 {
                twenty_four += 1;
                assert_eq!(&phrase_to_entropy(m).unwrap()[..], &e[..]);
            }
        }
        assert_eq!(twenty_four, 8);
    }

    #[test]
    fn refusals() {
        let m = entropy_to_mnemonic(&[7u8; 32]).unwrap();
        let words: Vec<&str> = m.split(' ').collect();
        // Swapping two different words breaks the checksum (or, rarely, not: then it decodes
        // to other entropy, never to the same).
        let mut swapped = words.clone();
        swapped.swap(0, 1);
        if words[0] != words[1] {
            match mnemonic_to_entropy(&swapped.join(" ")) {
                Err(_) => {}
                Ok(e) => assert_ne!(&e[..], &[7u8; 32][..]),
            }
        }
        let mut bad = words.clone();
        bad[3] = "notaword";
        assert!(mnemonic_to_entropy(&bad.join(" ")).unwrap_err().to_string().contains("word 4"));
        assert!(mnemonic_to_entropy(&words[..23].join(" ")).is_err());
        // Last word changed to another valid word: checksum (8 bits) catches all but 1/256.
        let mut caught = 0;
        for alt in ["abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract"] {
            let mut c = words.clone();
            if c[23] == alt {
                continue;
            }
            c[23] = alt;
            caught += usize::from(mnemonic_to_entropy(&c.join(" ")).is_err());
        }
        assert!(caught >= 6);
        // Case and whitespace are tolerated.
        let upper = format!("  {}\n", m.to_uppercase().replace(' ', "\t"));
        assert_eq!(&*phrase_to_entropy(&upper).unwrap(), &[7u8; 32]);
        // A 12-word phrase is valid BIP-39 but not a wallet phrase.
        let twelve = entropy_to_mnemonic(&[1u8; 16]).unwrap();
        assert!(phrase_to_entropy(&twelve).is_err());
        assert!(entropy_to_mnemonic(&[0u8; 15]).is_err());
    }
}
