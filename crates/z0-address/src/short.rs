//! Short addresses (docs/short-addresses.md, section 2.2): the text form of a registry handle.
//!
//! ```text
//! short address = hrp "1" data checksum                 (Bech32m, BIP-350; no F4Jumble)
//! hrp           = as for long addresses ("z0", "z0t", "z0dev")
//! data          = 5-bit groups of (version || handle [|| tag]), zero padded
//! version       = 0x10  handle (32 bytes)                 62 characters on mainnet
//!                 0x11  handle + subaddress tag (4 bytes)  69 characters on mainnet
//! handle        = SHA3-256(frame("z0.registry.handle.v1") || chain_id || capability)
//! frame(x)      = 4-byte big-endian length || x
//! ```
//!
//! `capability` is the canonical `RecipientCapability::to_bytes()` for the chain, so a wallet
//! knows its short address before registering, and [`ShortAddress::matches`] lets a payer check
//! that a resolved capability is the one the handle names.
//!
//! This module is only the codec. Paying a short address needs the capability from the chain's
//! registry, so [`crate::decode`] refuses it with [`AddressError::ShortAddress`].
//!
//! Short addresses are below 90 characters, where Bech32m detects every error in up to 4
//! characters (BIP-350). The handle is a hash, so no jumbling is needed.

/// The registry handle of canonical capability bytes on a chain, and its domain string. The
/// hash is defined with the registry formats in `z0-relation`, which consensus uses.
pub use z0_relation::{registry_handle as handle, REGISTRY_HANDLE_DOMAIN as HANDLE_DOMAIN};

use crate::{bech32m_encode, decode_bech32, describe, hrp_for_chain, to_5bit, AddressError};

/// Version byte of a handle-only short address.
pub const VERSION_HANDLE: u8 = 0x10;
/// Version byte of a handle with a 4-byte subaddress tag.
pub const VERSION_TAGGED: u8 = 0x11;
/// Bytes of a registry handle.
pub const HANDLE_BYTES: usize = 32;
/// Bytes of a subaddress tag.
pub const TAG_BYTES: usize = 4;

/// A decoded short address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ShortAddress {
    pub handle: [u8; HANDLE_BYTES],
    /// The subaddress tag of a tagged short address (version `0x11`).
    pub tag: Option<[u8; TAG_BYTES]>,
}

impl ShortAddress {
    /// The short address of a capability (no tag): its handle.
    pub fn of_capability(chain_id: &[u8; 32], capability: &[u8]) -> Self {
        Self { handle: handle(chain_id, capability), tag: None }
    }

    /// The same handle with a subaddress tag.
    pub fn with_tag(self, tag: [u8; TAG_BYTES]) -> Self {
        Self { tag: Some(tag), ..self }
    }

    /// Whether `capability` is the one this address names. A resolver's answer must pass this
    /// before anything is encrypted to it.
    pub fn matches(&self, chain_id: &[u8; 32], capability: &[u8]) -> bool {
        handle(chain_id, capability) == self.handle
    }

    /// `version || handle [|| tag]`.
    pub fn payload(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(1 + HANDLE_BYTES + TAG_BYTES);
        p.push(if self.tag.is_some() { VERSION_TAGGED } else { VERSION_HANDLE });
        p.extend_from_slice(&self.handle);
        if let Some(t) = &self.tag {
            p.extend_from_slice(t);
        }
        p
    }

    /// The text form for `chain_id`'s network (lower case).
    pub fn encode(&self, chain_id: &[u8; 32]) -> String {
        self.encode_with_hrp(hrp_for_chain(chain_id))
    }

    /// The text form under an explicit prefix.
    pub fn encode_with_hrp(&self, hrp: &str) -> String {
        bech32m_encode(hrp, &to_5bit(&self.payload()))
    }

    /// Decode a short address for `chain_id`'s network: checksum, case, prefix, version and
    /// exact length. Whitespace is ignored and all-upper case accepted, as for long addresses.
    pub fn decode(text: &str, chain_id: &[u8; 32]) -> Result<Self, AddressError> {
        let (hrp, payload) = decode_bech32(text)?;
        if hrp != hrp_for_chain(chain_id) {
            return Err(AddressError::WrongNetwork { found: describe(&hrp) });
        }
        Self::from_payload(&payload).ok_or_else(|| match payload.first() {
            // Far too long for a handle: a long address (version 1).
            Some(_) if payload.len() >= 48 => AddressError::UnsupportedVersion(crate::ADDRESS_VERSION),
            _ => AddressError::Invalid,
        })
    }

    /// `version || handle [|| tag]` back into an address; `None` unless the version and the
    /// length agree exactly.
    pub fn from_payload(payload: &[u8]) -> Option<Self> {
        let (&version, rest) = payload.split_first()?;
        match (version, rest.len()) {
            (VERSION_HANDLE, HANDLE_BYTES) => Some(Self { handle: rest.try_into().ok()?, tag: None }),
            (VERSION_TAGGED, n) if n == HANDLE_BYTES + TAG_BYTES => Some(Self { handle: rest[..HANDLE_BYTES].try_into().ok()?, tag: Some(rest[HANDLE_BYTES..].try_into().ok()?) }),
            _ => None,
        }
    }
}

/// Whether Bech32m payload bytes are a short address (by version and exact length). A long
/// address can never look like one: its payload is far longer.
pub(crate) fn is_short_payload(payload: &[u8]) -> bool {
    ShortAddress::from_payload(payload).is_some()
}

/// Whether `text` is a well-formed short address of any known network (checksum included).
pub fn is_short_address(text: &str) -> bool {
    decode_bech32(text).is_ok_and(|(_, payload)| is_short_payload(&payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode, encode, CHARSET, HRP_DEV, HRP_MAINNET, HRP_TESTNET};
    use serde::Deserialize;

    fn chain(network: &str) -> [u8; 32] {
        let mut id = [0u8; 32];
        id[..network.len()].copy_from_slice(network.as_bytes());
        id
    }

    #[derive(Deserialize)]
    struct Vectors {
        handles: Vec<HandleVector>,
        addresses: Vec<AddressVector>,
        invalid: Vec<InvalidVector>,
    }
    #[derive(Deserialize)]
    struct HandleVector {
        network: String,
        capability: String,
        handle: String,
    }
    #[derive(Deserialize)]
    struct AddressVector {
        network: String,
        handle: String,
        tag: Option<String>,
        address: String,
    }
    #[derive(Deserialize)]
    struct InvalidVector {
        case: String,
        network: String,
        address: String,
        error: String,
    }

    /// Written by `testdata/short-address-vectors.py`, an independent implementation (Python's
    /// hashlib SHA3-256 and the BIP-350 reference Bech32m code), not by this crate.
    fn vectors() -> Vectors {
        serde_json::from_str(include_str!("../testdata/short-address-vectors.json")).unwrap()
    }

    #[test]
    fn vectors_from_the_independent_implementation() {
        let v = vectors();
        assert!(v.handles.len() >= 4 && v.addresses.len() >= 8 && v.invalid.len() >= 8);
        for h in &v.handles {
            let got = handle(&chain(&h.network), &hex::decode(&h.capability).unwrap());
            assert_eq!(hex::encode(got), h.handle, "{} ({} capability bytes)", h.network, h.capability.len() / 2);
        }
        for a in &v.addresses {
            let c = chain(&a.network);
            let s = ShortAddress { handle: hex::decode(&a.handle).unwrap().try_into().unwrap(), tag: a.tag.as_ref().map(|t| hex::decode(t).unwrap().try_into().unwrap()) };
            assert_eq!(s.encode(&c), a.address, "{} {:?}", a.network, a.tag);
            assert_eq!(ShortAddress::decode(&a.address, &c).unwrap(), s);
            assert!(is_short_address(&a.address));
        }
        for bad in &v.invalid {
            let e = ShortAddress::decode(&bad.address, &chain(&bad.network)).expect_err(&bad.case);
            assert_eq!(format!("{e:?}"), bad.error, "{}", bad.case);
        }
    }

    /// The handle of the capabilities in the long-address vectors: one identity, two text forms.
    #[test]
    fn long_address_vectors_have_handles() {
        let long: serde_json::Value = serde_json::from_str(include_str!("../testdata/address-vectors.json")).unwrap();
        let v = vectors();
        for a in long["addresses"].as_array().unwrap() {
            let (network, cap) = (a["network"].as_str().unwrap(), hex::decode(a["capability"].as_str().unwrap()).unwrap());
            let c = chain(network);
            let s = ShortAddress::of_capability(&c, &cap);
            // The long address still decodes to the capability the handle is the hash of.
            assert!(s.matches(&c, &decode(a["address"].as_str().unwrap(), c).unwrap()));
            let expected = v.handles.iter().find(|h| h.network == network && h.capability == a["capability"].as_str().unwrap()).expect("the python vectors cover the long-address capabilities");
            assert_eq!(hex::encode(s.handle), expected.handle);
            // Another network, another handle: the chain id is inside the hash.
            assert_ne!(handle(&chain("z0-other"), &cap), s.handle);
            let mut other = cap.clone();
            *other.last_mut().unwrap() ^= 1;
            assert!(!s.matches(&c, &other));
        }
    }

    #[test]
    fn lengths_and_forms() {
        let s = ShortAddress { handle: [0xA5; 32], tag: None };
        let t = s.with_tag([1, 2, 3, 4]);
        for (network, hrp) in [("z0", HRP_MAINNET), ("z0-test", HRP_TESTNET), ("z0-dev", HRP_DEV)] {
            let c = chain(network);
            let (a, b) = (s.encode(&c), t.encode(&c));
            // 53 and 60 data characters, the separator and 6 checksum characters.
            assert_eq!((a.len(), b.len()), (hrp.len() + 1 + 53 + 6, hrp.len() + 1 + 60 + 6), "{network}");
            assert!(a.starts_with(&format!("{hrp}1")) && a.bytes().all(|x| x.is_ascii_lowercase() || x.is_ascii_digit()));
            assert_eq!((ShortAddress::decode(&a, &c).unwrap(), ShortAddress::decode(&b, &c).unwrap()), (s, t));
            // A QR code's upper case, and an address wrapped over lines.
            assert_eq!(ShortAddress::decode(&a.to_uppercase(), &c).unwrap(), s);
            assert_eq!(ShortAddress::decode(&format!(" {}\n{} ", &b[..30], &b[30..]), &c).unwrap(), t);
            let mixed = format!("{}{}", a[..10].to_uppercase(), &a[10..]);
            assert_eq!(ShortAddress::decode(&mixed, &c).unwrap_err(), AddressError::MixedCase);
        }
        assert_eq!((s.encode(&chain("z0")).len(), t.encode(&chain("z0")).len()), (62, 69), "mainnet: 62 and 69 characters");
        // Another network's short address is refused by its prefix.
        let on_main = s.encode(&chain("z0"));
        assert!(matches!(ShortAddress::decode(&on_main, &chain("z0-test")), Err(AddressError::WrongNetwork { .. })));
        assert!(matches!(ShortAddress::decode(&s.encode(&chain("z0-dev")), &chain("z0")), Err(AddressError::WrongNetwork { .. })));
        // The tag is part of the address; the handle is not changed by it.
        assert_ne!(s.encode(&chain("z0")), t.encode(&chain("z0")));
        assert_eq!(t.handle, s.handle);
        assert_ne!(t.encode(&chain("z0")), s.with_tag([1, 2, 3, 5]).encode(&chain("z0")));
    }

    #[test]
    fn version_and_length_must_agree() {
        let c = chain("z0");
        let enc = |payload: &[u8]| bech32m_encode(HRP_MAINNET, &to_5bit(payload));
        let mut p = vec![VERSION_HANDLE];
        p.extend([7u8; 32]);
        assert!(ShortAddress::decode(&enc(&p), &c).is_ok());
        // A handle version with a tag's length, a tag version without the tag, short and long
        // by a byte, and versions that do not exist.
        for (version, len) in [(VERSION_HANDLE, 36), (VERSION_TAGGED, 32), (VERSION_HANDLE, 31), (VERSION_HANDLE, 33), (VERSION_TAGGED, 35), (VERSION_TAGGED, 37), (0x12, 32), (0x00, 32), (0x01, 32)] {
            let mut p = vec![version];
            p.extend(vec![7u8; len]);
            let a = enc(&p);
            assert_eq!(ShortAddress::decode(&a, &c).unwrap_err(), AddressError::Invalid, "version {version:#x} with {len} bytes");
            assert!(!is_short_address(&a));
        }
        // Non-zero padding bits (the last data character carries one padding bit for 33 bytes).
        let good = ShortAddress { handle: [7; 32], tag: None }.encode(&c);
        let mut values = to_5bit(&ShortAddress { handle: [7; 32], tag: None }.payload());
        *values.last_mut().unwrap() |= 1;
        let padded = bech32m_encode(HRP_MAINNET, &values);
        assert_ne!(padded, good);
        assert_eq!(ShortAddress::decode(&padded, &c).unwrap_err(), AddressError::Invalid);
        assert_eq!(ShortAddress::decode("", &c).unwrap_err(), AddressError::Empty);
        assert_eq!(ShortAddress::decode("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", &c).unwrap_err(), AddressError::WrongPrefix);
    }

    #[test]
    fn long_and_short_forms_do_not_mix() {
        let c = chain("z0-dev");
        let cap = z0_relation::WalletKeys::generate().unwrap().recipient_capability(c).unwrap().to_bytes();
        let long = encode(&cap, c).unwrap();
        let short = ShortAddress::of_capability(&c, &cap);
        let text = short.encode(&c);
        assert!(short.matches(&c, &cap));
        // The long decoder does not hand back anything for a short address: it says what it is.
        assert_eq!(decode(&text, c).unwrap_err(), AddressError::ShortAddress);
        assert_eq!(decode(&short.with_tag([9, 9, 9, 9]).encode(&c), c).unwrap_err(), AddressError::ShortAddress);
        assert!(AddressError::ShortAddress.to_string().contains("short address"));
        // And the short decoder refuses a long address.
        assert_eq!(ShortAddress::decode(&long, &c).unwrap_err(), AddressError::UnsupportedVersion(crate::ADDRESS_VERSION));
        assert!(is_short_address(&text) && !is_short_address(&long) && !is_short_address("z0dev1nope"));
        assert!(crate::looks_like_address(&text));
    }

    fn flip(c: u8, by: u8) -> u8 {
        let v = CHARSET.iter().position(|x| *x == c).unwrap() as u8;
        CHARSET[((v ^ by) & 31) as usize]
    }

    /// BIP-350 below 90 characters: every error in up to 4 characters is detected. All single
    /// and double substitutions are tried, and a large deterministic sample of triple and
    /// quadruple ones, on the 62- and the 69-character form.
    #[test]
    fn errors_in_up_to_four_characters_are_caught() {
        let c = chain("z0");
        let base = ShortAddress { handle: handle(&c, b"any capability"), tag: None };
        for s in [base, base.with_tag([0xde, 0xad, 0xbe, 0xef])] {
            let a = s.encode(&c);
            let start = a.rfind('1').unwrap() + 1;
            let n = a.len();
            let refused = |b: &[u8]| ShortAddress::decode(std::str::from_utf8(b).unwrap(), &c) == Err(AddressError::BadChecksum);
            let mut b = a.clone().into_bytes();
            for i in start..n {
                for x in 1..32u8 {
                    b[i] = flip(a.as_bytes()[i], x);
                    assert!(refused(&b), "one error at {i}");
                    for j in i + 1..n {
                        for y in 1..32u8 {
                            b[j] = flip(a.as_bytes()[j], y);
                            assert!(refused(&b), "two errors at {i}, {j}");
                        }
                        b[j] = a.as_bytes()[j];
                    }
                }
                b[i] = a.as_bytes()[i];
            }
            let mut seed = 0x2545_f491_4f6c_dd1du64;
            let mut next = |m: usize| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                (seed % m as u64) as usize
            };
            for errors in [3usize, 4] {
                for _ in 0..200_000 {
                    let mut b = a.clone().into_bytes();
                    let mut at = Vec::new();
                    while at.len() < errors {
                        let i = start + next(n - start);
                        if !at.contains(&i) {
                            at.push(i);
                            b[i] = flip(b[i], 1 + next(31) as u8);
                        }
                    }
                    assert!(refused(&b), "{errors} errors at {at:?}");
                }
            }
            // A dropped, added or swapped character.
            assert!(ShortAddress::decode(&format!("{}{}", &a[..20], &a[21..]), &c).is_err());
            assert!(ShortAddress::decode(&format!("{}q{}", &a[..20], &a[20..]), &c).is_err());
            let mut sw = a.clone().into_bytes();
            let j = (start..n - 1).find(|&j| sw[j] != sw[j + 1]).unwrap();
            sw.swap(j, j + 1);
            assert!(ShortAddress::decode(std::str::from_utf8(&sw).unwrap(), &c).is_err());
        }
    }
}
