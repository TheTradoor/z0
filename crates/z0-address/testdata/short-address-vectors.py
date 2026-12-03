#!/usr/bin/env python3
"""Short-address test vectors (docs/short-addresses.md 2.2), written without the Rust crate.

    python3 short-address-vectors.py > short-address-vectors.json

SHA3-256 is hashlib's. The Bech32m functions are the BIP-350 reference implementation
(sipa/bech32, ref/python/segwit_addr.py, MIT licence), reduced to what is needed here. The
capabilities are the ones of address-vectors.json, so one identity has both text forms.
`error` is the Rust Debug form of z0_address::AddressError that the decoder must return.
"""
import hashlib
import json
import os

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3
HRP = {"z0": "z0", "z0-test": "z0t", "z0-dev": "z0dev"}
KIND = {"z0": "mainnet", "z0t": "test-network", "z0dev": "development-network"}


def bech32_polymod(values):
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def bech32_create_checksum(hrp, data):
    values = bech32_hrp_expand(hrp) + data
    polymod = bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ BECH32M_CONST
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def bech32_encode(hrp, data):
    combined = data + bech32_create_checksum(hrp, data)
    return hrp + "1" + "".join([CHARSET[d] for d in combined])


def convertbits(data, frombits, tobits):
    acc, bits, ret = 0, 0, []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def chain_id(network):
    return network.encode() + bytes(32 - len(network))


def handle(network, capability):
    domain = b"z0.registry.handle.v1"
    return hashlib.sha3_256(len(domain).to_bytes(4, "big") + domain + chain_id(network) + capability).digest()


def encode_payload(network, payload):
    return bech32_encode(HRP[network], convertbits(payload, 8, 5))


def short(network, h, tag=None):
    return encode_payload(network, (b"\x11" + h + tag) if tag else (b"\x10" + h))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    long_vectors = json.load(open(os.path.join(here, "address-vectors.json")))
    handles, addresses = [], []
    for a in long_vectors["addresses"]:
        cap = bytes.fromhex(a["capability"])
        h = handle(a["network"], cap)
        handles.append({"network": a["network"], "capability": a["capability"], "handle": h.hex()})
        addresses.append({"network": a["network"], "handle": h.hex(), "tag": None, "address": short(a["network"], h)})
        for tag in (bytes(4), bytes.fromhex("00000001"), bytes.fromhex("deadbeef"), b"\xff" * 4):
            addresses.append({"network": a["network"], "handle": h.hex(), "tag": tag.hex(), "address": short(a["network"], h, tag)})
    # Not capabilities: the hash is defined on bytes.
    for network, cap in (("z0", b""), ("z0", b"\x00"), ("z0-test", bytes(range(256)))):
        handles.append({"network": network, "capability": cap.hex(), "handle": handle(network, cap).hex()})
    for h in (bytes(32), b"\xff" * 32, bytes(range(32))):
        addresses.append({"network": "z0", "handle": h.hex(), "tag": None, "address": short("z0", h)})
        addresses.append({"network": "z0", "handle": h.hex(), "tag": "01020304", "address": short("z0", h, bytes.fromhex("01020304"))})

    h = bytes(range(32))
    good = short("z0", h)
    tagged = short("z0", h, bytes.fromhex("01020304"))
    assert (len(good), len(tagged)) == (62, 69)
    changed = good[:20] + ("p" if good[20] == "q" else "q") + good[21:]
    outside = good[:30] + "b" + good[31:]
    padded_values = convertbits(b"\x10" + h, 8, 5)
    padded_values[-1] |= 1
    wrong_network = lambda hrp: f'WrongNetwork {{ found: "a {KIND[hrp]} address, {hrp}1\u2026" }}'
    invalid = [
        ("one character changed", "z0", changed, "BadChecksum"),
        ("last character missing", "z0", good[:-1], "BadChecksum"),
        ("mixed case", "z0", "Z" + good[1:], "MixedCase"),
        ("character outside the Bech32 set", "z0", outside, "InvalidCharacter { position: 30 }"),
        ("mainnet address on a test wallet", "z0-test", good, wrong_network("z0")),
        ("dev address on a mainnet wallet", "z0", short("z0-dev", h), wrong_network("z0dev")),
        ("handle version with a tag's length", "z0", encode_payload("z0", b"\x10" + h + bytes(4)), "Invalid"),
        ("tagged version without the tag", "z0", encode_payload("z0", b"\x11" + h), "Invalid"),
        ("a version that does not exist", "z0", encode_payload("z0", b"\x12" + h), "Invalid"),
        ("a handle one byte short", "z0", encode_payload("z0", b"\x10" + h[:31]), "Invalid"),
        ("non-zero padding bit", "z0", bech32_encode("z0", padded_values), "Invalid"),
        ("not a z0 address", "z0", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "WrongPrefix"),
        ("empty", "z0", "", "Empty"),
    ]
    out = {
        "description": "z0 short-address test vectors (docs/short-addresses.md 2.2). handle = SHA3-256(be32(21) || 'z0.registry.handle.v1' || chain_id (network name, zero padded to 32 bytes) || capability). address = Bech32m(hrp, 5-bit groups of 0x10 || handle, or 0x11 || handle || tag). Written by short-address-vectors.py (Python hashlib and the BIP-350 reference code), independently of the Rust crate; `error` is the Rust Debug form of AddressError.",
        "handles": handles,
        "addresses": addresses,
        "invalid": [{"case": c, "network": n, "address": a, "error": e} for c, n, a, e in invalid],
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
