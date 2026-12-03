#!/usr/bin/env python3
"""Independent derivation of the burn capability (z0-relation src/registry.rs, docs/issuance.md
"Burns"). Standard library only. Writes burn-capability-vectors.csv next to this file.

    block(chain, label, i) = SHA3-512(frame(domain) || frame(chain) || frame(label) || frame(be32(i)))
    frame(x)               = 4-byte big-endian length || x
    domain                 = "z0.burn.capability.v1"
"""
import hashlib
import os

DOMAIN = b"z0.burn.capability.v1"
Q = 3329


def frame(x: bytes) -> bytes:
    return len(x).to_bytes(4, "big") + x


def block(chain: bytes, label: bytes, i: int) -> bytes:
    return hashlib.sha3_512(frame(DOMAIN) + frame(chain) + frame(label) + frame(i.to_bytes(4, "big"))).digest()


def kem_key(chain: bytes) -> bytes:
    stream = b""
    counter = 0
    coefficients = []
    position = 0
    while len(coefficients) < 1024:
        if len(stream) - position < 3:
            stream = stream[position:] + block(chain, b"kem", counter)
            position = 0
            counter += 1
        b0, b1, b2 = stream[position], stream[position + 1], stream[position + 2]
        position += 3
        for value in (b0 | (b1 & 15) << 8, b1 >> 4 | b2 << 4):
            if value < Q and len(coefficients) < 1024:
                coefficients.append(value)
    out = bytearray()
    for a, b in zip(coefficients[0::2], coefficients[1::2]):
        out += bytes([a & 255, (a >> 8) | ((b & 15) << 4), b >> 4])
    assert len(out) == 1536
    return bytes(out) + block(chain, b"rho", 0)[:32]


def capability(chain: bytes) -> bytes:
    return (
        frame(b"z0.relation.recipient-capability.v3")
        + frame((3).to_bytes(2, "big"))
        + frame(chain)
        + frame(block(chain, b"owner", 0))
        + frame(block(chain, b"nullifier", 0))
        + frame(kem_key(chain))
    )


def main() -> None:
    vectors = []
    for name, chain in [("zero", bytes(32)), ("count", bytes(range(32))), ("ff", b"\xff" * 32)]:
        cap = capability(chain)
        # Every coefficient is below q: the ML-KEM modulus check of FIPS 203 passes.
        key = cap[-1568:]
        for i in range(0, 1536, 3):
            a = key[i] | (key[i + 1] & 15) << 8
            b = key[i + 1] >> 4 | key[i + 2] << 4
            assert a < Q and b < Q
        vectors.append({"name": name, "chain_id": chain.hex(), "capability": cap.hex(), "capability_sha3_256": hashlib.sha3_256(cap).hexdigest()})
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "burn-capability-vectors.csv")
    with open(path, "w") as f:
        f.write("name,chain_id,capability\n")
        for v in vectors:
            f.write("%s,%s,%s\n" % (v["name"], v["chain_id"], v["capability"]))


if __name__ == "__main__":
    main()
