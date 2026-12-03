#!/usr/bin/env python3
"""Keccak-f permutation count of a 1->2 payment, from the byte lengths in z0-relation /
z0-crypto (hash_fields framing: u32 length || bytes for the domain and each field).
SHAKE128 sampling counts are expected values (rejection sampling).

NOT UPDATED: the byte lengths below are those before the domain strings were renamed on
2026-11-30 (every domain is now 8 or more bytes shorter, the note opening is 410 bytes and the
origin record 207). Recompute them from z0-relation / z0-crypto before using the counts."""


def hf(dom, fields):
    return 4 + dom + sum(4 + f for f in fields)


def p(length, rate=72):  # absorb permutations incl. padding
    return length // rate + 1


ENVELOPE = 8 + 2 + 4 + 1568 + 4 + 12 + 4 + 418 + 16
S = (4 + 40) + (4 + 2) + (4 + 32) + (4 + 4) + (4 + 32) + (4 + 64) + (4 + 4) + (4 + 64) + (4 + 4) \
    + 2 * ((4 + 64) + (4 + ENVELOPE)) + (4 + 8)

public = {"auth message": p(hf(44, [S])), "auth ctx tag": p(hf(43, [64])),
          "transport public output digest": p(hf(48, [S]))}
inp = {"nf secret binding": p(hf(48, [32, 32])), "note commitment": p(hf(38, [418])),
       "nullifier": p(hf(36, [32, 32, 64])), "membership leaf": p(hf(34, [32, 64])),
       "membership 32 parents": 32 * p(hf(34, [32, 64, 64])), "key binding": p(2592),
       "origin record": p(215), "origin 32 parents": 32 * p(hf(34, [2, 32, 2, 64, 64]))}
# authorization_bytes = frame(domain 34) frame(2) frame(ctx 80) frame(64) = 196; M' = 0||41||ctx||msg
mldsa = {"tr": p(2592, 136), "mu": p(64 + 2 + 41 + 196, 136), "ExpandA 56 x 5": 56 * 5,
         "SampleInBall": 1, "c~ check": p(64 + 1024, 136)}
aad = (4 + 39) + (4 + 2) + (4 + 80) + (4 + 64) + (4 + 1568) + (4 + 12)
out = {"note commitment": p(hf(38, [418])), "recipient key binding": p(hf(45, [32, 1568])),
       "enc context": p(hf(48, [32, 4, 32, 4, 64])), "H(ek)": p(1568, 136), "G": p(64),
       "SampleNTT 16 x ~3.1": 50, "CBD PRF 9": 9, "aad recipient binding": p(38 + 1572),
       "KDF": p((4 + 43) + (4 + 32) + (4 + aad))}

print("statement bytes", S)
for name, d in [("public-only", public), ("input", inp), ("ml-dsa-87", mldsa), ("per output", out)]:
    print(f"{name:12} {sum(d.values()):4}  {d}")
total = sum(inp.values()) + sum(mldsa.values()) + 2 * sum(out.values())
print("in-circuit total 1->2:", total, " with public-only hashes:", total + sum(public.values()))
