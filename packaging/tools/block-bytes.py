#!/usr/bin/env python3
"""Bytes per block of a z0 chain store (mainnet plan, phase 0 step 5).

    python3 -I packaging/tools/block-bytes.py /path/to/copy/of/blocks.z0 [--json]

Reads a COPY of a node's `blocks.z0` (never the live file of a running node) and splits its
bytes into: store framing, headers, seals (per proof family), body framing, reward outputs,
reward openings, payment statements and proofs, stake statements and proofs, and suite
sections. Formats: `z0-node/src/store.rs` (record) and `z0-ledger/src/journal.rs`
(`encode_block_body`), as of commit b2fed60. Read-only, standard library only.

The store holds every block the node accepted, side branches included, in arrival order, so
"per record" averages over all stored blocks and "per height" divides by the best height seen.
"""
import json
import struct
import sys
from collections import Counter, defaultdict

MAGIC = b"Z0-BLOCKS-v2\n\0\0\0"
HEADER_BYTES = 181
SUITES_MARKER = 0xFFFFFFFF
STAKE_SUITES_MARKER = 0xFFFFFFFE


class Body:
    def __init__(self, b, sizes, counts):
        self.b, self.at, self.s, self.c = b, 0, sizes, counts

    def take(self, n, cat):
        if self.at + n > len(self.b):
            raise ValueError("body truncated")
        out = self.b[self.at:self.at + n]
        self.at += n
        self.s[cat] += n
        return out

    def u32(self, cat):
        return struct.unpack(">I", self.take(4, cat))[0]

    def u64(self, cat):
        return struct.unpack(">Q", self.take(8, cat))[0]

    def peek_u32(self):
        if self.at + 4 > len(self.b):
            return None
        return struct.unpack(">I", self.b[self.at:self.at + 4])[0]

    def parse(self):
        self.take(64, "body: header commitment")
        n = self.u32("body: counts")
        self.c["reward outputs"] += n
        self.take(64 * n, "reward outputs (commitments)")
        n = self.u32("body: counts")
        self.c["payments"] += n
        for _ in range(n):
            self.take(self.u64("payment framing"), "payment statements")
            self.take(self.u64("payment framing"), "payment proofs")
            self.take(8, "payment framing")
        n = self.u32("body: counts")
        self.c["reward openings"] += n
        for _ in range(n):
            ln = self.u32("reward openings")
            self.take(ln, "reward openings")
        if self.at != len(self.b) and self.peek_u32() not in (SUITES_MARKER, STAKE_SUITES_MARKER):
            n = self.u32("stake framing")
            self.c["stake txs"] += n
            for _ in range(n):
                self.take(1, "stake framing")
                self.take(self.u64("stake framing"), "stake statements")
                self.take(self.u64("stake framing"), "stake proofs")
                self.take(8, "stake framing")
        # Suite sections (AG-1) and anything newer: counted, not split.
        if self.at != len(self.b):
            self.take(len(self.b) - self.at, "suite sections and newer")


def measure(path):
    data = open(path, "rb").read()
    if data[:16] != MAGIC:
        raise SystemExit(f"{path}: not a z0 block store")
    sizes = Counter({"store: file magic": 16})
    counts = Counter()
    family_seal = defaultdict(lambda: [0, 0])
    heights = []
    at = 16
    torn = 0
    while at < len(data):
        if at + 8 > len(data):
            torn = len(data) - at
            break
        (ln,) = struct.unpack(">Q", data[at:at + 8])
        end = at + 8 + ln + 64
        if end > len(data):
            torn = len(data) - at
            break
        p = data[at + 8:at + 8 + ln]
        if p[0] != 1:
            raise SystemExit(f"unknown record kind at offset {at}")
        header = p[1:1 + HEADER_BYTES]
        family = header[4]
        (height,) = struct.unpack("<Q", header[69:77])
        (seal_len,) = struct.unpack(">I", p[1 + HEADER_BYTES:5 + HEADER_BYTES])
        body = p[5 + HEADER_BYTES + seal_len:]
        sizes["store: record framing (len, kind, seal len, checksum)"] += 8 + 1 + 4 + 64
        sizes["headers"] += HEADER_BYTES
        sizes["seals"] += seal_len
        family_seal[family][0] += 1
        family_seal[family][1] += seal_len
        Body(body, sizes, counts).parse()
        heights.append(height)
        at = end
    if torn:
        sizes["torn final record"] += torn
    total = len(data)
    assert sum(sizes.values()) == total, (sum(sizes.values()), total)
    records = len(heights)
    best = max(heights) if heights else 0
    return {
        "file_bytes": total,
        "records": records,
        "best_height": best,
        "side_branch_records": records - len(set(heights)),
        "bytes_per_record": total / records if records else 0,
        "bytes_per_height": total / best if best else 0,
        "split": dict(sorted(sizes.items(), key=lambda kv: -kv[1])),
        "counts": dict(counts),
        "seals_by_family": {
            str(f): {"blocks": n, "bytes": b, "avg": b / n} for f, (n, b) in sorted(family_seal.items())
        },
    }


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    if len(args) != 1:
        raise SystemExit(__doc__)
    r = measure(args[0])
    if "--json" in sys.argv:
        print(json.dumps(r, indent=2))
        return
    print(f"{r['file_bytes']:,} bytes, {r['records']:,} records, best height {r['best_height']:,}, "
          f"{r['side_branch_records']:,} records at an already-seen height")
    print(f"{r['bytes_per_record']:,.0f} bytes per record, {r['bytes_per_height']:,.0f} bytes per height")
    for k, v in r["split"].items():
        per = v / r["records"] if r["records"] else 0
        print(f"  {k:<58} {v:>14,} B  {100 * v / r['file_bytes']:5.1f}%  {per:10,.1f} B/record")
    for f, s in r["seals_by_family"].items():
        print(f"  seal family {f}: {s['blocks']:,} blocks, avg {s['avg']:,.0f} B")
    print("  counts:", r["counts"])


if __name__ == "__main__":
    main()
