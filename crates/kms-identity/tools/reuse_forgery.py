#!/usr/bin/env python3
"""How costly is a forgery when one LMS leaf (LMOTS_SHA256_N32_W4) has signed
two different messages?

An observer holding both signatures knows every hash chain from position
min(a_i, b_i) onwards, so it can sign any digest whose 67 digits (64 from
the message hash, 3 from its checksum) are all >= those minima. It grinds the
randomizer C (and its own message) until one does. This computes, exactly,
the chance that one try succeeds for a given pair, by a DP over the checksum,
and reports the work (log2 of tries) across many random pairs.

    python3 tools/reuse_forgery.py [pairs]
"""
import hashlib
import math
import sys

MASK, N_MSG, LS = 15, 64, 4


def digits(h):
    d = []
    for byte in h:
        d += [byte >> 4, byte & 15]
    ck = (sum(MASK - x for x in d) << LS) & 0xFFFF
    return d + [(ck >> 12) & 15, (ck >> 8) & 15, (ck >> 4) & 15]


def success(m):
    dist = {0: 1.0}
    for i in range(N_MSG):
        nd = {}
        for s, p in dist.items():
            for c in range(m[i], 16):
                nd[s + (15 - c)] = nd.get(s + (15 - c), 0) + p / 16
        dist = nd
    total = 0.0
    for s, p in dist.items():
        ck = (s << LS) & 0xFFFF
        cd = [(ck >> 12) & 15, (ck >> 8) & 15, (ck >> 4) & 15]
        if all(cd[j] >= m[N_MSG + j] for j in range(3)):
            total += p
    return total


def main():
    pairs = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    work = []
    for t in range(pairs):
        a = digits(hashlib.sha256(b"a%d" % t).digest())
        b = digits(hashlib.sha256(b"b%d" % t).digest())
        p = success([min(x, y) for x, y in zip(a, b)])
        work.append(-math.log2(p) if p > 0 else float("inf"))
    for th in (32, 40, 48, 56):
        share = 100 * sum(w < th for w in work) / pairs
        print(f"reuses forgeable with < 2^{th} tries: {share:.1f}%")


if __name__ == "__main__":
    main()
