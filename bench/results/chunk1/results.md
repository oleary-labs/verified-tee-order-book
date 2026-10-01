# Chunk 1 results: types and canonical encoding

Oct 1, 2026. Recorded with the commit that adds this file.

**Machine:** Apple M4 (Mac16,10), macOS 26.5.2, Rust 1.97.1, release profile, unless noted. x86 numbers come from the GitHub Actions `ubuntu-latest` runner.

## Gates

| Gate | Result | Evidence |
| --- | --- | --- |
| Golden vectors for every type, under both protocol hashes | **Pass** | `types/tests/golden.rs`, with `golden/sha256.txt` and `golden/blake3.txt` |
| Round trip: `decode(encode(x)) == x`, and accepted bytes re-encode identically | **Pass** | `types/tests/roundtrip.rs`: 12,000 random values plus 600 batches and blocks, each with 4 mutated encodings |
| Wire sizes match the design | **Pass** | `types/tests/sizes.rs`: 151 B per-order HPKE tx, 113 B channel tx, 226 B account op envelope, 100 B padded `SignedOrder`, 142 B batch header |
| Decoder fuzzing | Target added (`types_decode`), runs 2 minutes per CI push | The definition of done's 1 CPU-hour is still outstanding, as for chunk 0 |
| Adapter output is deterministic | **Pass** | `adapter/tests/adapter.rs`: pinned SHA-256 digest of the adapted adversarial workload |

## Measurements

### Encode and decode (borsh)

| Type | Encoded size | Encode | Decode (canonical) |
| --- | --- | --- | --- |
| `Envelope` | 150 B | 3.6 ns | 17.9 ns |
| `ChannelEnvelope` | 112 B | 3.1 ns | 15.6 ns |
| `SignedOrder` | 100 B | 5.2 ns | 16.5 ns |
| `BatchHeader` | 142 B | 4.1 ns | 18.3 ns |
| `Batch` (8 txs, one of each kind) | — | 47 ns | 259 ns |
| `FinalizedBlock` (2 batches, 3 signatures) | — | 17 ns | 295 ns (includes recomputing the block hash) |
| `SignedCommitment` | — | 5.7 ns | 42 ns |

Encoding is not a cost anywhere in the pipeline: at 110k tx/s, decoding every envelope takes about 0.2% of one core.

### Hash spike: SHA-256 vs BLAKE3

The shapes the protocol hashes: a 64-byte Merkle node, a 113-byte leaf (a channel tx), and ordered-tree roots over 60k leaves (one large batch) and 1M leaves (a bulk rebuild). Single core. From `vtob hash-spike`, second pass:

| CPU | Hash | Node (64 B) | Leaf (113 B) | Root, 60k | Root, 1M |
| --- | --- | --- | --- | --- | --- |
| Apple M4 (`sha2` instructions) | SHA-256 | 59 ns | 70 ns | 2.9 ms | 50 ms |
| Apple M4 (NEON) | BLAKE3, keyed per domain | 79 ns | 119 ns | 5.1 ms | 80 ms |
| x86_64, CI runner (SHA-NI, AVX2, no AVX-512) | SHA-256 | 144 ns | 186 ns | 8.8 ms | 145 ms |
| x86_64, CI runner (SHA-NI, AVX2, no AVX-512) | BLAKE3, keyed per domain | 127 ns | 189 ns | 7.9 ms | 130 ms |

The macOS CI runner (also arm64) agreed with the M4: SHA-256 81 ms vs BLAKE3 124 ms for the 1M root.

What the spike found:

- **Performance doesn't decide it.** On x86, BLAKE3 is about 10% faster for nodes and roots, and equal for leaves. On arm64, SHA-256 is about 1.5× faster. Either way, hashing is about 1% of a core at 110k tx/s.

- **Domain separation matters for BLAKE3.** BLAKE3 compresses 64-byte blocks. A tag prefix pushed each 64-byte node into a second block, and BLAKE3 measured 141 ms for the 1M root. Keyed mode, with a key derived once per domain (BLAKE3's intended mechanism), keeps a node to one block and brought it to 80 ms. SHA-256 still uses tag prefixes.
- **BLAKE3's speed advantage is mostly for large inputs.** Its SIMD parallelism applies across chunks of one large input, or across many inputs hashed together. We hash small items one at a time, so neither applies, and with hardware SHA-256 instructions SHA-256 wins on Apple silicon.
- **Neither is a bottleneck.** At 110k tx/s, hashing leaves and building `data_root` costs about 1% of a core with either hash. The state tree's budget (chunk 4) is where the per-node cost matters more.
- **Recommendation:** keep SHA-256 as the protocol hash. It is already in the TCB (Ed25519, HPKE and TDX use SHA-2), it has an EVM precompile if settlement ever checks Merkle proofs on chain, and the major zkVMs accelerate it. Revisit if settlement turns out to be a zkVM proof and that zkVM favors BLAKE3. Switching remains a one-line change while the golden vectors for both are maintained.
- **Not measured yet:** cycle counts in a zkVM (needs the SP1 toolchain), and C3 itself, where SHA-NI and AVX-512 differ from the CI runner.
