# Chunk 4 results: state tree

Oct 1, 2026. Recorded with the commit that adds this file.

**Machine:** Apple M4 (Mac16,10), macOS 26.5.2, Rust 1.97.1, release profile with overflow checks. Single core unless noted. Change sets are a third updates, a third inserts and a third deletes, with random keys.

## Gates

| Gate | Result | Evidence |
| --- | --- | --- |
| History independence: same final state, same root, incremental or bulk-built | **Pass** | `merkle/tests/tree.rs`: 300 random batches checked against an independent recursive definition after every batch, under both hashes, including keys that share 240-bit prefixes; four random histories (shuffled order, random batch sizes, decoys inserted then deleted, values overwritten) reaching the same root as a bulk build and a parallel root-only build |
| Proofs: inclusion verifies, non-inclusion verifies, stale roots fail | **Pass** | 3,000 presence proofs and 3,000 absence proofs (both shapes: empty subtree and a neighbor leaf), under both hashes, with wrong-value, wrong-key, truncated and stale-root cases rejected |
| Blinding: equal values at different keys or versions hash differently | **Pass** | Also different blinding keys, and namespace separation of state keys |
| Golden roots | **Pass** | Empty, single-leaf and 1,000-leaf trees, pinned for SHA-256 and BLAKE3 |

The reference comparison was itself checked by planting a bug: an internal node left over a lone leaf after a delete. The definition test and the history-independence test both caught it.

## Measurements

### Cost per changed leaf (`vtob merkle-bench`, SHA-256)

| Tree size | 5k changes per block | 50k per block | 500k per block |
| --- | --- | --- | --- |
| 10k leaves | 470 ns | 310 ns | 200 ns |
| 100k leaves | 830 ns | 240 ns | 170 ns |
| 1M leaves | 4.1 µs | 800 ns | 250 ns |

Larger blocks cost less per leaf, because changes in one block share path prefixes and each shared node is rehashed once. Small blocks on a large tree are dominated by cache misses; their absolute cost is a few milliseconds per block at most.

### CPU share at sustained change rates (1M-leaf tree, 500 ms blocks)

| Changes/s | SHA-256 | BLAKE3 |
| --- | --- | --- |
| 10k | 0.02 of a core | 0.02 |
| 100k (budget: 0.2) | **0.05** | 0.07 |
| 275k (110k tx/s at 2.5 changes per tx) | 0.11 | 0.14 |
| 1M | 0.27 | 0.37 |

### Pipeline lag

At 275k changes/s (137.5k changes per 500 ms block, 1M leaves), the commit worker produces each root at most 68 ms (SHA-256) after its change set is handed off. Matching of the next block runs in parallel, so this delays only the signed commitment, not fills or acknowledgements.

### Bulk build (snapshot restore)

| Leaves | Full tree, one core | Root only, 8 threads |
| --- | --- | --- |
| 1M | 170 ms | 37 ms |
| 10M | 1.8 s | 343 ms |

Restoring a 10M-leaf tree fits easily within the chunk 7 recovery budget of 30 s.

### Memory

156 bytes per leaf (1M random leaves, 2.44M nodes, counted by a global allocator). An earlier layout stored leaves and internal nodes in one slab sized for the larger leaf, and measured 400 bytes per leaf. Splitting the slabs cut that by 2.6× and also halved bulk-build time.

### SHA-256 vs BLAKE3

BLAKE3 costs 20–40% more than SHA-256 on this machine for tree updates, consistent with the chunk 1 spike, where arm64 favored SHA-256 and x86 slightly favored BLAKE3. Both are well within budget.
