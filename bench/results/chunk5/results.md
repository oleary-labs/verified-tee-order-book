# Chunk 5 results: crypto ingress

Oct 1, 2026. Recorded with the commit that adds this file.

**Machine:** Apple M4 (Mac16,10: 4 performance and 6 efficiency cores), macOS 26.5.2, Rust 1.97.1, release profile. CI also runs `vtob ingress-bench` on its Linux x86_64 and macOS arm64 runners.

## Gates

| Gate | Result | Evidence |
| --- | --- | --- |
| Adversarial workload: every tampered, replayed, expired, wrong-epoch and undecryptable input yields the expected rejection at the expected position | **Pass** | `ingress/tests/ingress.rs::real_crypto_matches_the_mock_pipeline`: an adversarial workload built with real HPKE envelopes and Ed25519 signatures (bad signatures, corrupted ciphertexts, envelopes to an unknown epoch, byte-identical replays) produces exactly the chunk 3 mock pre-validator's inputs at every position, and identical state roots at every height. 1,125 crypto rejections: 383 `Sig`, 363 `Decrypt`, 379 `Context`. |
| Parallel equals serial | **Pass** | 1, 2, 8 and 32 threads give identical inputs; the end-to-end test also varies the thread count by block |
| Test vectors | **Pass** | RFC 9180 §A.2.1 (our exact HPKE suite), in both directions: encryption with the vector's ephemeral key reproduces `enc` and four ciphertexts, and decryption plus all three exported values match. ZIP-215 edge cases: small-order key with identity R and zero s, non-canonical key and R encodings (accepted), non-canonical s (rejected), each through single and batch verification. 50 rounds of 64 mixed valid and corrupted signatures: batch with fallback equals single verification. |
| Fuzzing: arbitrary transactions never panic and always produce one input | Target added (`ingress_prevalidate`), runs 2 minutes per CI push | Also checks that 1 and 3 threads agree |

Further coverage in the same file:
- **Channel path:** client and TD derive the same channel key. Corrupted ciphertexts, wrong signers, unknown channels and replays get `Decrypt`, `Sig`, `Channel` and `Nonce`.
- **Key rotation:** a rotation with a forged possession proof is rejected.
- **System transactions:** deposits under quorum, deposits with a forged attestation, admin txs signed by the wrong key, and registrations with a mismatched key are rejected. Updates from unknown oracles get `Context`.

## Measurements (`vtob ingress-bench`)

### Primitives, one core

| Operation | Cost |
| --- | --- |
| Client: seal an order (sign + HPKE) | 98 µs |
| Client: sign | 10 µs |
| TD: open a per-order HPKE envelope | 57 µs |
| TD: open an order channel envelope | 0.6 µs |
| TD: Ed25519 verify, single | 29 µs |
| TD: Ed25519 verify, batch of 8 / 32 / 128 / 512 | 10.8 / 8.0 / 8.0 / 6.7 µs per signature (2.6× / 3.6× / 3.6× / 4.3×) |

### Pre-validation of a 60,000-transaction block

| Path | 1 thread | 2 | 4 | 8 | 10 |
| --- | --- | --- | --- | --- | --- |
| Per-order HPKE | 15k tx/s | 27k | 53k | 72k | 74k (810 ms) |
| Order channel | 156k tx/s | 300k | 562k | 685k | 697k (86 ms) |

Scaling is near-linear to 4 threads and flattens beyond, because 6 of this machine's 10 cores are efficiency cores. C3 instances have uniform cores.

### Across machines (per core; CI runners are shared VMs with 2–3 vCPUs, so only per-core figures are meaningful)

| Operation | Apple M4 | macOS CI (arm64) | Linux CI (x86_64, SHA-NI, AVX2) |
| --- | --- | --- | --- |
| Open a per-order HPKE envelope | 57 µs | 89 µs | 104 µs |
| Open an order channel envelope | 0.6 µs | 0.8 µs | 2.0 µs |
| Ed25519 verify, single | 29 µs | 46 µs | 65 µs |
| Ed25519 verify, batch of 512 | 6.7 µs | 9.8 µs | 12.5 µs |
| Pre-validate channel orders, 1 thread | 156k tx/s | 100k tx/s | 75k tx/s |
| Pre-validate per-order HPKE, 1 thread | 15k tx/s | 9k tx/s | 9k tx/s |

**An optimization lever for x86:** `ed25519-consensus` builds on `curve25519-dalek-ng`, whose default backend is plain 64-bit arithmetic. The mainline `curve25519-dalek` (used by `ed25519-zebra`, which also implements ZIP-215) selects AVX2 or AVX-512 backends at runtime, which could roughly halve verification cost on C3. Signatures are now the main per-order cost on the channel path, so this is worth measuring on C3 in chunk 9. Switching crates would need the ZIP-215 edge-case and batch-agreement tests to pass unchanged.

## What this decides

- **Order channels are about 10× cheaper per order in the TD,** not about 2× as the design first estimated. HPKE decapsulation (an X25519 scalar multiplication plus key schedule, 57 µs) dominates the per-order path. A channel's AEAD costs 0.6 µs, leaving the batched signature as the main cost.
- **With channels, crypto no longer bounds throughput.** One core pre-validates about 156k channel orders/s. That exceeds the Malachite prototype's measured ordering throughput (about 110k tx/s) and is within range of `apply` (0.75–1.4M inputs/s). On the per-order HPKE path, 110k tx/s would need about 8 performance cores, which is acceptable for a fallback path.
- **Latency:** a 60k-transaction block of channel orders pre-validates in 86 ms on 10 threads. Since batches stream to the TD as they're cut, most of that is hidden before finality.
- **Client cost:** sealing a per-order envelope costs about 100 µs of client CPU, while a channel order costs a signature (10 µs) plus a sub-microsecond AEAD. That matters for market makers quoting at high rates.
