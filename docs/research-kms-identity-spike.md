# KMS Identity Spike: LMS Node Identity, End to End

7 October 2026 · Paul O'Leary · **Research spike**, following [KMS design research](research-kms-design.md)

The research doc proposes hash-based (LMS, RFC 8554) identity keys for KMS nodes, verified on Ethereum, with "the chain as the counter" to keep one-time keys from being reused. This spike built that path end to end to see whether it holds up. It mostly does. It also found one real hole in the restore-from-backup argument, and a handful of smaller corrections.

## What was built

| Piece | Where | What |
| --- | --- | --- |
| LMS signer | `crates/kms-identity/src/lms.rs` | RFC 8554 key generation (Appendix A derivation), signing at an explicit leaf, verification. About 250 lines. |
| Message format | `crates/kms-identity/src/message.rs` | The registry's domain-separated digest, mirrored byte for byte in Solidity |
| Node signing state | `crates/kms-identity/src/node.rs` | The chain-as-counter rule, write-ahead state, idempotent retries, a start margin |
| CLI | `crates/kms-identity/src/bin/kms-identity.rs` | Key, sign and digest operations; the Solidity tests call it through Foundry's `ffi` |
| LMS verifier | `contracts/src/LMS.sol` | The research doc's library, with one change (below) |
| Identity verifiers | `contracts/src/{LmsIdentityVerifier,EcdsaIdentityVerifier}.sol` | Scheme 1 (LMS) and scheme 0 (ECDSA address) behind `IIdentityVerifier` |
| Registry | `contracts/src/KmsRegistry.sol` | Members, per-epoch posts, rotation, the strictly-increasing leaf rule; admin-run membership (the doc's phase 0) |
| Tests | `crates/kms-identity/tests`, `contracts/test` | Below |

Run them:

```sh
cargo test --release -p kms-identity
cargo build --release -p kms-identity && (cd contracts && forge test)
```

## Correctness evidence

The signer was written from the RFC, so it is checked against three things it doesn't share code with.

| Check | Result |
| --- | --- |
| RFC 8554 Appendix F, Test Case 2: public key from the given SEED and I, signature at leaf 3 | **Byte-identical.** Both levels (H10/W4 and H5/W8). Our derived randomizer C equals the one the RFC used, so signing is deterministic |
| Both RFC test cases through our verifier, and with a tampered message | Pass; tampering rejected |
| `hbs-lms` (an independent Rust implementation) verifying our signatures: 5 parameter sets × 4 leaves | All 20 accepted; 5 corruptions of each rejected |
| `LMS.sol` on-chain: both RFC test cases, both levels | Pass |
| `LMS.sol` on-chain: our signatures, 6 parameter sets (H5 with W1, W2, W4, W8; H10 W4; H15 W4) | All accepted |
| `LMS.sol` on-chain: the research doc's 9 corruptions, plus truncation, extension and a leaf past the tree | All rejected |
| Registry digest: Rust and Solidity | Byte-identical |
| Registry: increasing leaves, gaps allowed, one post per epoch, domain separation (epoch, payload, node, registry address), rotation (and its replay), ECDSA identity rotating to LMS | 6 tests pass |

## Costs

| Item | Figure |
| --- | --- |
| Public key | 56 bytes |
| Signature, H10/W4 / H15/W4 | 2,508 / 2,668 bytes |
| Key generation (whole tree), H15/W4 | 0.23 s wall, 1.3 s CPU, on an Apple M4. H20 would be about 32× that; H25 about 1,000× |
| Verification gas, H10/W4, solc 0.8.28 | ~890k unoptimized; **~525k with the optimizer** |
| **A real post transaction**, H10 or H15 (optimized, on anvil, including intrinsic and calldata) | **~630k gas** |
| ECDSA post, for comparison | ~41k execution gas |

At one post per node per day, LMS costs about 15× an ECDSA post. Predictable, and small at any plausible node count.

## Findings

1. **Leaf reuse is exploitable before the chain sees it, and a TEE host can cause it.** This is the big one.
   - **The research doc's claim:** with the chain as the counter, a node restored from backup can't reuse a leaf (requirement S7).
   - **Why it falls short:** the chain only knows about *landed* signatures. A node whose signing state is rolled back can sign a different message with a leaf whose earlier signature is still pending. In a TEE, the host controls the disk and can do this deliberately.
   - **Why that matters:** two LMOTS signatures from one leaf let an observer grind a forgery at that leaf and front-run both. We computed the cost exactly (`crates/kms-identity/tools/reuse_forgery.py`, over 1,000 random pairs):

     | Work to forge | Share of reuses |
     | --- | --- |
     | under 2^32 tries (seconds on a CPU) | 2% |
     | under 2^40 tries (minutes on a GPU) | 22% |
     | under 2^48 tries | 31% |

     The registry's increasing-leaf rule only helps once the first signature lands. A forged post would carry the attacker's commitment for that node and epoch.
   - **What the spike does:** every start of the signer skips a margin of leaves past everything known (`START_MARGIN`, 4). That covers honest restores, cheaply: 4 leaves per restart against 32,768 in an H15 tree. It doesn't cover a host that rolls the state back repeatedly while a post is pending.
   - **What the design needs:**
     - **Deterministic per-epoch messages, with the leaf tied to the epoch.** A retry or rollback then re-signs identical bytes at the same leaf, which is harmless. This constrains what an epoch post may contain: the DKG result changes when a DKG is re-run, so it can't be signed by the identity key directly.
     - **Or a counter the host can't roll back.** Before signing, a node has t of its peer KMS nodes witness "leaf q, message hash h", and reads those records back after any restart. The KMS is already a threshold group, so this adds no new trust assumption.
2. **The verifier interface must report the one-time index.** The doc's `IIdentityVerifier` returns only a boolean, but the registry has to enforce strictly increasing leaves for stateful schemes. The spike's interface returns `(valid, stateful, index)`, and the registry enforces the rule generically.
3. **`LMS.sol` must take the message as `memory`.** As written it takes `calldata`, so a contract can't verify a digest it computed itself, and the registry signs its own domain-separated digest. Changing the two `message` parameters is the only change to the doc's library.
4. **The doc's gas figures are optimized builds.** It calls its ~500k figure "unoptimised"; we measure ~890k without the optimizer and ~525k with it, and ~630k for the whole transaction.
5. **Off-the-shelf signers don't fit.** `hbs-lms` (0.1.1) exposes only multi-level HSS keys with an internal counter and no way to choose the leaf, which the chain-as-counter rule needs. A small signer written from the RFC, checked against the RFC's vectors byte for byte and verified by `hbs-lms`, was simpler and more trustworthy than adapting it.
6. **Deterministic signing helps.** Deriving C from the seed (it reproduces the RFC's own value) makes a retry of the same message produce identical bytes, so a resubmitted transaction can't create a second, different signature on a leaf.
7. **Lint noise:** forge's linter flags `1 << h` as an "incorrect shift" five times in `LMS.sol`. These are false positives.

## Recommendations for the KMS design doc

- Rewrite requirement S7: the chain is the counter for *landed* signatures only. Require either deterministic per-epoch messages with epoch-bound leaves, or peer-witnessed leaf reservations, plus a start margin.
- Change the `IIdentityVerifier` interface to return the index, and the library's `message` to `memory`.
- Correct the gas table (optimized versus unoptimized; about 630k per post transaction).
- Keep H15/W4: key generation takes a fraction of a second, signatures are 2.7 KB, and 32,768 leaves cover daily posts, governance and a start margin per restart for decades.

## Not covered

Membership governance (member votes), reading the registry from inside an enclave, the epoch announcement format, and the DKG. Those are the KMS node design, which comes next. The comparison with Signet belongs there too: the LMS identity and the registry's pluggable verifiers carry over directly, while the per-epoch key scheme does not.
