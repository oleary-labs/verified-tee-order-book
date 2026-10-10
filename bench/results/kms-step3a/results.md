# KMS step 3a results: custodians in the local devnet

Oct 10, 2026. Recorded with the commit that adds this file. Design: [docs/research-kms-node-design.md](../../../docs/research-kms-node-design.md). Previous: [kms-chain](../kms-chain/results.md).

**Machine:** Apple M4 (Mac16,10), Rust 1.97.1, release profile.

## What was built

**P-256 client envelopes.** HPKE `DHKEM(P-256, HKDF-SHA256)` replaces X25519 for orders and account operations. The epoch key is now a threshold scalar, which X25519's clamping can't carry. `EpochSecret::from_scalar` builds the key from a reconstructed scalar. Checked against RFC 9180 §A.5.1. TDs' one-time wrapping keys stay X25519.

**Release to TDs** (`kms_node::release`):

- **Request.** A TD collects a nonce from every custodian and quotes once over a digest of all of them. It asks for the previous, current and next epochs, with a ticket from a listed TD operator, bound to its output key.
- **Each custodian** checks its nonce, the ticket, and the quote against the TD policy. It then seals its share of each epoch it holds to the TD's wrapping key, and signs the TD's output-key registration with its transport key.
- **The TD** checks each share against its verifying share, reconstructs the secret from t shares, and matches it to Y.
  - A registration with t signatures is valid. Replicas accept a peer's outputs only with one, checked against the announcement chain.
  - The quote's report data keeps the boot binding clients already check, with the nonce digest standing in for the single KMS nonce, so session handshakes are unchanged.

**Custodians in the devnet** (`devnet::custodian_role`). Four processes run the `kms-node` state machine on a real clock. They run the DKG and links among themselves, serve links to anyone, and release to TDs. TDs boot from them, and the gateway walks the chain from the pinned genesis for the key it seals orders to.

**Links in blocks, and a key schedule in state.** This settles the open question of how TDs learn the current epoch:

- **Submission.** Custodians submit each ready link as a `Tx::Custody` transaction. The sequencer takes it like any other.
- **Pre-validation** checks a link against the chain head kept in replica state (genesis at first), and turns it into `Input::KeyEpoch`. State keeps the **key schedule**: each epoch, and when it starts in BFT time. Its hash is committed in the global leaf, and the schedule travels in snapshots.
- **Allowed epochs.** At a block with BFT time t, envelopes may use the epoch in force at t, or the previous one within a 5-second grace window. Anything else is rejected identically on every replica.
- **A missing key stalls, it doesn't reject.** `StepError::MissingKey`: the replica fetches the key, then applies the block again.
- **Fetching ahead.** TDs fetch each scheduled epoch's key in the background. The gateway switches its sealing key a second after each epoch starts.

**Kept for later.** The blinding and snapshot keys stay fixed for the chain's lifetime: deriving them per epoch needs re-blinding at a boundary height. The single KMS stays for the GCP deploy (`--custodians 0`, the default with a hosts file).

## Gates

| Test | Result |
| --- | --- |
| Simulation: a TD with a listed operator's ticket, one custodian of four down (`kms-node/tests/sim.rs`) | **Pass.** It gets the current epoch's secret, and the next one's once ready. Each is reconstructed from three shares and matches Y, with a valid t-of-n registration. Unlisted tickets, and tickets for another output key, get nothing from any custodian |
| Devnet: trades, agrees, survives kills (`devnet/tests/devnet.rs`), now with custodians | **Pass.** TDs boot from four custodians. The sequencer, a notary, both TDs, the relay and a custodian are killed and restarted under load. The last TD restarts after a custodian lost its share, and gets keys from the other three. 4,256 orders receipted, none refused |
| Devnet: keys roll over (`devnet/tests/epochs.rs`), 30 s epochs | **Pass.** Three boundaries, with a custodian killed and restarted, and a TD restarted from an earlier epoch's snapshot that fetches the keys it needs. An order fills in every epoch, and replicas agree throughout. 21,610 orders receipted, none refused |
| Devnet: a notary gone for good, with the single KMS (`devnet/tests/notary_gone.rs`) | **Pass.** The GCP path still works |
| RFC 9180 §A.5.1, the P-256 envelope suite | **Pass.** Keys, encapsulation, four ciphertexts, three exports |
| Key schedule unit test | **Pass.** Grace window, ordering, bounded history |
| Workspace | **Pass.** Golden vectors regenerated for the larger envelope |

A 20-second-epoch run of `vtob-devnet up` confirms the mechanism. Every TD fetched each new epoch's key before the epoch started, from the schedule its own state derived. No block stalled on a missing key, and no custodian refused a request.

## Measurements

**Envelope size and cost** (`vtob ingress-bench`, one core):

| | X25519 (before) | P-256 (now) |
| --- | --- | --- |
| Per-order envelope, in a block | 151 bytes | 184 bytes |
| Account operation envelope | 226 bytes | 259 bytes |
| Open a per-order envelope (TD) | 57 µs | 171 µs |
| Seal an order (client) | 98 µs | 267 µs |
| Pre-validate per-order envelopes, 1 thread | 15k tx/s | 5k tx/s |
| Pre-validate channel orders, 1 thread | 156k tx/s | 157k tx/s |

Channel orders, the primary path, are unaffected.

**TD boot from custodians** (localhost):

- Each step took a few milliseconds: chain, nonces, quote, release and combination.
- A TD serves about 15 s after a fresh devnet starts. That's almost entirely the wait for the first DKG window.

## Findings

1. **Per-order HPKE is about 3× slower with P-256.** RustCrypto's P-256 versus X25519. Acceptable on the fallback path; a faster implementation (aws-lc-rs, say) would narrow it. Channel orders don't pay it.
2. **Replicas must agree on allowed epochs, and on nothing else.** Rejecting an envelope because *this* replica lacks a key would diverge from replicas that hold it. The fix has two parts:
   - which epochs are allowed comes from blocks (links), the same everywhere;
   - a key a replica merely lacks is a reason to wait, not to reject.
3. **A replica replaying from a snapshot needs keys for the epochs it replays.** Custodians now also release the previous epoch while its share is retained, which covers recent snapshots. Replaying further back needs per-epoch snapshots, deferred with re-blinding. Until then, a replica restored from a snapshot older than the previous epoch stalls rather than diverges.
4. **Each link is checked against the previous one, so a lost link blocks the rest.** Custodians resubmit their last three links every 5 s. Duplicates are rejected harmlessly, and two links in one block land one block apart.
5. **The sequencer no longer screens key epochs** in custody mode: TDs decide, from the schedule. The sequencer only rate-limits.

## Not covered (later)

- **GCP:** custodians and TDs on TDX with real quotes (3b).
- **Re-blinding:** per-epoch blinding and snapshot keys, with re-blinding at a boundary height, and snapshots per epoch.
- **Release sets:** release sets sequenced through the notaries, which only matter for per-node layer keys.
- **Registry and governance:** emergencies, re-keys and governance through the registry in the devnet. The devnet's registry view is static, so a restarted custodian keeps its identity.
- **Round 1:** round-1 packages sequenced through the notaries.
