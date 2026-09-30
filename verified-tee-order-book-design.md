# Verified TEE Order Book — Design & PoC Bootstrap

Sep 30, 2026 · Paul O'Leary

## Summary

We are building a private, verifiable limit order book. Matching runs inside Intel TDX trust domains (TDs) on GCP. Ordering happens outside the TD, over encrypted orders, by a BFT sequencer that emits Malachite-shaped blocks. Every TD replica consumes the same finalized, sequenced input and deterministically produces the same fills and state commitments.

The PoC starts with a validator set of one. The TD code verifies commit certificates from day one, so moving to a real Malachite validator set changes operators, not TD code.

**Goals for the PoC**

- Deterministic matching: the same input log always yields byte-identical fills and state roots, across replicas and restarts.
- Order privacy: order contents are visible only inside attested TDs, never to the sequencer or host.
- Verifiable outputs: each batch produces a state commitment signed by a TD key that is bound to a TDX quote.
- Consensus-ready inputs: the TD accepts only blocks carrying a valid commit certificate from a pinned validator set.
- Realistic latency numbers: end-to-end order-to-ack on GCP TDX, not just matcher microbenchmarks.

**Non-goals for the PoC**

- A production multi-validator deployment (the interfaces must support it; operating it comes later).
- Settlement contracts beyond a minimal verifier stub.
- Perps-specific risk: margin, funding and liquidations are designed for but not implemented.
- ZK proofs of batches (the replayable log keeps this path open).
- Censorship resistance beyond noting where forced inclusion plugs in.

## Architecture

Ordering, execution and authorization are separate roles. Validators order ciphertexts they cannot read; TDs decrypt and match; attestors decide which code gets keys. Validators and attestors may be run by the same operators, but the roles stay logically distinct.

```mermaid
flowchart LR
  C[Clients<br/>sign, then encrypt orders] -->|Envelopes| S[Sequencer / validators<br/>order ciphertexts, finalize blocks]
  O[Oracles and deposit attestors] -->|Signed inputs| S
  S -->|FinalizedBlock + commit cert| T1[TD replica A<br/>verify, decrypt, match]
  S -->|FinalizedBlock + commit cert| T2[TD replica B<br/>verify, decrypt, match]
  K[Attestors / KMS<br/>approve measurements, release epoch keys] -->|Epoch key after quote check| T1
  K -->|Epoch key after quote check| T2
  T1 -->|Signed BlockCommitment| X[Settlement / verifiers]
  T2 -->|Signed BlockCommitment| X
  T1 -->|Per-order results over RA-TLS| C
```

**Data flow for one order**

1. The client signs the order, encrypts it to the current epoch key, and submits the envelope.
2. The sequencer includes the envelope in a block and finalizes it with a commit certificate.
3. Every TD replica verifies the certificate, decrypts, validates and matches, in block order.
4. Each replica emits the same signed `BlockCommitment`. The owning client receives its fill or rejection privately.
5. Settlement consumes periodic checkpoints signed by an attested TD key.

## Trust and threat model

The system is correct if a TD runs approved code on genuine TDX hardware and more than two-thirds of validator voting power is honest. Encryption provides privacy only; authenticity always comes from signatures.

| Party | Trusted for | Can still do | Mitigation |
| --- | --- | --- | --- |
| Client | Signing its own orders | Spam, replay its own orders | Nonces inside the signed payload; envelope fee or rate limit |
| Sequencer / validators | Liveness; ordering with >2/3 honest | Censor, order by metadata (IP, timing, size), halt if >1/3 offline | Fixed-size ciphertexts, proposer rotation, forced inclusion (later) |
| Single proposer | Nothing beyond its round | Pick and order txs within its block | Rotation; inclusion lists (later) |
| Host / cloud (GCP) | Nothing | Drop or delay I/O, read disk and network, restart TDs | TLS terminated in the TD, encrypted log and snapshots, attestation on every restart |
| TD code | Correct matching | Bugs are replicated to every replica | Deterministic tests, replay equivalence, review before measurement approval |
| Intel (TDX, DCAP) | Hardware isolation, quote signing | TCB revocations invalidate quotes | Policy on TCB status; operational plan for TCB recovery |
| Attestors / KMS | Code approval, key release | Release keys to the wrong measurement if compromised | Threshold key release; measurements pinned in policy |
| Oracles | Price inputs (perps, later) | Push bad prices | Signed inputs via the sequenced log; multiple sources |

The design goal is that no single party above can forge an order, reorder finalized input, read order contents, or make replicas diverge.

> **Review (critical):** The table has no row for *a single compromised TD* (side channel, bad TCB, physical attack). Two things fail together today:
> - Every replica holds the same epoch key, so breaking one TD exposes every order in that epoch.
> - Settlement accepts a checkpoint signed by one TD output key, so breaking one TD lets an attacker forge checkpoints and drain funds.
>
> Add the row, and either narrow the "no single party" claim or require k-of-n replica signatures on checkpoints (see Outputs).

## Wire formats

There are three layers: a signed order, an encrypted envelope around it, and a block of envelopes finalized by consensus. Orders are sign-then-encrypt, so the sequencer can neither read nor alter them. Serialization is a canonical binary encoding with no maps or floats (borsh or bincode with fixed-int encoding; pick one and freeze it).

**1. Signed order (plaintext, only ever seen inside a TD)**

```rust
struct Order {
    account: AccountId,     // registered pubkey hash
    market: MarketId,
    side: Side,             // Bid | Ask
    kind: OrderKind,        // Limit | Market | Ioc | PostOnly | Cancel{id} | CancelAll
    price_ticks: u64,       // integer ticks; ignored for Market
    qty_lots: u64,          // integer lots
    client_id: u64,
    nonce: u64,             // strictly increasing per account
    expiry_ns: u64,         // compared against block time, never the TD clock
    key_epoch: u32,         // TD encryption epoch this was encrypted to
}
struct SignedOrder { order: Order, pubkey: Ed25519Pk, sig: Ed25519Sig }
```

The signature covers the canonical encoding of `Order` plus a domain separator naming the chain ID and market. That binding stops cross-market and cross-deployment replay.

`SignedOrder` carries the signing public key, so the signature can be checked without reading state (see Pre-validation). `apply` then checks that `pubkey` is the account's currently registered key.

> **Review:** Strictly increasing nonces force clients to submit one order at a time. The proposer can't read orders, but it can still put nonce 6 ahead of nonce 5 within a block, and then 5 fails with `NONCE`. That hurts market makers. Consider a nonce window or bitmap (for example, accept any unused nonce within `[high − W, high + W]`).

**2. Encrypted envelope (what the sequencer sees)**

```rust
struct Envelope {
    key_epoch: u32,
    enc: [u8; 32],             // HPKE encapsulated key
    ciphertext: [u8; N],       // padded to a fixed size class
    anti_spam: AntiSpam,       // open question: fee proof, rate token or account sig
}
```

Clients encrypt a `SignedOrder` to the epoch public key using HPKE (DHKEM X25519, HKDF-SHA256, ChaCha20-Poly1305). Ciphertexts are padded to fixed size classes so size does not leak order type.

> **Review:**
> - Put the envelope header (`key_epoch`, chain ID) in the HPKE AAD or info so the outer fields are authenticated, not only the inner `Order.key_epoch`.
> - A padded `SignedOrder` is essentially fixed-size, so one size class is enough.
> - Clients need an authenticated way to get the epoch public key, such as a KMS signature or a copy in a finalized block. Define a grace window so orders encrypted to epoch e−1 still land after a rotation.

**3. Malachite-shaped block (the TD's only input)**

```rust
struct Block {
    height: u64,
    prev_hash: [u8; 32],
    time_ns: u64,              // BFT time; the only clock the book sees
    validator_set_hash: [u8; 32],
    txs: Vec<Tx>,              // Envelope | OracleUpdate | Deposit | ValidatorSetChange
}
struct CommitCertificate {
    height: u64,
    round: u32,
    block_hash: [u8; 32],
    sigs: Vec<(ValidatorIndex, Ed25519Sig)>,  // >2/3 voting power
}
struct FinalizedBlock { block: Block, cert: CommitCertificate }
```

The exact field layout should follow Malachite's own certificate types where practical, so the TD can reuse its verification code. Treat the structs above as the contract, and adapt names when wiring Malachite in.

> **Review:**
> - **Missing `Tx` variants.** Every input must flow through blocks, but there is nothing for account registration or key rotation (how does an `AccountId` get "registered"?), withdrawals, or market configuration (tick and lot sizes, listing and halting).
> - **Pin the signature verification rule.** In `ed25519-dalek`, batch verify and single verify (and `verify_strict`) accept slightly different sets of signatures. The TD light client must accept exactly what Malachite accepts. Use ZIP-215 (`ed25519-consensus`) everywhere.

## Sequencer

The sequencer orders opaque envelopes and finalizes blocks; it never decrypts, validates order contents, or executes. For the PoC it is a single process acting as a validator set of one, emitting the same `FinalizedBlock` type a Malachite network would.

**PoC behavior**

1. Accept envelopes over an ingress API and run stateless checks only: size class, known `key_epoch`, anti-spam field.
2. Cut a block on a fixed interval or size cap, whichever comes first.
3. Assign `height`, `prev_hash` and `time_ns` (monotonic, never behind the previous block).
4. Sign a `CommitCertificate` with its single validator key.
5. Append the finalized block to a durable log and stream it to every TD replica.

**Path to Malachite**

- Replace the single signer with a Malachite validator set. The block and certificate types stay the same.
- BFT time replaces the single sequencer clock.
- Validator-set changes become `ValidatorSetChange` txs, finalized by the outgoing set.
- The durable log becomes the validators' block store, which doubles as the data-availability and replay source.

**Rules that hold in both modes**

- The TD consumes finalized blocks only. There are no proposals, no soft state, and no rollback path.
- Every input that can affect the book arrives through blocks: orders, oracle updates, deposits, validator-set changes.
- An optional pre-confirmation (the proposer's signed receipt) may give clients a fast ack; a fill is final only at block finality.

## TD runtime

The TD runs one state machine: `apply(state, FinalizedBlock) -> (state', Outputs)`. It is a pure function of its inputs. Everything that is not pure (network, disk, clocks, randomness) stays outside it.

**Per-block pipeline**

1. **Verify finality.** Check `height == last + 1` and `prev_hash == hash(last_block)`. Check that the certificate carries signatures from more than two-thirds of the current validator set's voting power over `block_hash`. On failure, reject the block and stop; never skip it.
2. **Apply set changes.** Apply `ValidatorSetChange` txs only after the block that carries them is verified under the old set.
3. **Pre-validate (parallel).** Run the stateless checks for every tx in the block, spread across cores (see Pre-validation below):
    1. Envelope: HPKE-decrypt with the epoch key, decode, and verify the signature against the carried `pubkey`.
    2. OracleUpdate: verify against pinned oracle keys.
    3. Deposit: verify the attestor-quorum signature. (An inclusion proof against settlement-chain state would need light-client state, so it would move to `apply`.)
4. **Apply (serial).** For each tx in block order, take its pre-validation result and run the stateful checks: registered key, nonce, expiry against `block.time_ns`, market and epoch, and balance. Then pass valid orders to the matching core.
5. **Commit.** Emit fills, recorded rejections and a state commitment for the block (see Outputs).

> **Review:**
> - **Don't halt on an invalid block.** "Reject the block and stop" lets the host halt the TD for good by feeding it garbage. Discard invalid blocks and keep waiting for a valid one at height h. Halt only on two valid certificates for the same height, which proves equivocation.
> - **Set-change activation.** Specify when a `ValidatorSetChange` takes effect (h+1 or h+2, matching Malachite). Snapshots must include the current validator set.
> - **Deposits.** Deposit inclusion proofs against settlement-chain state require a settlement-chain light client inside the TD. The attestor-quorum path is much simpler for the PoC.

**Pre-validation**

Crypto, not matching, bounds throughput. Each envelope costs an X25519 decapsulation plus an Ed25519 verification, together tens of microseconds, while a match costs well under a microsecond. So the per-tx cryptographic work is split out of `apply` into a separate stage that runs in parallel.

- **Stateless by construction.** Pre-validation of a tx reads only the tx bytes and the block's key context: the set of accepted epoch keys and the pinned oracle and attestor keys. It never reads or writes book, balance or nonce state.
- **Key context is fixed per block.** Changes to epoch keys, oracle keys or attestor keys take effect at the next block, never partway through one. So every tx in a block is pre-validated against the same context, whatever other txs the block contains.
- **Indexed results.** The stage produces one result per tx position: a decoded, verified payload, or a `DECRYPT` or `SIG` rejection. `apply` consumes the results strictly in block order. Thread count and scheduling therefore cannot affect outputs: `apply(state, block, prevalidate(block))` is still a pure function of the state and the block.
- **Batch verification.** Signatures in a block are batch-verified with the ZIP-215 rule (`ed25519-consensus`), whose batch and single verification accept exactly the same signatures. If a batch fails, the stage falls back to verifying each signature individually to find which txs get `SIG`.
- **Pipelining.** Pre-validating block h+1 overlaps `apply` of block h, which overlaps the Merkle commit of block h−1 (see State merkleization). Each stage runs on its own threads and hands off immutable per-block results in height order.
- **Scaling.** Pre-validation scales with cores, and `apply` remains single-threaded per market shard. The system's throughput ceiling is roughly the lower of (pre-validation throughput per core × pre-validation cores) and serial `apply` throughput. Every replica pays the full pre-validation cost, so the ceiling applies to the whole system.

**Deterministic rejections**

Every failure is a recorded outcome, never a silent skip. Replicas must agree on what happened at every position in the log.

| Reason | Code | Visible to |
| --- | --- | --- |
| Decryption failed | `DECRYPT` | Public (the sender is unknown) |
| Bad signature | `SIG` | Public |
| Replayed or stale nonce | `NONCE` | Account |
| Expired against block time | `EXPIRED` | Account |
| Unknown market or wrong epoch | `CONTEXT` | Account |
| Insufficient balance or margin | `FUNDS` | Account |
| Book rule (post-only would cross, etc.) | `BOOK` | Account |


> **Review:** Add a rejection for a duplicate `client_id`. The order index is keyed on `(account, client_id)`, but uniqueness isn't enforced anywhere.

**Determinism rules**

- No wall-clock reads, no randomness, no `HashMap` iteration order, no floats, no threads inside `apply`. Parallelism lives in pre-validation and Merkle hashing, both of which hand results to `apply` or take results from it in a fixed order.
- The only time source is `block.time_ns`.
- Panics are bugs. Arithmetic uses checked or saturating operations with defined outcomes.

## TD I/O boundary

`apply` is pure, but the TD process around it moves a fair amount of data. Every flow crosses the untrusted host, so each one needs its own integrity and confidentiality story. Nothing in this table runs inside `apply`.

| Direction | Flow | Counterparty | Protection | Frequency |
| --- | --- | --- | --- | --- |
| In | `FinalizedBlock` | Sequencer / validators | Commit certificate, hash chain | Every block |
| In | Epoch, snapshot and blinding keys | KMS | Released only after a quote check, encrypted to the TD | Boot, key rotation |
| In | Snapshot | Untrusted storage | AEAD, checked against a signed commitment | Boot only |
| Out | `SignedCommitment` | Replicas, settlement | TD output-key signature | Every block |
| Out | Market data feed | Public relays | Hash committed in `BlockCommitment` | Every block |
| Out | Per-account results and queries | Clients | RA-TLS session | Per order or query |
| Out | Snapshot | Untrusted storage | AEAD with a KMS-released snapshot key | Every N blocks |
| Out | Quote and key registration | KMS, settlement | TDX quote | Boot |

Two rules follow from this:

- A TD serves clients only after it has caught up to the latest certified height. Before that point its book is stale, even though it is correct.
- Output work (hashing, snapshot encryption, feed serialization, session I/O) runs on threads outside `apply`, and is fed immutable per-block change sets. It must never block matching of the next block.

## Matching core

We write a small, single-writer, price-time-priority book rather than adopting a lock-free concurrent crate. Concurrency lives around the book (ingress, crypto, sharding across markets), never inside one. That is what makes replay exact.

**Data structures**

- Per side: `BTreeMap<PriceTicks, Level>`, which has deterministic ordering.
- Per level: a FIFO of resting orders, as an index-linked list over a slab arena (O(1) cancel by handle).
- An order index keyed by `(account, client_id)` using a `BTreeMap` or a deterministic hasher, never the default `RandomState`.

**Order types in the PoC:** Limit (GTC), Market, IOC, PostOnly, Cancel and CancelAll. Self-trade prevention defaults to cancel-taker. FOK, iceberg, stops and reduce-only come later.

**Arithmetic:** prices in integer ticks, quantities in integer lots, notional as `u128`. Fees are basis points with explicit rounding in the maker's favor. All of it is documented, because rounding is consensus-critical.

> **Review:**
> - "Rounding in the maker's favor" is ambiguous. The invariant to state is that the protocol never credits more than it debits (rounding favors the protocol), and a property test should check it.
> - Market orders with `price_ticks` ignored are dangerous in a book no one else can see. Require a protection limit, which effectively makes them IOC-with-limit.

**References to borrow from, not depend on:**

- [orderbook-rs](https://github.com/joaquinbejar/OrderBook-rs): order-type semantics, STP and fee handling. Its lock-free core is the wrong fit for deterministic replay.
- [maslowalex/order_book](https://github.com/maslowalex/order_book): the single-threaded, replay-deterministic shape we want.
- [heykav/matching-engine](https://github.com/heykav/matching-engine): a performance reference for the one-owner-per-book, sharded-worker pattern.
- Phoenix (Ellipsis Labs) and OpenBook v2: deterministic, integer-only on-chain Rust CLOBs. They are coupled to Solana, but are good models for rounding and lot/tick design.

## Outputs and state commitments

Each block produces a chained, TD-signed commitment. Any replica, auditor or settlement contract can check it against the finalized input.

```rust
struct BlockCommitment {
    height: u64,
    block_hash: [u8; 32],        // binds the exact finalized input
    prev_commitment: [u8; 32],
    outcomes_root: [u8; 32],     // Merkle root of fills + rejections, in order
    state_root: [u8; 32],        // Merkle root of books, balances, nonces
    market_data_hash: [u8; 32],  // hash of this block's public feed message (see Market data)
    code_measurement: [u8; 48],  // MRTD/RTMR digest this TD attested to
}
struct SignedCommitment { c: BlockCommitment, sig: Ed25519Sig } // TD output key
```

- **Replica agreement.** Honest replicas produce identical `BlockCommitment` bytes. Any difference is a bug or a compromise, and is detectable by comparing hashes.
- **Settlement.** A settlement contract accepts a checkpoint signed by a TD output key registered via attestation (the Flashtestations/Automata pattern), or by an attestor quorum (Ondo's model). The PoC ships a Rust verifier stub; the contract comes later.
- **Checkpoints.** Settlement need not act on every block. Post a commitment every N blocks, with net balance deltas since the last checkpoint.
- **Privacy.** Public outputs are commitments, plus whatever the settlement layer needs (net transfers). Per-order outcomes go only to the owning account, over its session.

> **Review:**
> - **Single-signer checkpoints (critical).** A checkpoint signed by one TD key is a single point of failure for funds. Require k-of-n replica signatures, ideally from different operators, or add a challenge window before settlement acts.
> - **Proofs leak neighbours.** Clients will get inclusion proofs against `outcomes_root` and `state_root`. The sibling hashes in those proofs cover fills and balances, which are easy to guess: the account set is known and prices and quantities fall in small ranges. Someone could brute-force their neighbours' leaves. Salt each leaf with a blinding value the TD derives from a secret.
> - **`code_measurement` must match across replicas.** If RTMR3 or any runtime-extended register includes instance-specific data, replicas' commitment bytes will differ. Commit only to the measurements that are identical across replicas.

## State merkleization

Every block commits to `state_root` and `outcomes_root`. The hashing that produces them sits directly on the critical path from fill to commitment, and a naive design can cost more than matching itself. The rules below keep it proportional to what changed in each block.

**Requirements**

- **Canonical and history-independent.** The root depends only on the state, never on the order of the updates that produced it. A TD that restores a snapshot and rebuilds its tree must get the same root as one that replayed from genesis. This rules out trees whose shape depends on insertion order (AVL, B-tree or skip-list Merkle trees). Sparse Merkle trees keyed by hashed keys qualify.
- **Incremental.** The cost per block scales with the number of distinct leaves that changed, not with the size of the state.
- **Private proofs.** Sibling hashes must not let a proof holder guess neighbouring leaves (see Leaf blinding).
- **zkVM-friendly.** The same hashing must be affordable inside a future zkVM replay.

**Tree shape**

A binary sparse Merkle tree over 256-bit keys, with path compression: each leaf sits at the shortest prefix that makes it unique, as in Jellyfish or Aptos-style trees. With 1M leaves, a leaf is about 20 levels deep. That gives:

- About 20 hashes of 64 bytes for each updated leaf, in the worst case. Updates in the same block that share a path prefix share hashing.
- Inclusion and non-inclusion proofs of about 20 × 32 bytes.

A 16-ary tree has fewer levels, but hashes more bytes per update (16 children per node) and its proofs are about four times larger. Stay binary unless profiling says otherwise.

`state_root` is a small fixed top level over separate subtrees, so each subsystem can be proven and rebuilt on its own:

```
state_root = H(0x02 || accounts_root || orders_root || markets_root)
```

| Subtree | Key | Leaf value |
| --- | --- | --- |
| Accounts | `H("acct" \|\| account \|\| asset)` | Balance, locked amount |
| Nonces | `H("nonce" \|\| account)` | Nonce high-water mark and window (kept under `accounts_root`) |
| Orders | `H("ord" \|\| market \|\| order_id)` | Account, side, price, remaining qty, priority sequence, flags |
| Markets | `H("mkt" \|\| market)` | Config, next sequence number, status |

Price levels and book ordering are *not* committed separately. They are fully determined by the order leaves (price plus priority sequence), so committing them would only add hashing. The in-memory `BTreeMap` book stays the matching structure, and the tree stores its committed image.

`order_id` is assigned deterministically, as `(height, tx_index)` or a per-market counter. It never comes from the client.

**Hashing**

- Use SHA-256 for both trees. C3 (Sapphire Rapids) CPUs accelerate it with SHA-NI, and the main zkVMs have SHA-256 precompiles. BLAKE3 is faster on a CPU but costs more in a zkVM.
- Domain-separate leaves and internal nodes (`0x00 || …` for leaves, `0x01 || left || right` for internal nodes) to prevent second-preimage attacks on the tree.
- Rough budget, to be confirmed in M1: on the order of 100 ns per 64-byte hash with SHA-NI gives about 2 µs per changed leaf in the worst case. At 100k leaf changes per second, that is about 0.2 of a core.

**Keeping the per-block cost small**

- **Hash once per block, not once per operation.** `apply` records a change set: the final value of each touched key at the end of the block. The tree is updated from that set once, so a leaf written ten times in a block is hashed once.
- **Churn nets out.** An order that is placed and cancelled, or fully filled, within the same block never reaches the tree. This matters for market makers who cancel and replace quotes.
- **Pipeline the commit.** The tree is owned by a commit worker, which consumes change sets in height order. Matching of block h+1 overlaps with hashing of block h. Fills and per-order results can go to clients as soon as `apply` returns. Only the `SignedCommitment` waits for the root. The tree is a pure function of the change-set sequence, so pipelining does not affect determinism.
- **Keep everything in memory.** Host disk is untrusted and slow, so the tree is never disk-backed. At 1M leaves the tree is roughly 2M nodes, a few hundred MB including pointers.
- **Rebuild on restore.** Snapshots store leaves, not internal nodes. A restore bulk-builds the tree from sorted leaves: about 2M hashes, well under a second, and parallelizable because the result doesn't depend on build order. The rebuilt root must equal the root in the snapshot's signed commitment.

**Outcomes root**

`outcomes_root` is a plain binary Merkle tree over the block's ordered outcomes (fills and rejections). It is rebuilt from scratch each block in O(k) for k outcomes, and never persisted. Owners get inclusion proofs for their own outcomes.

**Leaf blinding**

Leaf values have little entropy: balances, prices and quantities are easy to guess. So every leaf hash includes a blinding value:

```
leaf_hash = H(0x00 || key || blind || value)
blind     = PRF(blinding_key, key || version)
```

- `version` changes whenever the leaf changes, so an observer can't tell that an unchanged value was written back.
- `blinding_key` must be identical across replicas, and it must survive restarts and upgrades. It is a long-lived KMS-released secret, separate from the epoch keys, because re-blinding the whole tree whenever an epoch rotates would cost a full rebuild.
- Auditors and zk replay need `blinding_key` to recompute roots. That is another reason to control who receives it.

**Frequency knob**

If per-block `state_root` computation turns out to be too costly at peak load, compute `state_root` every K blocks and keep `outcomes_root` every block. The chained `outcomes_root` still catches most divergence at the height where it happens. Default to K = 1 and change it only on the evidence of the M5 numbers.

## Market data

The book must be visible from outside to support price discovery, but order-level privacy is the point of the system. What is published is a deliberate disclosure policy, not whatever the implementation happens to expose.

**Disclosure levels**

| Data | Public? | Notes |
| --- | --- | --- |
| Individual orders (L3) | Never | Only inside the TD, and to the owning account |
| Aggregated depth per price level (L2) | Yes, subject to policy | In thin markets, a level changing by one order's size reveals that order |
| Trades (price, size, aggressor side) | Yes | Needed for marks and charts |
| Best bid/offer, last price | Yes | Derived from the above |
| Account identities | Never | Not even in trade prints |

The mitigations for L2 leakage are configurable per market: publish only the top N levels, bucket or round quantities, or publish depth every k blocks instead of every block. The PoC publishes full L2 every block and measures what it reveals; the production policy comes later.

**Mechanism: a pushed, verifiable feed**

The feed is a deterministic output of `apply`. For each block it contains L2 deltas and trades, plus a full L2 image every M blocks. Each replica serializes the same message and puts its hash in `BlockCommitment.market_data_hash`. The TD pushes the message to an untrusted relay tier outside the TD, which handles fan-out (websockets, a CDN) and history.

- **Verifiable.** Relays cannot alter data without breaking the hash in a signed commitment, and consumers can check any relay against any replica.
- **Small attack surface.** There is no public, unauthenticated query API inside the TD. Scaling to many subscribers happens entirely outside it.
- **Gap detection.** Messages are sequenced by height. A late joiner fetches the latest full image from a relay and applies deltas from there.
- **Granularity.** Per block is the finest possible granularity, because matching happens per block.

Private data works the other way: pulled, authenticated and attested. Open orders, balances, fills and nonce state are served by the TD over the account's RA-TLS session. So public data is pushed and verifiable, and private data is pulled and attested.

## Attestation and key management

A TD proves what it is running before it gets any secret. Keys are released per epoch, by policy, and never to an unapproved measurement.

**Keys a TD holds**

| Key | Generated | Purpose | Bound to quote? |
| --- | --- | --- | --- |
| Output signing key | Inside the TD at boot | Signs `BlockCommitment`s | Yes, its hash is in REPORTDATA |
| TLS key | Inside the TD at boot | RA-TLS for client sessions | Yes, hashed with the output key |
| Epoch decryption key | Released by the KMS after attestation | HPKE decryption of envelopes | No; released only to attested TDs |

**Boot and key-release flow**

1. The TD generates its output and TLS keys, then requests a quote with `REPORTDATA = SHA-512(output_pk || tls_pk || nonce)`, via configfs-tsm (`/sys/kernel/config/tsm/report`).
2. The KMS verifies the quote with [dcap-qvl](https://docs.rs/crate/dcap-qvl/latest), then applies policy:
    1. MRTD and RTMR0–3 match an approved measurement set.
    2. The TD DEBUG attribute is off.
    3. TCB status and advisories are within the allowed set.
    4. REPORTDATA matches the presented keys.
3. On success, the KMS releases the current epoch key, encrypted to the TD, and registers `output_pk` as a valid signer for that measurement.

**PoC versus later**

- PoC: a single KMS process with a static policy file.
- Later: an attestor quorum with threshold key generation and release. Approving a new measurement is a quorum-signed policy update.

**Platform notes (GCP)**

- Use GCP confidential VMs with Intel TDX (C3 family); confirm zone availability before provisioning.
- Measurements must be reproducible. Build the guest image deterministically and publish expected MRTD and RTMR values with each release.
- Fetch collateral over verified TLS from a PCCS or Intel PCS, and treat collateral freshness as part of policy.

> **Review:**
> - The client SDK must verify TD quotes too (`dcap-qvl` in `client/`) for RA-TLS to mean anything. Reconnecting to another replica means re-attesting.
> - The PoC KMS is a single point of trust for every epoch key. Moving to threshold release (Signet) narrows both the single-TD and forward-secrecy risks, so it's worth scheduling earlier than "later".

## Replicas, replay and recovery

The finalized block log is the source of truth. Any TD holding the epoch keys can rebuild state from genesis or from a snapshot.

- **Replicas.** Run two or more TDs, ideally in different zones, all consuming the same block stream. One is designated to serve client sessions; the others verify. Commitments are compared per block.
- **Snapshots.** Every N blocks, a TD writes an encrypted snapshot (state plus the `BlockCommitment` it matches) to untrusted storage. A restarting TD loads the snapshot, checks its `state_root` against the signed commitment, and replays from there.
- **Divergence.** If replica commitments differ at some height, halt output signing and alert. Replaying from the last agreed snapshot on a fresh TD identifies the faulty replica.
- **Upgrades.** A new code measurement gets its own output key and epoch-key release. The switchover is a height announced in advance through a finalized block, so every replica flips at the same point.
- **Auditing.** Auditors holding a key epoch can replay the log offline. Later, the same replay can run in a zkVM to produce proofs per batch.

> **Review:**
> - **No forward secrecy (critical).** The ciphertext log is kept forever, and epoch keys are fixed and shared with auditors. A future TDX break or a leaked auditor key would reveal all order history. Decide on a privacy lifetime and design rotation to match. Letting auditors replay the log also contradicts the goal that order contents are "visible only inside attested TDs". Either auditors replay inside a TD, or the goal should name them.
> - **Snapshot key.** TDX has no SGX-style sealing, so snapshots need a KMS-released snapshot key that survives upgrades. A new measurement can't decrypt old snapshots unless the KMS hands the key across.
> - **Replay across upgrades.** Replaying history needs version-aware code: old code before the switch height, new code after it. Any state format migration must itself be deterministic.
> - **Correlated failures.** Replicas in different zones still share one cloud and one operator. That's fine for the PoC, but it matters for any k-of-n trust argument.

## Persistence, restarts and upgrades

TDs restart during normal operation. Code upgrades are one reason; GCP host maintenance is the other. TDX confidential VMs cannot be live-migrated, so maintenance events stop the VM. Plan for restarts the operator does not schedule.

**What survives a restart**

| State | Survives? | How it comes back |
| --- | --- | --- |
| Book, balances, nonces | Yes | Snapshot plus replay of later blocks from the finalized log |
| Merkle tree | No | Rebuilt from snapshot leaves; root checked against the signed commitment |
| Output and TLS keys | No | Generated fresh at boot and re-registered via attestation |
| Epoch, snapshot and blinding keys | Yes (KMS) | Released again after re-attestation |
| Client sessions | No | Clients reconnect and re-verify the TD's quote |
| Block log | Not held by the TD | Stored by the sequencer or validators |

Persistence is therefore just snapshots. The log already lives with the validators, and every secret can be re-obtained from the KMS.

**Snapshots**

- Taken at a block boundary every N blocks, from that block's immutable change-set image, and encrypted and written by a background worker. N trades snapshot I/O against replay time on restart.
- Encrypted with an AEAD under a KMS-released snapshot key. The AAD binds the height, `state_root` and snapshot format version.
- The host can serve an old snapshot. That is safe, because the TD replays forward from it. But the TD must not serve clients until it reaches the latest certified height (see TD I/O boundary).
- The snapshot key is released per measurement policy, and must also be released to approved *successor* measurements so upgrades can read old snapshots.

**Restart without downtime**

With two or more replicas, a restart is a failover:

1. The serving role moves to a caught-up replica.
2. Clients reconnect and re-attest.
3. The restarted TD attests, gets keys, restores, replays, and rejoins as a verifier.

Recovery time is snapshot load plus tree rebuild plus replay of up to N blocks. M3 measures it.

**Code upgrades (blue/green)**

1. A finalized block announces the new measurement and a switch height H.
2. TDs with the new measurement boot early, attest, receive keys, restore a snapshot, and replay in shadow mode. They compute commitments but do not sign them as primary.
3. At height H, the new TDs become primary and the old TDs stop signing.
4. The new code must read the old state and snapshot formats, or apply a deterministic migration at H. A migration counts as part of block H's state transition, and its result is visible in that block's `state_root`.

Replaying history across an upgrade needs each version's code for its own height range. Tagged releases, with their published measurements, are the replay record.

**Registration cost**

Each boot creates a new output key, which settlement must learn about. With on-chain quote verification (Automata), every restart costs an on-chain transaction. That favors registering keys through an attestor-quorum signature, or later a stable output key that the KMS releases per measurement, so a restart does not change the signer.

## Repo layout

Use one Cargo workspace. The deterministic crates have no I/O dependencies, so they can be tested, fuzzed and later run in a zkVM unchanged.

```
verified-tee-order-book/
  crates/
    # Test and measurement harness (implementation plan, chunk 0)
    detrand/      # deterministic PRNG, integer-only distributions
    workload/     # seeded workload generator + canonical workload log
    replay/       # replay runner, per-height digests, first-divergence diff
    stagetrace/   # per-stage timestamps, latency histograms
    loadgen/      # open-loop load generator
    faults/       # deterministic fault injection
    harness/      # `vtob` CLI
    # System
    types/        # wire formats, canonical encoding, hashing (no I/O)
    book/         # matching core (no I/O, no_std-friendly)
    state/        # apply(state, FinalizedBlock) -> outputs; balances, nonces, change sets
    merkle/       # sparse Merkle tree, bulk build, proofs, leaf blinding (no I/O)
    lightclient/  # commit-certificate + validator-set verification
    crypto/       # HPKE envelope, signatures, domain separation
    sequencer/    # single-validator block producer (PoC), ingress API
    td-node/      # TD binary: stream in, apply, sign, snapshot, serve sessions
    attest/       # configfs-tsm quote generation, REPORTDATA binding
    kms/          # dcap-qvl verification, policy, epoch-key release
    client/       # order signing + encryption SDK
    feed/         # market-data relay: fan-out, history, gap fill (untrusted)
  image/          # reproducible TD guest image build + expected measurements
  tests/          # replay equivalence, cross-replica, property tests
  fuzz/           # cargo-fuzz targets
  bench/results/  # recorded measurements, per chunk
```

**Key dependencies**

| Need | Crate | Notes |
| --- | --- | --- |
| Encoding | `borsh` or `bincode` | Pick one, freeze the format, never use serde_json on the hot path |
| Hashing | `sha2`, `blake3` | SHA-2 where hardware or quotes require it |
| Signatures | `ed25519-dalek` | Batch verification for certificates |
| Envelope encryption | `hpke` | X25519 + ChaCha20-Poly1305 |
| Quote verification | `dcap-qvl` | Pure Rust, SGX and TDX |
| Consensus (later) | Malachite | Reuse its certificate verification in `lightclient` |
| Async I/O (outside `state`) | `tokio` | Never inside `apply` |
| Property tests | `proptest` | Replay and invariant tests |

## Milestones and acceptance tests

Build outside the TEE first, behind traits for quote generation and key release, then move onto TDX. Each milestone has a test that must pass before the next one starts.

1. **M1: Deterministic core.** Build `types`, `book` and `state`, plus a mock light client.
    - Acceptance: replaying the same 1M-order log twice, and in two processes, yields identical `state_root` at every height. Property tests hold: no crossed book, conserved balances, monotonic nonces. A tree bulk-built from a snapshot's leaves has the same root as one maintained incrementally. A benchmark reports merkleization cost per block at 10k, 100k and 1M leaf changes per second.
2. **M2: Crypto and inputs.** Add HPKE envelopes, order signatures, deterministic rejections, and a single-validator sequencer emitting `FinalizedBlock`s.
    - Acceptance: tampered, replayed, expired and undecryptable inputs each produce the expected recorded rejection. A block with a bad certificate halts processing.
3. **M3: Commitments and replicas.** Add signed `BlockCommitment`s, snapshots, and two replicas plus a divergence checker.
    - Acceptance: killing a replica and restoring from a snapshot reaches the same commitments. Injected nondeterminism is caught at the first divergent height. A blue/green switch at an announced height produces no gap in commitments. Recovery time is reported. The market-data feed hashes match `market_data_hash` across replicas.
4. **M4: TDX on GCP.** Build a reproducible guest image, configfs-tsm quotes, a dcap-qvl KMS with policy, and epoch-key release.
    - Acceptance: a TD with a modified binary, or with DEBUG on, is refused a key. Published expected measurements match the running TD's quote.
5. **M5: Latency and load.** Run the client SDK and load generator end to end.
    - Acceptance: report p50, p99 and p99.9 for order-to-ack and order-to-final, and throughput, on GCP TDX against a non-TDX baseline. There is no fixed target yet; the goal is real numbers.
6. **M6: Malachite.** Replace the single validator with a small Malachite validator set.
    - Acceptance: no changes to `state` or `book`. Validator-set rotation is verified by the TD.

## Open questions

- [ ] Anti-spam envelope: account signature (simple, leaks identity to validators), fee proof, or anonymous rate-limit tokens?
- [ ] Client acks: pre-confirmation at proposal time, or ack only at finality?
- [ ] Settlement target for the first checkpoint verifier: which chain, and on-chain quote verification (Automata) or an attestor-quorum signature?
- [ ] Canonical encoding: borsh or bincode?
- [ ] TD guest image: build our own reproducible image, or start on dstack and replace it later?
- [ ] Epoch key rotation cadence, and whether old epochs are kept for auditors.
- [ ] TCB recovery playbook: what happens to live TDs when Intel downgrades a platform's TCB status.
- [ ] Where Signet fits: threshold key release for epoch keys as the first integration point.


> **Review — suggested answers:**
> - **Encoding:** borsh. It is specified and designed to be canonical; bincode's defaults vary by version. Either way, reject trailing or non-canonical bytes when decoding.
> - **Client acks:** ack only at finality for the PoC. Pre-confirmations add a trust story you don't need yet.
> - **Guest image:** start on dstack to reach M4 faster, but only if it still produces reproducible, publishable measurements.
> - **Signet:** threshold epoch-key release is the right first integration point. Do it early (see Attestation).
