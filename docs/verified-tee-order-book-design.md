# Verified TEE Order Book — Design & PoC Bootstrap

Sep 30, 2026 · Paul O'Leary

## Summary

We are building a private, verifiable limit order book. Matching runs inside Intel TDX trust domains (TDs) on GCP. Ordering happens outside the TD, over encrypted orders: a sequencer collects orders into signed batches (each notary can too, as a fallback), and a BFT set of notaries running Malachite orders batch digests while guaranteeing the batch data is available. Every TD replica consumes the same finalized, sequenced input and deterministically produces the same fills and state commitments.

The PoC starts with a notary set of one. The TD code verifies commit certificates from day one, so moving to a real Malachite notary set changes operators, not TD code.

**Goals for the PoC**

- Deterministic matching: the same input log always yields byte-identical fills and state roots, across replicas and restarts.
- Order privacy: order contents are visible only inside attested TDs, never to the sequencer, notaries or host.
- Verifiable outputs: each batch produces a state commitment signed by a TD key that is bound to a TDX quote.
- Consensus-ready inputs: the TD accepts only blocks carrying a valid commit certificate from a pinned notary set.
- Latency before throughput: order-to-final latency (p50 and p99, including cancels) is the headline metric, measured end to end on GCP TDX. Throughput must comfortably exceed expected load, but is not maximized at latency's expense.
- Compact transactions: every byte of an envelope is paid for in block size, bandwidth and propagation time, so the wire format is as tight as the trust model allows.

**Non-goals for the PoC**

- A production multi-notary deployment (the interfaces must support it; operating it comes later).
- Settlement contracts beyond a minimal verifier stub.
- The rest of perps: margin, oracle marks and liquidation are built (perps plan, chunks P1–P3); funding and the later chunks are not ([perps plan](verified-tee-order-book-perps-plan.md)).
- ZK proofs of batches (the replayable log keeps this path open).
- Censorship resistance beyond noting where forced inclusion plugs in.

## Architecture

Ingress, ordering, execution and authorization are separate roles. Batch producers (a sequencer, and every notary) collect ciphertexts into signed batches; notaries store batch data and order batch digests; TDs decrypt and match; attestors decide which code gets keys. Notaries and attestors may be run by the same operators, but the roles stay logically distinct.

```mermaid
flowchart LR
  C[Clients<br/>sign, then encrypt orders] -->|Envelopes| P[Sequencer<br/>receipts, signed batches]
  C -.->|Fallback: direct submission| V
  P -->|Batches, pushed to every notary| V[Notaries<br/>store batches, order digests, finalize blocks]
  O[Oracles and deposit attestors] -->|Signed inputs| V
  V -->|FinalizedBlock + batch data| T1[TD replica A<br/>verify, decrypt, match]
  V -->|FinalizedBlock + batch data| T2[TD replica B<br/>verify, decrypt, match]
  K[Attestors / KMS<br/>approve measurements, release epoch keys] -->|Epoch key after quote check| T1
  K -->|Epoch key after quote check| T2
  T1 -->|Signed BlockCommitment| X[Settlement / verifiers]
  T2 -->|Signed BlockCommitment| X
  T1 -->|Per-order results over RA-TLS| C
```

**Data flow for one order**

1. The client signs the order, encrypts it, and submits the envelope to the sequencer (or, as a fallback, to any notary).
2. The sequencer adds the envelope to its next batch (every 20 ms), signs the batch, pushes it to every notary, and returns a receipt to the client. TD replicas fetch each batch from the notaries as it arrives.
3. Notaries store the batch. A proposer references pending batches by digest, and notaries vote only for blocks whose batches they hold. The block is finalized with a commit certificate.
4. Every TD replica checks the certificate and the batch data against its digests, then decrypts, validates and matches, in block order. Pre-validation has usually already run as the batch streamed in.
5. Each replica emits the same signed `BlockCommitment`. The owning client receives its fill or rejection privately.
6. Settlement consumes periodic checkpoints signed by an attested TD key.

## Trust and threat model

The system is correct if a TD runs approved code on genuine TDX hardware and more than two-thirds of notary voting power is honest. Encryption provides privacy only; authenticity always comes from signatures. Ordering and data availability rest on the notaries and do not depend on TDX; order privacy and output integrity rest on TDX, the guest image and the KMS.

The parties table, the TDX threat model, the key inventory, a compromise matrix and the gaps between today's testnet and the production target are in the [trust assumptions doc](verified-tee-order-book-trust.md).

## Wire formats

There are four layers: a signed order, an encrypted envelope around it, a signed batch of envelopes from a batch producer, and a block of batch digests finalized by consensus. Orders are sign-then-encrypt, so neither batch producers nor notaries can read or alter them. Serialization is canonical borsh, with no maps or floats (see Encoding and hashing). The `types` crate is the source of truth for every layout, and size tests pin the byte counts given here.

**1. Signed order (plaintext, only ever seen inside a TD)**

```rust
struct Order {                          // at most 36 bytes
    account: u32,                       // index into the account registry
    nonce: u64,                         // replay protection; also this order's ID
    expiry_height: u32,                 // last block height at which the order may execute
    body: OrderBody,
}
enum OrderBody {                        // 1-byte tag
    Place {                             // 19 bytes
        market: u16,
        side_kind: u8,                  // side (1 bit) | Limit, PostOnly, Ioc, Market (2 bits) | STP mode (2 bits) | reduce-only (1 bit)
        price_ticks: u64,               // limit price; protection limit for Market
        qty_lots: u64,
    },
    Cancel { target: OrderId },         // 9 bytes: Nonce(u64) | Channel { channel: u32, seq: u32 }
    CancelAll { market: u16 },          // 2 bytes
}
struct SignedOrder { order: Order, sig: Ed25519Sig }   // at most 100 bytes
```

The signature covers the canonical encoding of `Order` plus a domain separator naming the chain ID. That binding stops cross-deployment replay; the market is inside the signed body.

Choices that keep the order small:

- **Account index, not public key.** `account` is a 4-byte index into an account registry, maintained by `RegisterAccount` and `RotateKey` txs. Pre-validation looks up the signing key in the registry as of the start of the block, so it stays stateless within the block (see Pre-validation). This saves 28 bytes over a 32-byte key or key hash.
- **The nonce is the order ID.** Clients cancel by nonce, so there is no separate `client_id`. Orders sent on an order channel are identified by `(channel, seq)` instead, so a cancel's target is an `OrderId` that covers both.
- **Expiry by height.** `expiry_height` bounds how long a delayed order can still execute, in 4 bytes. Block time is still available to the book for anything that needs a clock.
- **Price and quantity stay `u64`.** `u32` would save 8 more bytes but would constrain tick and lot ranges per market.

> **Review:** Strictly increasing nonces force clients to submit one order at a time. The proposer can't read orders, but it can still put nonce 6 ahead of nonce 5 within a block, and then 5 fails with `NONCE`. That hurts market makers. Consider a nonce window or bitmap (for example, accept any unused nonce within `[high − W, high + W]`).
>
> *Resolved:* account nonces and channel sequence numbers both use a 64-wide window: any unused number above `high − 64` is accepted, and jumping ahead is allowed (see State machine).

**2. Encrypted envelope (what batch producers and notaries see)**

```rust
struct Envelope {                       // 150 bytes
    key_epoch: u16,
    enc: [u8; 32],                      // HPKE encapsulated key
    ciphertext: [u8; 116],              // SignedOrder padded to 100 bytes, plus 16-byte tag
}
```

Clients encrypt a `SignedOrder` to the epoch public key using HPKE (DHKEM P-256, HKDF-SHA256, ChaCha20-Poly1305). The KEM is P-256, not X25519, because the epoch key is a threshold scalar that custodians generate by DKG and TDs reconstruct from shares, and X25519's clamping breaks that ([custody](verified-tee-order-book-custody.md)). The envelope header (`key_epoch`) and the chain ID are the AAD, so they are authenticated. Every order type pads to the same 100-byte plaintext, so size does not leak the order type. With the 1-byte `Tx` tag and a 65-byte encapsulated key, an order costs **184 bytes** in a block, before anti-spam (151 with X25519).

> **Review:**
> - Put the envelope header (`key_epoch`, chain ID) in the HPKE AAD or info so the outer fields are authenticated, not only the inner `Order.key_epoch`.
> - A padded `SignedOrder` is essentially fixed-size, so one size class is enough.
> - Clients need an authenticated way to get the epoch public key, such as a KMS signature or a copy in a finalized block. Define a grace window so orders encrypted to epoch e−1 still land after a rotation.
>
> *Resolved:* the header is authenticated as AAD, there is one size class, and the inner `key_epoch` is gone.

**Envelope size**

Every byte per order is paid for in block size, leader bandwidth, propagation time and notary hashing, so envelope size directly affects latency (see Ingress, ordering and data availability). The per-order HPKE envelope above keeps the original trust model. Order channels (below) go further:

| Option | Bytes per order in a block | Per-order crypto in the TD | Anti-spam | What notaries learn |
| --- | --- | --- | --- | --- |
| Original draft (32-byte keys, `u64` fields, separate `client_id`) | ~300–400 | X25519 + Ed25519 | Open | Depends on the anti-spam choice |
| **Per-order HPKE** (above): the fallback path | 184 | P-256 + Ed25519 | Per-IP limits at notary endpoints | Nothing beyond arrival metadata |
| **Order channel, signed orders**: the primary path | 113 | ChaCha20-Poly1305 + Ed25519 | Per-channel limits at the sequencer | Nothing, if headers are blinded; otherwise which orders share a channel |
| Order channel, unsigned orders: an option | 49 | ChaCha20-Poly1305 only | Per-channel limits at the sequencer | As above |

At the 60,000-tx blocks measured for Malachite, those are 18–24 MB, 9.1 MB, 6.8 MB and 2.9 MB per block.

**Order channels**

An order channel (a *channel* for short) is a symmetric key that one account sets up once, through the log, and then uses to seal many orders. It is the TLS or WireGuard pattern of one asymmetric handshake followed by cheap symmetric encryption, with one difference: the handshake is a finalized transaction, so every TD replica, and any auditor replaying the log, derives the same key. A key negotiated directly with one TD would exist only in that replica, and replay could not reproduce it.

A channel is not a network connection: it survives reconnects, sequencer failover and TD restarts, and can be used over any number of connections. It is not a login: the account key still signs every order. An account can hold several channels at once (for example, one per trading process) and can rotate them.

Each TD replica holds, per channel:

| Field | Meaning |
| --- | --- |
| `id: u32` | Assigned by the TD, sequentially, so IDs never collide |
| `account` | The one account the channel belongs to |
| `key` | 32-byte channel key. Secret: excluded from `state_root`, included in encrypted snapshots |
| `seq` window | Which sequence numbers have been used |
| `expires_at` | A block height, capped by policy |

Lifecycle:

1. **Open.** The client submits an `OpenChannel` account operation, HPKE-encrypted to the epoch key, so neither the sequencer nor notaries learn which account opened it. When it finalizes, every replica derives the channel key from the HPKE exchange (as an HPKE exported secret), assigns the next ID, and records the channel. The client learns its ID through its private results from the TD. The channel is usable from the next block, like every other change to pre-validation's key context.
2. **Use.** Each order is sealed with the channel key and signed by the account key.
3. **End.** A `CloseChannel` tx, or one of the collection rules below. Replicas then delete the key.

```rust
// Account operations travel in their own envelope class: 176-byte padded
// plaintext, 259-byte envelope. They are rare, so size matters little, and
// notaries learn only that some account operation happened.
struct AccountOpEnvelope { key_epoch: u16, enc: [u8; 32], ciphertext: [u8; 192] }
struct AccountOp {                      // at most 173 bytes; only ever seen inside a TD
    account: u32,
    nonce: u64,                         // shares the account's nonce space with per-order HPKE orders
    body: AccountOpBody,
    sig: Ed25519Sig,                    // account key, over the fields above, key_epoch and the HPKE enc
}
enum AccountOpBody {
    OpenChannel { ingress_pk: Ed25519Pk, expires_at: u32 },  // channel key derives from this envelope's enc
    CloseChannel { channel: u32 },
    RotateKey { new_pubkey: Ed25519Pk, possession: Ed25519Sig },  // closes all of the account's channels
    Withdraw { asset: u16, amount: u64, destination: [u8; 32] },
}
struct ChannelEnvelope {                // 112 bytes
    channel: u32,                       // header may be blinded by the sequencer (see below)
    seq: u32,                           // AEAD nonce, replay protection and order ID
    ciphertext: [u8; 104],              // ChannelOrder (88 bytes) plus 16-byte tag
}
struct ChannelOrder {                   // 88 bytes; the account comes from the channel
    expiry_height: u32,
    body: OrderBody,                    // Cancel targets (channel, seq)
    sig: Ed25519Sig,                    // account key, over chain ID, channel, seq and body
}
```

The AEAD uses the channel key, `seq` as its nonce, and the chain ID, `channel` and `seq` as AAD. The TD accepts any unused `seq` within a window, not only the next one, so a proposer reordering two orders in a block can't cause spurious rejections.

**Ingress authentication.** The TD gives the sequencer each new channel's `(id, ingress_pk)`, signed with its output key. Clients authenticate their connections to the sequencer by signing a challenge with the ingress key, and the sequencer accepts a channel's envelopes only over that channel's authenticated connections. The sequencer can therefore rate-limit per channel without learning the account or holding the channel key. And a `DECRYPT` failure under a channel is attributable to its owner (given an honest sequencer), so the TD can close the channel. Without this, anyone could send garbage under a victim's channel ID. Notary endpoints can't authenticate channels, so they rate-limit per IP, and failures on that path are not attributed.

**Header blinding (optional).** The sequencer already sees connection metadata, so channel IDs tell it nothing new. Notaries, however, would see `(channel, seq)` on every order and could link a channel's orders. To prevent that, the sequencer XORs each header with a pad derived from a header key it shares with the TDs and the order's position in its batch: `PRF(header_key, producer, batch seq, index)`. Notaries see 8 fresh random bytes per order; the TD knows the position and removes the pad before looking up the key. This costs no bytes and one PRF evaluation per order. The header key comes from the KMS, which is one more reason to run the sequencer in a TD. Notaries' own batches are not blinded, so clients on the fallback path who care about linkage use per-order HPKE envelopes.

**What channels change:**

- **Size and cost.** 113 bytes instead of 184, and no HPKE decapsulation per order. Measured in chunk 5 (Apple M4, one core): opening a per-order HPKE envelope cost 57 µs with X25519, and costs 171 µs with P-256 (chunk 13); a channel envelope costs 0.6 µs, with signatures at about 7–8 µs each when batch-verified. Pre-validation runs at about 157k channel orders/s per core against 5k per-order P-256 envelopes (15k with X25519). A faster P-256 implementation than RustCrypto's (aws-lc-rs, say) would narrow the gap on the fallback path.
- **Anti-spam.** Per-channel limits at the sequencer, on authenticated connections. Only `OpenChannel` needs a fee or rate token, and it is a low-frequency tx.
- **Key lifetime.** A leaked channel key exposes that channel's orders, not an epoch's, and only until the channel ends (see Channel lifecycle and collection).
- **Fallback.** Per-order HPKE envelopes remain valid everywhere, for clients without a channel and on the notary path.

**Channel lifecycle and collection**

Channels are per-account state held in every replica and every snapshot, at about 100 bytes each. They must end, for four reasons:

- **State size.** Without collection the channel table only grows, and anyone who can open channels cheaply can grow it on purpose.
- **Key exposure.** A leaked channel key exposes everything sent on the channel until it closes.
- **Sequence space.** `seq` is a `u32`. At 10k orders/s on one channel it is exhausted in about 5 days.
- **Account compromise.** If an account rotates its key because it was compromised, its channel keys may be compromised too.

A channel ends at the first of these:

| Rule | Trigger | Default |
| --- | --- | --- |
| Hard expiry | Height reaches `expires_at`, which the client requests and policy caps | At most 24 hours of blocks |
| Idle timeout | No order on the channel for N blocks; cleans up after clients that crash or vanish | 1 hour of blocks |
| Explicit close | `CloseChannel` from the owner | — |
| Key rotation | `RotateKey` closes all of the account's channels, since rotation is the compromise-recovery path | — |
| Sequence exhaustion | The channel's `seq` window nears 2³² − W | — |

In addition, an account may hold at most 16 open channels. An `OpenChannel` beyond the limit is rejected rather than evicting an existing channel, so a client never loses a live channel by surprise. Together with the cost of registering an account and the fee or rate limit on `OpenChannel`, this bounds the channel table. The defaults are policy parameters, changed by system txs like other market configuration.

Mechanics:

- **Deterministic.** Every rule is a function of the log and block heights, never wall clocks, so every replica removes the same channels at the same height. Collection runs inside `apply`, at the start of each block.
- **Cheap.** An index keyed by expiry height makes hard expiry O(expiring channels). For the idle timeout, each order updates the channel's last-used height, and a sweep every K blocks closes idle channels, so orders don't maintain a second index.
- **Committed.** Channel metadata (ID, account, expiry, last-used height, `seq` high-water mark) lives in a channels subtree of `state_root`, so snapshots and replicas verify it. The key stays out of the root, and is included in encrypted snapshots.
- **Orders on a closed channel** are rejected with `CHANNEL`.
- **Resting orders outlive their channel.** They belong to the account. Channel IDs are never reused, so `(channel, seq)` stays a unique order ID, and such orders can still be cancelled through another channel or the fallback path.
- **The sequencer is told about closures** through the same TD output that delivers new ingress keys, and drops the ingress key.
- **Clients renew make-before-break:** open the replacement before the old channel expires. A channel is usable from the next block after it opens, so a few blocks of overlap avoids any gap.

**Unsigned channel orders** drop the 64-byte signature and rely on the channel AEAD for authenticity. That gives 49 bytes and about a microsecond of per-order crypto. The cost is independent verifiability: anyone holding the channel key, including the TD and any auditor given it, could produce an order that authenticates as the account, so an auditor could no longer check each order's authorization without trusting the TD. With batches streaming to the TDs and pre-validated on arrival, signature checks finish before finality as long as there are enough cores: about 1–3 cores at 110k tx/s with batch verification. They cost cores, not latency. So signatures stay, unless measurements show pre-validation can't keep pace.

**Decision:** order channels with signed orders are the primary format. Per-order HPKE envelopes are the fallback. Header blinding and the lifetime cap are open (see open questions).

**Cryptographic construction** (the `crypto` crate, chunk 5)

- **HPKE:** RFC 9180 base mode with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305, checked against the RFC's §A.5.1 test vector. (Chunk 5 used X25519, §A.2.1; TDs' one-time wrapping keys still do.) The `info` string names the envelope class and chain (`vtob/v1/hpke/order` or `vtob/v1/hpke/account-op`, followed by the chain ID). The AAD is the key epoch and chain ID.
- **Channel key:** exported from an `OpenChannel` envelope's HPKE context under `vtob/v1/channel-key`, so client and TD derive it independently.
- **Channel envelopes:** ChaCha20-Poly1305 under the channel key, with nonce = `seq`, and the chain ID, channel and `seq` as AAD. A ciphertext can't be moved to another channel or position.
- **Signatures:** Ed25519 with ZIP-215 rules (`ed25519-consensus`), including its edge cases: small-order and non-canonically encoded points are accepted, and non-canonical scalars are rejected, identically in single and batch verification.

**Encoding and hashing**

- **Canonical borsh.** Decoding rejects trailing bytes, unknown enum tags and invalid packed fields (`side_kind`'s reserved bits). Lists that must be sorted are checked: certificate signatures and deposit attestations by index, and notary keys for uniqueness. Fixed-size plaintexts are zero-padded, and non-zero padding is rejected. Every accepted encoding re-encodes to the same bytes.
- **Domain separation.** Every hash and every signed message is tied to one of a fixed set of domains (order, channel order, account op, batch header, block, vote, commitment, Merkle leaf and node, and so on). Signed messages are `len || tag || chain_id || borsh(payload)`. With SHA-256, hashes are `H(len || tag || data)`. With BLAKE3, each domain uses keyed mode with a key derived once from its tag, which keeps a 64-byte Merkle node to a single compression.
- **Ordered trees.** `data_root` and `outcomes_root` are ordered binary Merkle trees with RFC 6962's shape: an unpaired last node is promoted, not duplicated, so every list has a distinct root. Leaves and internal nodes use different domains. The sparse state tree is separate (see State merkleization).
- **Protocol hash.** All hashing goes through one alias in the `types` crate, `ProtocolHash`: SHA-256 by default, BLAKE3 behind a feature. Golden vectors are kept for both. SHA-256 is the recommended choice; the spike found no meaningful performance difference (see open questions).

**3. Batch (what batch producers emit)**

```rust
struct BatchHeader {
    producer: u16,                  // 0 = the sequencer; otherwise notary index + 1
    seq: u64,                       // contiguous per producer
    prev: [u8; 32],                 // hash of this producer's previous header
    data_root: [u8; 32],            // Merkle root over the batch's txs, in order
    count: u32,
    sig: Ed25519Sig,                // producer's signature over the fields above
}
struct Batch { header: BatchHeader, txs: Vec<Tx> }
// Tx = Order(Envelope) | ChannelOrder(ChannelEnvelope) | AccountOp(AccountOpEnvelope)
//    | RegisterAccount | Deposit | Admin (market config, channel policy)
//    | OracleUpdate | NotarySetChange
```

Each producer's batches form a hash chain, so a producer that signs two different batches with the same `seq` has equivocated, and the two headers are the proof. `data_root` is a Merkle root, so a client can be given an inclusion proof for its envelope (see Receipts).

**4. Malachite-shaped block (the TD's only input, with the batch data it references)**

```rust
struct Block {
    height: u64,
    prev_hash: [u8; 32],
    time_ns: u64,                   // BFT time
    notary_set_hash: [u8; 32],
    batches: Vec<BatchRef>,         // data and signed headers travel separately
}
struct BatchRef {                   // 42 bytes
    producer: u16,
    seq: u64,
    id: [u8; 32],                   // BatchBody::id(): binds the signed header and data_root
}
struct CommitCertificate {
    height: u64,
    round: u32,
    block_hash: [u8; 32],
    sigs: Vec<(NotaryIndex, Ed25519Sig)>,  // >2/3 voting power
}
struct FinalizedBlock { block: Block, cert: CommitCertificate }
```

A block carries 42 bytes per referenced batch instead of the transactions themselves: a 200 ms block referencing ten 20 ms batches is about 420 bytes, whatever the transaction volume. Signed batch headers travel with the batch data, so equivocation evidence and receipts still work. `block_hash` covers the references, each reference's `id` covers its header, and each header's `data_root` covers its transactions, so a commit still binds the exact input. (The Malachite prototype references batches by sequence number and hash, 40 bytes; the extra 2 bytes name the producer, since notaries produce batches too. The `types` crate still carries full headers in blocks; chunk 6 switches it to references.)

The exact field layout should follow Malachite's own certificate types where practical, so the TD can reuse its verification code. Treat the structs above as the contract, and adapt names when wiring Malachite in.

> **Review:**
> - **Missing `Tx` variants.** Every input must flow through blocks, but there is nothing for account registration or key rotation (how does an `AccountId` get "registered"?), withdrawals, or market configuration (tick and lot sizes, listing and halting).
> - **Pin the signature verification rule.** In `ed25519-dalek`, batch verify and single verify (and `verify_strict`) accept slightly different sets of signatures. The TD light client must accept exactly what Malachite accepts. Use ZIP-215 (`ed25519-consensus`) everywhere.

## Ingress, ordering and data availability

Notaries are what Malachite calls validators. We use a different name because the role is narrower and unusual: notaries don't execute or validate order contents; they hold batch data, certify that they hold it, and finalize the order of batch digests.

Transactions are never gossiped between notaries. Gossip gives no guarantees about latency, ordering or censorship, and notaries can't read orders anyway, so a gossiped mempool adds latency without adding fairness or security. Instead, ingress is a direct push from batch producers to every notary, and consensus orders batch digests rather than transactions. This is the data-availability pattern of a rollup, and the structure of Narwhal: dissemination is separate from ordering.

**Roles**

- **Batch producers** accept envelopes, cut them into signed, hash-chained batches, and push each batch to every notary. The sequencer is the primary producer. Every notary is also a producer for direct submissions.
- **Notaries** persist every batch they receive, vote only for blocks whose batches they hold, fetch missing batches from peers, and serve batch data to TDs, other notaries and auditors. TD replicas fetch batch data from notaries rather than the sequencer, so sequencer egress scales with the notary count only.
- **The proposer** for each height references pending batches, following the ordering and inclusion rules below.

None of these roles decrypts, validates order contents, or executes.

**Sequencer**

The sequencer is a service we run, and it is centrally controlled: we concede that, and design so its misbehavior is provable and bounded. It can still be physically distributed, with regional ingress points feeding one logical ordering. It provides the low-latency path.

1. Accept envelopes and run stateless checks only: size, known `key_epoch` or channel, and rate limits. Accept a channel's envelopes only over connections authenticated with that channel's ingress key.
2. Cut a batch every 20 ms (measured; 10–50 ms is the useful range) or at a cap of 5,000 transactions, whichever comes first. Optionally blind channel headers. Sign the batch and chain it to the previous one.
3. Push the batch to every notary as soon as it is cut. A notary missing a batch referenced by a proposal fetches it by hash, from the sequencer or a peer. This is what the Malachite prototype implements and measures.
4. Return a receipt to each client (see Receipts).

Rate limiting and anti-spam happen here, once, instead of on every notary. The sequencer limits per order channel without learning identities (see Order channels).

The sequencer can see arrival metadata, delay or reorder envelopes before batching, censor, or go offline. It cannot read, alter or forge orders. Receipts make censorship and reordering provable, and direct submission to notaries bounds their effect. Optionally, the sequencer runs in a TD, so attestation proves it runs strict arrival-order code with no delay logic. The host can still delay packets before they reach it, so receipts remain the backstop.

**Direct submission (fallback)**

Every notary exposes a public endpoint and acts as a batch producer for what it receives, using the same batch format and chaining. Clients use it when the sequencer is down, or when they believe it is censoring them. Notary batches have tighter per-source rate limits and a per-block cap *per notary producer*, so the fallback can't become a spam or bandwidth path. The cap must be per producer, not a total across notaries: in simulation, a total cap filled in producer order let one notary's batches crowd out every other notary's whenever the sequencer was unavailable.

**Receipts**

A receipt is the producer's signed `BatchHeader` plus a Merkle path from the client's envelope to `data_root`. It costs one signature per batch rather than per transaction, and arrives within one batch interval. It proves the producer accepted the envelope at a given position in a given batch. With it:

- An envelope missing from a batch it was receipted in is a signed contradiction.
- A receipted batch that is never included within the inclusion bound is evidence of withholding, by the producer or by proposers.
- The receipt is the fast pre-confirmation ack. A fill is still final only at block finality.

**Availability rule (voting)**

An honest notary votes for a block only if it holds the full data of every batch the block references, and that data matches each header's `data_root`. A commit certificate needs more than two-thirds of voting power, and at most one-third is faulty, so every finalized batch is held by at least one honest notary and can be retrieved.

This rule is essential here. The TD cannot skip a block, so a finalized reference to unavailable data would stall execution permanently. Availability must be a precondition of voting, not a check made after the fact.

In the common case the rule adds no wait: producers stream batches continuously, so notaries already hold them when the proposal arrives.

**Inclusion rule (forced inclusion)**

- **Chain order.** A proposer references each producer's batches in chain order: batch n+1 only after batch n is included.
- **Honest proposers include everything available.** An honest proposer references every batch it holds that is next in some producer's chain. A faulty proposer can omit batches only on its own heights.
- **Bound.** With rotating proposers, a batch held by honest notaries is included once an honest notary leads. The delay is at most the number of consecutive faulty proposers (at most f), plus one height.

With direct submission, this bounds censorship by any single party. A censored client submits to several notaries; each batches the envelope; and it lands when one of them leads.

A tighter, enforceable bound is a later addition. Notaries would acknowledge each stored batch; more than two-thirds of acks would form an availability certificate; and honest notaries would refuse to vote for a block omitting a batch certified more than k blocks earlier. In the Malachite prototype a vote already implies availability for the batches a block references, with no separate acks, so certificates for *unreferenced* batches would need acks carried on Malachite's vote extensions.

**Order within a block**

The order is deterministic, so proposers have no discretion:

1. Sequencer batches, in chain order.
2. Notary batches, ordered by producer, then by `seq`.
3. Within a batch, the producer's order.

The fallback path gets a later position. That is acceptable, because it exists for censorship resistance, not priority.

**Failure modes**

| Failure | Effect | Recovery |
| --- | --- | --- |
| Sequencer down | Blocks carry notary batches only; latency rises to about one proposer rotation | Clients switch to notary endpoints |
| Sequencer censors or reorders | Receipted envelopes are delayed or missing | Receipts are evidence; clients resubmit through notaries |
| Sequencer equivocates | Two signed headers with the same `seq` | Notaries stop accepting its batches and publish the evidence |
| Proposer omits available batches | Those batches wait for the next honest proposer | Included within at most f + 1 heights |
| Proposer offline | Its height stalls until the propose timeout, then the next round proceeds | Propose timeout of about 300 ms. Modeled with one of four notaries down: 300 ms gives 145 ms p50 and 498 ms p99; Malachite's 3 s default gives about 2.5 s p50 |
| Notary withholds data | It can't vote, and can't block a commit alone | Data is fetched from any honest holder |
| Notary offline longer than the sequencer's buffer | It can't fetch old batches from the sequencer | Fetches from peers (required; not yet in the prototype) |

**Bandwidth**

Every batch reaches every notary and every TD replica. The sequencer pushes to notaries; TD replicas fetch from notaries, so sequencer egress is the notary count times the data rate. At 150k tx/s of 184-byte per-order envelopes that is about 28 MB/s (221 Mbps) per notary. On a 1 Gbps link the sequencer would top out at about 170k tx/s with 4 notaries and 97k with 7; with 113-byte channel envelopes, about 60% more. Instances in production should have far more than 1 Gbps, so in practice bandwidth is unlikely to bind, but it is the first limit the ordering layer hits (see Throughput limits) and should be measured on real NICs. If sequencer egress ever becomes the limit, erasure-coding the fan-out is the known next step.

**Durability and retention**

The availability guarantee is that every finalized batch is held by at least one honest notary. That holds only if notaries persist batches and can fetch them from each other. The prototype keeps batches in memory and keeps the last 5,000 at the sequencer (about 100 s); persistence, peer fetch and an asynchronous fetch path (the prototype's fetch blocks the message loop) are requirements.

Encrypted data doesn't compress. At 100k tx/s of the expected 95% channel / 5% other mix (about 120 bytes per transaction), raw batch data grows by about 12 MB/s per notary: 43 GB per hour, or about 1 TB per day. Proposed retention:

- **Hot window on notaries:** 24–72 hours, comfortably longer than TD snapshot intervals, so any replica can restore from a snapshot and replay from notaries.
- **Archive:** older batches move to object storage, addressed by content hash, for audit and replay from genesis. The hashes in finalized blocks make archived data self-verifying.

**Latency path**

Client → sequencer (receipt within one batch interval) → batch pushed to notaries, and fetched from them by TD replicas, with TD pre-validation starting on arrival → consensus on digests → finality → `apply`, with pre-validation already done. Moving data out of consensus attacks the block build, check and propagation costs that dominated the Malachite measurements below.

**PoC and path to Malachite**

- **PoC:** a sequencer process plus a notary set of one. Batches, receipts and the availability rule are in place from the start, so moving to Malachite changes operators, not formats.
- **Malachite:** the consensus value is the list of batch references. Confirmed in the prototype: the application's validity check refuses (votes nil) unless every referenced batch is local, fetching missing ones first. No wrapper around Malachite is needed, and in the common case the check is a hash lookup per reference, since pushed data arrives before the proposal. Per-batch acks, if added, would ride on vote extensions.
- BFT time from the notaries replaces the single notary's clock.
- Notary-set changes become `NotarySetChange` txs, finalized by the outgoing set.
- Notaries' batch and block stores are the data-availability and replay source.

**Implementation requirements found in simulation** (chunk 6)

The deterministic simulation (`sim` crate) runs the sequencer, four notaries, two TD replicas and clients under drops, delays, crashes, censorship, an equivocating sequencer and a faulty proposer. These requirements came out of it; each was a failing gate before it was met.

- **Commit before propose or validate.** A notary checks a proposal for height h only after it has committed h − 1, and a proposer builds h only on a committed h − 1. Otherwise a lagging proposer re-proposes batches that h − 1 already finalized, lagging notaries accept it, and every TD then correctly refuses the finalized block and stalls. Malachite gives this ordering; the integration must not break it.
- **Fetch from the proposer, and retry within the round.** A proposer holds every batch it references, so a voter missing one asks the proposer first. A single lost request or reply shouldn't cost the vote, so the voter retries until the round's vote timeout.
- **Repair chain gaps.** A lost push leaves a gap in a producer's chain, and no proposer can propose past it. Notaries continuously fetch missing slots by `(producer, seq)` from the producer or a peer. This matches the prototype's leader fetch-by-sequence-number, done by every notary rather than only the leader.
- **Notary sync.** A notary that didn't vote on a block still fetches its batches afterwards, falling back to the archive, because the durability guarantee is about every notary in the retention window, not only the voters.
- **TD fetch de-duplication.** A TD catching up must re-request a missing batch only after a retry interval. Re-requesting every missing batch whenever any batch arrives produced a fetch storm in simulation: 8.5 million fetches in one run instead of 385.
- **Receipts in O(n log n).** Building each receipt's Merkle path from a fresh tree is quadratic per batch; at 3,000 transactions per batch it capped the sequencer at about 2k tx/s. Building the tree's levels once gives 1.7M tx/s per core.

**Modeled latency** (simulation: 4 notaries, 20 ms batches, 20 seeds each; network round trip as shown; consensus modeled as about 1.5 round trips plus processing; Malachite's own overheads not modeled, so these are optimistic against the prototype's measurements)

| Setting | Submit to receipt, p50 / p99 | Submit to final, p50 / p99 / p99.9 |
| --- | --- | --- |
| 200 ms blocks, 2 ms RTT | 15 / 24 ms | 109 / 216 / 226 ms |
| 200 ms blocks, 50 ms RTT | 63 / 72 ms | 195 / 316 / 322 ms |
| 500 ms blocks, 2 ms RTT | 15 / 24 ms | 264 / 517 / 523 ms |
| 10 ms / 50 ms batches (200 ms blocks) | 11 / 29 ms p50 | 108 / 123 ms p50 |

With one of four notaries offline, every fourth height waits a full propose timeout, and everything queued behind it waits too:

| Propose timeout | Submit to final, p50 / p99 |
| --- | --- |
| 300 ms | 145 / 498 ms |
| 500 ms | 171 / 684 ms |
| 3 s (Malachite's default) | 2,490 / 3,184 ms |

**Rules that hold in all modes**

- State transitions consume finalized blocks only. There is no soft state and no rollback path.
- Pre-validation may run speculatively on batches as they stream in, before they are referenced by any block. Results are used when a finalized block references the batch, and discarded if the batch is never included. Plaintext never leaves the TD, so this changes latency, not privacy.
- Every input that can affect the book arrives through batches referenced by finalized blocks: orders, oracle updates, deposits, notary-set changes.

**Preliminary Malachite measurements**

A Malachite prototype of the earlier design, in which blocks carried full transactions (4 nodes on one laptop, release build, ordering only, 100-byte transactions), gave these results with a 500 ms block-time target and a 60,000-tx block cap (about 6 MB):

| Round trip between notaries | Throughput | Actual block interval |
| --- | --- | --- |
| 0 ms | 115k tx/s | 569 ms |
| 50 ms (same region) | 111k tx/s | 591 ms |
| 100 ms (cross-continent) | 89k tx/s | 739 ms |
| 200 ms (global) | 59k tx/s | 1,018 ms |

- **200 ms target** (20,000-tx cap, about 2 MB blocks): 95k tx/s with no latency, 69k at 50 ms round trip and 47k at 100 ms. Past about 50 ms round trip it cannot hold 200 ms blocks at all; the fastest possible block time is roughly 3.3 round trips plus 60 ms.
- **Ceiling with no latency:** about 185–230k tx/s, with 80,000-tx blocks (about 8 MB) about 434 ms apart. Larger blocks were slower per transaction.
- **Block time vs throughput:** a longer block time doesn't raise the ceiling. It lets bigger blocks fit on schedule, and bigger blocks spread the fixed per-block latency cost over more transactions.
- **Remaining costs:** unprofiled application code, about 400 ms for the leader to build a large block and about 550 ms for notaries to check it, plus one ingress round trip per block. There is likely room to improve.
- **Scaling out:** with multiple sequencer instances, these are per-instance figures.

Caveats:

- Only 4 notaries. More notaries means more vote traffic, and more nodes that must receive every block.
- No bandwidth limit. A 6 MB block every 500 ms is about 100 Mbps from the leader to each notary.
- No execution. That matches this design, where notaries only order, but it excludes the cost of the ingress checks notaries will run.
- End-to-end latency from submission to commit was not measured.

**Batch-design measurements**

A second round on the batch design: 4 notaries plus the sequencer on one laptop, simulated round-trip latency, 20 ms batches, 151-byte transactions, push delivery. Latency is from submission to decision (block final).

| Round trip | 20k tx/s, p50 / p99 | 150k tx/s, p50 / p99 |
| --- | --- | --- |
| 0 ms | 201 / 380 ms | 283 / 697 ms |
| 50 ms (same region) | 294 / 453 ms | 292 / 485 ms |
| 100 ms | 414 / 570 ms | not measured |

- **Throughput:** 150k tx/s held at about 230 ms blocks, flat up to a 50 ms round trip; the limit was the laptop's CPU, not bytes.
- **Latency composition:** about half a block interval waiting for the next proposal, then about 1.5 round trips of consensus (proposal, prevote, precommit) plus a few milliseconds. Every block after startup decided in round 0.
- **500 ms target (estimated):** about 320 ms p50 and 600 ms p99 co-located. Longer blocks only buy throughput, which isn't the bottleneck.
- **Batch interval:** adds about half its length on average and its full length in the worst case (estimated: 10 ms saves about 5 ms on average against 20 ms).
- **Not yet measured:** p99.9; latency from batch arrival; 113-byte, 184-byte, 259-byte and mixed streams; 7 notaries; a bandwidth cap; failure behavior.

**What the measurements mean for this design**

- **Transaction size is the most important variable.** The runs used 100-byte transactions. The per-order envelope is 184 bytes plus anti-spam, and order channels are 113 bytes, or 49 unsigned (see Envelope size). Whether throughput holds at those sizes depends on whether the build and check costs scale per transaction or per byte. The next runs should sweep 50–400 bytes.
- **Block-time target: 200 ms.** The batch-design measurements give about 200–300 ms p50 and 380–700 ms p99 submit-to-decision at a 200 ms target, co-located or in one region. Adding the TD's share (pre-validation overlaps batch arrival; `apply` of a ~30k-transaction block takes about 20–40 ms; the commit is off the critical path), order-to-final should be about 250–350 ms p50. A 500 ms target costs about 120 ms of median latency for throughput we don't need.
- **Latency matters more than throughput.** A rough order-to-final estimate at the 500 ms target is half an interval waiting for the next block (about 290 ms), plus block build, propagation and consensus, plus the TD's pre-validation and apply. If the build and check costs are sequential rather than pipelined, that exceeds a second. The 200 ms target trades about a third of throughput for a much shorter wait, and is likely the better fit for an order book. Choose the block-time target from measured submit-to-commit p50 and p99, not from throughput.
- **Latency levers on our side:** ordering batch digests instead of transactions (consensus carries kilobytes, not megabytes), compact envelopes, order channels (cheaper per-order crypto), and pre-validation as batches stream in. Together these remove most of the block build and check cost and most of the TD's contribution after finality.
- **Notary ingress cost.** At 100k tx/s, per-tx signature-based anti-spam would mean about 100k signature verifications per second on every notary. Rate limiting at the sequencer, per order channel, avoids that.
- **Multiple sequencer instances.** The TD assumes one totally ordered log, because balances, nonces and margin are shared across markets. Batches offer a natural answer: several sequencer instances each produce a batch chain, and the block's deterministic order merges them into one log. This still needs confirming against the multi-sequencer plan before chunk 3 of the implementation plan.

**Throughput limits**

The figures above are measurements of particular test setups, not a consensus ceiling. In the batch design consensus does no per-transaction work: a proposal carries 42-byte batch references, and votes and certificates are fixed size, so agreeing on a block costs about the same whether its batches hold 1,000 transactions or 100,000. Consensus cost scales with blocks per second, which the block-time target sets. That target trades latency against per-block overhead; it doesn't cap throughput.

- **The first round (about 110k tx/s)** measured the earlier design, where blocks carried full transactions and the leader spent about 400 ms building each block and notaries about 550 ms checking it. That per-transaction consensus cost is what the batch design removed.
- **The second round (150k tx/s)** was bound by the laptop's CPU: the sequencer, 4 notaries, the load generator and the relays shared 10 cores. It is a property of the test rig.

What does scale with the transaction rate (113-byte channel envelopes; CPU figures measured in chunk 6, one Apple M4 core):

| Component | Per-transaction work | Approximate limit |
| --- | --- | --- |
| Sequencer egress (every batch to every notary) | 113 bytes × notary count | 1 Gbps: about 276k tx/s with 4 notaries, 158k with 7; 10 Gbps: 10× that. **The first real limit** |
| Sequencer CPU (admission, batching, signing, data root, receipts) | about 0.6 µs | 1.7M tx/s per core |
| Sequencer durable log | one fsync per batch | A latency cost (about 4 ms on macOS), not a throughput one |
| Notary ingress | 113 bytes in, plus serving TDs and peers | About 90 Mbps in at 100k tx/s |
| Notary CPU (header signature, data root) | about 0.23 µs | About 4M tx/s per core |
| Notary storage | 113 bytes written and retained | About 11 MB/s and 1 TB/day at 100k tx/s: a cost, not a limit |

Vote traffic grows with the square of the notary count, but votes are small and their rate is per block, not per transaction.

With production networking (10 Gbps or more), the ordering layer should sustain well over 1M tx/s, and the binding limits move into the TD replicas:

- **`apply`:** one thread for all markets, 0.75–1.4M inputs/s. This is the practical system ceiling, at roughly 1M tx/s. Going past it means parallelizing `apply`, which the shared balances and margin across markets make hard (see Multiple sequencer instances).
- **Pre-validation:** about 156k channel orders/s per core, so roughly 7 cores per replica at 1M tx/s. It scales with cores.
- **Merkle commit:** on its own thread, about 0.3 of a core at 1M leaf changes/s.

Still unmeasured: the prototype on separate machines with real NICs, which is the only way to see Malachite's own overhead without the test rig's CPU contention; sequencer egress at the target notary count, and TD replicas fetching from notaries under load; and fsync latency on the deployment's disks, which feeds directly into receipt latency.

**Next measurements to ask for**

1. Failure behavior with the propose timeout lowered to 300–500 ms: an offline leader, a slow leader, a notary restart. This decides p99.
2. p99.9 latency, and latency measured from batch arrival.
3. 113-byte and mixed (95% 113-byte) streams, and 7 notaries.
4. A bandwidth-capped run, and CPU per notary.
5. How multiple sequencer instances combine into ordering.
6. A run on separate machines with real NICs, to find the ordering layer's own limit without CPU contention.

## TD runtime

The TD runs one state machine: `apply(state, FinalizedBlock) -> (state', Outputs)`. It is a pure function of its inputs. Everything that is not pure (network, disk, clocks, randomness) stays outside it.

**Per-block pipeline**

1. **Verify finality and data.** Check `height == last + 1` and `prev_hash == hash(last_block)`. Check that the certificate carries signatures from more than two-thirds of the current notary set's voting power over `block_hash`. Check that every referenced batch's data matches its header's `data_root`, and that each header's producer signature and chain link are valid; fetch missing data from any notary. On failure, reject the block and stop; never skip it.
2. **Apply set changes.** Apply `NotarySetChange` txs only after the block that carries them is verified under the old set.
3. **Pre-validate (parallel).** Run the stateless checks for every tx in the block, spread across cores (see Pre-validation below):
    1. Envelope: decrypt (HPKE with the epoch key, or the channel key after removing any header blinding), decode, and verify the signature against the account's registered key.
    2. OracleUpdate: verify against pinned oracle keys.
    3. Deposit: verify the attestor-quorum signature. (An inclusion proof against settlement-chain state would need light-client state, so it would move to `apply`.)
4. **Apply (serial).** For each tx in block order, take its pre-validation result and run the stateful checks: nonce or channel `seq`, expiry against the block height, market and epoch, and balance. Then pass valid orders to the matching core.
5. **Commit.** Emit fills, recorded rejections and a state commitment for the block (see Outputs).

**Inside `apply`** (perps plan, P2–P5), in this order: channel collection (expired and idle channels); orders that have waited out their market's speed bump; the children of TWAP orders due this block; the inputs in block order; oracle aggregation (each perp market's index and mark, once per block); stop and take-profit triggers the new marks crossed; funding (premium samples, and a tick at each interval boundary); then the liquidation pass, against the marks just set. The pass's two walks over every account (the scan, and the ADL scores) only read, and run on several threads; their results don't depend on how many. Each block-level stage that does anything writes its own outcome record, with index `BLOCK_LEVEL`: channel collection's before the inputs' records, the others after them, in that order.

> **Review:**
> - **Don't halt on an invalid block.** "Reject the block and stop" lets the host halt the TD for good by feeding it garbage. Discard invalid blocks and keep waiting for a valid one at height h. Halt only on two valid certificates for the same height, which proves equivocation.
> - **Set-change activation.** Specify when a `NotarySetChange` takes effect (h+1 or h+2, matching Malachite). Snapshots must include the current notary set.
> - **Deposits.** Deposit inclusion proofs against settlement-chain state require a settlement-chain light client inside the TD. The attestor-quorum path is much simpler for the PoC.

**Pre-validation**

Crypto, not matching, bounds throughput. With per-order HPKE, each envelope costs a P-256 decapsulation plus an Ed25519 verification, together about 200 microseconds, while a match costs well under a microsecond. Order channels remove the decapsulation (see Order channels). So the per-tx cryptographic work is split out of `apply` into a separate stage that runs in parallel.

- **Stateless by construction.** Pre-validation of a tx reads only the tx bytes and the block's key context: the set of accepted epoch keys, the account registry, the channel table, and the pinned oracle and attestor keys. It never reads or writes book, balance or nonce state.
- **Key context is fixed per block.** Changes to epoch keys, account keys, channels, oracle keys or attestor keys take effect at the next block, never partway through one. So every tx in a block is pre-validated against the same context, whatever other txs the block contains.
- **Indexed results.** The stage produces one result per tx position: a decoded, verified payload, or a `DECRYPT` or `SIG` rejection. `apply` consumes the results strictly in block order. Thread count and scheduling therefore cannot affect outputs: `apply(state, block, prevalidate(block))` is still a pure function of the state and the block.
- **Batch verification.** Signatures in a block are batch-verified with the ZIP-215 rule (`ed25519-consensus`), whose batch and single verification accept exactly the same signatures. If a batch fails, the stage falls back to verifying each signature individually to find which txs get `SIG`. Batches of 32 or more verify at 3.6–4.3× the speed of single verification. The batch's random coefficients come from the OS RNG: they must be unpredictable to an attacker, or a crafted batch of invalid signatures could pass. They never change which signatures are valid, so they don't affect determinism.
- **Pipelining.** Pre-validating block h+1 overlaps `apply` of block h, which overlaps the Merkle commit of block h−1 (see State merkleization). Each stage runs on its own threads and hands off immutable per-block results in height order. One consequence: the key context for block h+1 is the state *after* block h, which isn't known while block h is still being applied. Either key-context changes (registrations, rotations, channel opens) take effect at h+2 instead of h+1, or pre-validation of h+1 waits for `apply(h)`. The chunk 5 implementation reads the context after `apply(h)`; the choice is open (see open questions).
- **Scaling.** Pre-validation scales with cores, and `apply` remains single-threaded: one thread for all markets, since balances and nonces are shared across them. The system's throughput ceiling is roughly the lower of (pre-validation throughput per core × pre-validation cores) and serial `apply` throughput. Every replica pays the full pre-validation cost, so the ceiling applies to the whole system. Measured (chunk 5, Apple M4): a 60k-transaction block of channel orders pre-validates at 697k tx/s on 10 threads (86 ms), against 74k tx/s (810 ms) for per-order HPKE. With channels, serial `apply` (0.75–1.4M inputs/s) bounds throughput, not crypto; the ordering layer is not expected to bind first (see Throughput limits).

**Deterministic rejections**

Every failure is a recorded outcome, never a silent skip. Replicas must agree on what happened at every position in the log.

| Reason | Code | Visible to |
| --- | --- | --- |
| Decryption failed | `DECRYPT` | Public (the sender is unknown) |
| Bad signature | `SIG` | Public |
| Replayed or stale nonce | `NONCE` | Account |
| Past its expiry height | `EXPIRED` | Account |
| Unknown market or wrong epoch | `CONTEXT` | Account |
| Insufficient balance or margin | `FUNDS` | Account |
| Book rule (post-only would cross, etc.) | `BOOK` | Account |
| Unknown, expired or closed order channel, or channel limit reached | `CHANNEL` | Account |
| Malformed system or account transaction (bad admin sequence, replayed deposit, deposit to an unknown account) | `INVALID` | Public |


> **Review:** Add a rejection for a duplicate `client_id`. The order index is keyed on `(account, client_id)`, but uniqueness isn't enforced anywhere.
>
> *Resolved:* the nonce is now the order ID, and nonces are unique per account.

**State machine** (the `state` crate, chunk 3)

- **Order of checks for an order:** account exists, then nonce (or channel sequence), then expiry, then market status, then funds, then the book. The nonce is consumed as soon as its check passes, even if a later check rejects the order, so a rejected order can't later be replayed into success.
- **Replay window:** account nonces and channel sequence numbers accept any unused number above `high − 64`. Zero is never valid, and jumping ahead is allowed.
- **Locks:** an incoming order locks what it could spend before it reaches the book. A bid locks quote: its notional at the limit price, plus the larger of the two fee rates, plus one tick per lot. The last term is slack for per-fill fee rounding, and it guarantees a bid's fills never spend more than it locked. An ask locks base. Fills spend from the order's lock, and whatever remains is released when the order leaves the book.
- **Settlement:** a fill moves notional from the buyer's lock to the seller, and base from the seller's lock to the buyer. Fees are in the quote asset: a buyer pays from its lock, a seller from its proceeds, and rebates are credited. Net fees accrue to a protocol account, so every movement is a transfer and balances are conserved exactly.
- **Markets:** a market config is immutable after creation except for its status, because existing locks depend on its sizes and fees. `CancelOnly` refuses new orders but allows cancels; `Halted` refuses everything.
- **State commitment:** `apply` returns the leaves the block touched. A separate committer derives keys, blinds values (version = block height) and updates four subtrees: accounts (balances, account records, credited deposit IDs), orders, markets (configs and global settings), and channels. `state_root` hashes the four roots. A block touches 0.6–1.1 leaves per transaction, because writes to the same hot balances merge within a block.

**Determinism rules**

- No wall-clock reads, no randomness, no `HashMap` iteration order, no floats, no threads inside `apply`. `scripts/determinism-lint.sh` enforces this in CI for `types`, `book`, `merkle` and `state`. Parallelism lives in pre-validation and Merkle hashing, both of which hand results to `apply` or take results from it in a fixed order.
- The only time source is `block.time_ns`.
- Panics are bugs. Arithmetic uses checked or saturating operations with defined outcomes.

## TD I/O boundary

`apply` is pure, but the TD process around it moves a fair amount of data. Every flow crosses the untrusted host, so each one needs its own integrity and confidentiality story. Nothing in this table runs inside `apply`.

| Direction | Flow | Counterparty | Protection | Frequency |
| --- | --- | --- | --- | --- |
| In | Batches | Sequencer, notaries | Producer signature, hash chain, `data_root` | Every 10–50 ms per producer |
| In | `FinalizedBlock` | Notaries | Commit certificate, hash chain | Every block |
| In | Epoch, snapshot, Merkle blinding and header keys | KMS | Released only after a quote check, encrypted to the TD | Boot, key rotation |
| In | Snapshot | Untrusted storage | AEAD, checked against a signed commitment | Boot only |
| Out | `SignedCommitment` | Replicas, settlement | TD output-key signature | Every block |
| Out | Market data feed | Public relays | Hash committed in `BlockCommitment` | Every block |
| Out | Per-account results and queries | Clients | RA-TLS session | Per order or query |
| Out | New channels' ingress keys | Sequencer | TD output-key signature | Blocks that open channels |
| Out | Snapshot | Untrusted storage | AEAD with a KMS-released snapshot key | Every N blocks |
| Out | Quote and key registration | KMS, settlement | TDX quote | Boot |

Two rules follow from this:

- A TD serves clients only after it has caught up to the latest certified height. Before that point its book is stale, even though it is correct. A TD restored from a stale snapshot has heard of no later block, so it believes it is caught up: after a restart it must first ask notaries for the latest decided height (found in chunk 7's simulation).
- Output work (hashing, snapshot encryption, feed serialization, session I/O) runs on threads outside `apply`, and is fed immutable per-block change sets. It must never block matching of the next block.

## Matching core

We write a small, single-writer, price-time-priority book rather than adopting a lock-free concurrent crate. Concurrency lives around the book (ingress, crypto, sharding across markets), never inside one. That is what makes replay exact.

**Data structures**

- Per side: `BTreeMap<PriceTicks, Level>`, which has deterministic ordering.
- Per level: a FIFO of resting orders, as an index-linked list over a slab arena (O(1) cancel by handle).
- An order index keyed by `(account, nonce)` using a `BTreeMap` or a deterministic hasher, never the default `RandomState`.

**Order types in the PoC:** Limit (GTC), Market, IOC, PostOnly, Cancel and CancelAll. FOK, iceberg, stops and reduce-only come later.

**Semantics** (implemented in the `book` crate, chunk 2):

- **Prices:** fills execute at the maker's price. A taker matches while the best opposite price is at or better than its limit. A market order's price is its protection limit, so it behaves as IOC with a limit.
- **Remainders:** Limit and PostOnly remainders rest. IOC and market remainders are cancelled (`Unfilled`).
- **PostOnly** is rejected, not repriced, if it would cross the live top of book.
- **Self-trade prevention:** selected per order in `side_kind`. Clients default to cancel-maker (perps plan, P5): the account's resting order is cancelled and the incoming order keeps matching, which protects market makers from their own stale quotes. Cancel-taker (the taker's remainder is cancelled and earlier fills stand) and cancel-both are also supported.
- **Reduce-only** (perps plan, P5): a bit in `side_kind`. Only IOC and market orders in perp markets may carry it; the quantity is clipped to the position on the side that shrinks it, and an order that can't reduce anything is rejected with `REDUCE_ONLY`. It executes in the input that places it, so it can't overshoot.
- **Expiry:** an order never fills after its expiry height. Expired makers are removed lazily when matching reaches them, and before a PostOnly crossing check, each with an `Expired` cancel event. An order arriving past its expiry is rejected.
- **CancelAll** cancels the account's orders in this market, in `OrderId` order.
- **Bounds:** prices and quantities above 2^62 are rejected, so notional stays below 2^124 and every fee fits in an `i128`.
- **The book only matches.** Funds are checked and locked by the state machine before an order reaches the book, and settled from the book's events.

**Arithmetic:** prices in integer ticks, quantities in integer lots, notional as `u128`. Fees are basis points of notional. Charges round up and rebates round down, so rounding always favors the protocol, and a fee schedule is valid only if the maker rebate doesn't exceed the taker fee; no fill can pay out more than it collects. Fee arithmetic splits notional to avoid overflow, and release builds keep overflow checks on, so an arithmetic bug panics instead of silently diverging.

> **Review:**
> - "Rounding in the maker's favor" is ambiguous. The invariant to state is that the protocol never credits more than it debits (rounding favors the protocol), and a property test should check it.
> - Market orders with `price_ticks` ignored are dangerous in a book no one else can see. Require a protection limit, which effectively makes them IOC-with-limit.
>
> *Resolved:* both, as described above, and both are covered by tests.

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
- **Privacy.** Public outputs are commitments, plus whatever the settlement layer needs (net transfers). Per-account outcomes go only to the owning account, over its session. They include what happened to the account without an input of its own: an order of its cancelled or expired, being liquidated, an opposing position deleveraged against a bankrupt one, collateral passing to the insurance fund, a payout, waiting for liquidation, a channel expiring. A per-account result never names another account (see Sessions).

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

A binary sparse Merkle tree over 256-bit keys, with path compression: each leaf sits at the shortest prefix that makes it unique, as in Jellyfish or Aptos-style trees. Implemented in the `merkle` crate (chunk 4) with this definition, for sorted leaves `L` at bit depth `d`:

```
root(L, d) = H_empty                                  if L is empty
           = H_leaf(key || value_hash)                if L holds one leaf
           = H_node(root(L0, d+1) || root(L1, d+1))   otherwise, split on key bit d
```

The shape depends only on the key set, so the tree is history-independent. With 1M leaves, a leaf is about 20 levels deep (23 measured at 3k leaves, including the occasional long shared prefix). That gives:

- About 20 hashes of 64 bytes for each updated leaf, in the worst case. Updates in the same block that share a path prefix share hashing.
- Inclusion and non-inclusion proofs of about 20 × 32 bytes.

A 16-ary tree has fewer levels, but hashes more bytes per update (16 children per node) and its proofs are about four times larger. Stay binary unless profiling says otherwise.

`state_root` is a small fixed top level over separate subtrees, so each subsystem can be proven and rebuilt on its own:

```
state_root = H(0x02 || accounts_root || orders_root || markets_root || channels_root)
```

| Subtree | Key | Leaf value |
| --- | --- | --- |
| Accounts | `state_key(Balance, account \|\| asset)` | Balance, locked amount |
| Nonces | `state_key(Account, account)` | Registered key, nonce high-water mark and window (kept under `accounts_root`) |
| Orders | `state_key(Order, market \|\| order_id)` | Account, side, price, remaining qty, priority sequence, flags |
| Markets | `state_key(Market, market)` | Config (with status), directly set price, next sequence number; for a perp market, its risk tiers and open interest |
| Channels | `state_key(Channel, channel)` | Account, expiry height, last-used height, `seq` high-water mark (never the key) |
| Deposits | `state_key(Deposit, deposit_id)` | Seen, so a deposit credits once (under `accounts_root`) |
| Positions | `state_key(Position, account \|\| market)` | Signed lots and signed entry cost; absent when flat (under `accounts_root`) |
| Perps cash | `state_key(Margin, account)` | The account's debt; absent when zero (under `accounts_root`) |
| Global | `state_key(Global, ·)` | Admin sequence, next channel ID, channel policy, notary set hash; the key schedule's hash once there is one, and the liquidation cap when it isn't the default (under `markets_root`) |
| Collateral | `state_key(Collateral, asset)` | Haircut and how it's priced (under `markets_root`) |
| Oracles | `state_key(Oracle, market)` | Config, latest quote per source, index, stale flag, basis EMA, mark (under `markets_root`) |

`state_key(ns, id) = H_state-key(ns || id)`, with a one-byte namespace, so keys from different subsystems can't collide.

Price levels and book ordering are *not* committed separately. They are fully determined by the order leaves (price plus priority sequence), so committing them would only add hashing. The in-memory `BTreeMap` book stays the matching structure, and the tree stores its committed image.

`order_id` is assigned deterministically, as `(height, tx_index)` or a per-market counter. It never comes from the client.

**Hashing**

- Use the protocol hash (SHA-256 or BLAKE3, still open; see Encoding and hashing). In the chunk 1 spike, BLAKE3 was about 10% faster on x86 and SHA-256 about 1.5× faster on arm64, for our small inputs; at about 1% of a core either way, performance doesn't decide it. ZK-friendliness no longer favors either decisively, since proof systems have moved away from ZK-specialized hashes.
- Domain-separate leaves and internal nodes (`0x00 || …` for leaves, `0x01 || left || right` for internal nodes) to prevent second-preimage attacks on the tree.
- Measured (chunk 4, Apple M4, SHA-256, 1M-leaf tree, 500 ms blocks): 0.05 of a core at 100k leaf changes/s, 0.11 at 275k (110k tx/s at 2.5 changes per tx) and 0.27 at 1M, against a budget of 0.2 at 100k. Per changed leaf that is about 250–800 ns in large blocks, because changes in a block share path prefixes.

**Keeping the per-block cost small**

- **Hash once per block, not once per operation.** `apply` records a change set: the final value of each touched key at the end of the block. The tree is updated from that set once, so a leaf written ten times in a block is hashed once.
- **Churn nets out.** An order that is placed and cancelled, or fully filled, within the same block never reaches the tree. This matters for market makers who cancel and replace quotes.
- **Pipeline the commit.** The tree is owned by a commit worker, which consumes change sets in height order. Matching of block h+1 overlaps with hashing of block h. Fills and per-order results can go to clients as soon as `apply` returns. Only the `SignedCommitment` waits for the root. The tree is a pure function of the change-set sequence, so pipelining does not affect determinism.
- **Keep everything in memory.** Host disk is untrusted and slow, so the tree is never disk-backed. Leaves and internal nodes live in separate slabs, since there are about 1.44 internal nodes per leaf and they need 40 bytes against a leaf's 96. Measured: 156 bytes per leaf, so 1M leaves take about 156 MB.
- **Rebuild on restore.** Snapshots store leaves, not internal nodes. A restore bulk-builds the tree from sorted leaves. Measured: 170 ms for 1M leaves and 1.8 s for 10M on one core. Computing only the root, in parallel across 8 threads, takes 37 ms and 343 ms, since the result doesn't depend on build order. The rebuilt root must equal the root in the snapshot's signed commitment.

**Outcomes root**

`outcomes_root` is a plain binary Merkle tree over the block's ordered outcomes (fills and rejections). It is rebuilt from scratch each block in O(k) for k outcomes, and never persisted. Owners get inclusion proofs for their own outcomes.

**Leaf blinding**

Leaf values have little entropy: balances, prices and quantities are easy to guess. So every leaf commits to a blinded value hash:

```
leaf_hash  = H_state-leaf(key || value_hash)
value_hash = H_state-value(blind || value)
blind      = H_state-blind(blinding_key || key || version)
```

- `version` is the height of the write, so it changes whenever the leaf is written. An observer can't tell that an unchanged value was written back.
- A proof reveals sibling hashes and, for absence proofs, a neighbor's key and value hash, but never a guessable value.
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
| Perps, per market: mark, index, open interest, insurance fund balance, liquidation and ADL volume | Policy: yes | Standard venue disclosures. Not yet in the feed (perps plan, open questions) |
| Perps, per account: positions, margin, liquidations, ADL | Never | To the owning account only, over its session |

Perps accept one leak: a large liquidation shows as a run of trades after a mark move, and the aggregate volumes confirm one happened. They don't say whose. Liquidation fills appear in the feed as ordinary trades; whether to flag them is open.

The mitigations for L2 leakage are configurable per market: publish only the top N levels, bucket or round quantities, or publish depth every k blocks instead of every block. The PoC publishes full L2 every block and measures what it reveals; the production policy comes later.

**Measured leakage** (chunk 8, Mixed workload). An order is *exposed* when it is the only change at its level between two publications and the published quantity change equals its exact size.

| Policy | Thin market (1 order per market per block) | 10 per block | 100 per block |
| --- | --- | --- | --- |
| Full L2 every block | 90% exposed | 59% | 31% |
| Top 5 levels | 76% | 41% | 11% |
| Quantities in buckets of 10 lots, no counts | 9% (none provable) | 6% | 3% |
| Every 5 blocks (1 s) | 64% | 23% | 7% |
| Top 5 + buckets of 10 + every 5 blocks | 6% (none provable) | 1% | 0.2% |

Full L2 in a thin market is close to publishing every order. Dropping order counts removes proof, not exposure. Bucketing does the most on its own. The combination is the candidate default for thin markets, with full L2 kept for liquid ones (see open questions).

**Mechanism: a pushed, verifiable feed**

The feed is a deterministic output of `apply`. For each block it contains L2 deltas and trades, plus a full L2 image every M blocks. Each replica serializes the same message and puts its hash in `BlockCommitment.market_data_hash`. The TD pushes the message to an untrusted relay tier outside the TD, which handles fan-out (websockets, a CDN) and history.

- **Verifiable.** Relays cannot alter data without breaking the hash in a signed commitment, and consumers can check any relay against any replica.
- **Small attack surface.** There is no public, unauthenticated query API inside the TD. Scaling to many subscribers happens entirely outside it.
- **Gap detection.** Messages are sequenced by height. A late joiner fetches the latest full image from a relay and applies deltas from there.
- **Granularity.** Per block is the finest possible granularity, because matching happens per block.
- **Message (chunk 8).** Per market:
  - trades in execution order (price, size, aggressor side);
  - every level whose aggregate changed, as absolute new values (so applying an update twice is harmless);
  - every 50 state heights, a full image.

  A level that changes and changes back within a block is left out. The book records which levels a block touched, so building the message costs O(changes). The schema carries market, side, price, quantity, count and trade fields and nothing else, so no account or order identifier can appear. About 55 KB per block at 20k orders/s, under 0.5 MB/s per subscriber even in bursts.
- **Clients** start from an image, apply deltas, detect gaps by height, fill them from relay history (or restart from the latest image), and check their rebuilt book against every later image. Verifying and applying a frame costs about 60 µs.

Private data works the other way: pulled, authenticated and attested. Open orders, balances, fills, activity, perp positions and margin are served by the TD over the account's RA-TLS session. So public data is pushed and verifiable, and private data is pulled and attested.

**Sessions (chunk 8).**
1. **TLS 1.3** under a key the TD generates at boot. The server's first message is a quote whose report data is `H(certificate || output key)`. The client checks the quote against its pinned trust root and approved measurements, and that it names the certificate this connection used, so a genuine quote replayed by a man in the middle fails. The PoC quote is a mock; chunk 9 makes it a TDX quote.
2. **Authentication.** The client signs the TLS session's exported keying material with its account key. The proof is bound to the connection, so it can't be replayed or relayed.
3. **Answers** cover only the authenticated account, and only once the replica has caught up; otherwise it answers `NotCaughtUp`.
4. **Fills and activity** come from an index the node keeps from block outputs. It is not committed state, so it starts empty after a restart.
5. **Requests:** `Balances`, `OpenOrders`, `Fills { after }`, `Activity { after }` and `Positions`. The two streams are paged by a per-account sequence number.
   - **Fills** are every fill the account took part in, as maker or taker, including those of the closing orders that liquidate it.
   - **Activity** is one timeline of what happened to the account, in block order (`td_node::Event`): each order and account operation it submitted (filled, rested, cancelled or rejected), and every effect of block-level work that names it. That is: a closing order placed to liquidate it (quantity, limit, lots filled, fee); an order of its cancelled for liquidation, or expired when a closing order reached it; being deleveraged, as the bankrupt account or the opposing holder (lots, price and its side, never the other account); collateral passing to the insurance fund; an insurance payout; waiting for liquidation, and why; a channel closing on expiry or idleness.
   - **Waits are recorded when they start or change reason,** not every block, so an account waiting out a stale market gets one row. The index keeps each account's last reason; a wait in progress across a node restart is recorded again.
   - **Positions** returns each open position (market, signed lots, entry cost, the market's mark) and the account's equity and initial and maintenance requirements, at the replica's height.
   - **Not yet delivered:** an order removed during another account's input (expiry while matching, self-trade cancel-maker) appears only as missing from `OpenOrders` (perps plan, open questions).

Measured on loopback: 0.3 ms to connect, attest and authenticate; 15–60 µs per query; over 100k queries/s across clients. A query that arrives while a block is being applied waits for it, because the state is behind one lock. Serving from the previous block's snapshot would remove that wait if it matters.

## Attestation and key management

A TD proves what it is running before it gets any secret. At boot it generates its output, TLS and one-time wrapping keys and quotes with REPORTDATA binding them to a KMS nonce. The KMS verifies the quote (dcap-qvl with Intel's latest TCB evaluation, Google's endorsement of the firmware, an approved firmware configuration and image, DEBUG off), seals the epoch, snapshot and blinding keys to the wrapping key, and signs a registration of the output key. Clients verify the same quote, bound to the TLS certificate, when they open a session. TDs run a locked, reproducible image (a unified kernel image with a dm-verity root, and no way in), whose measurements are approved only after a TD's boot event log checks out against the build.

The full flow, the measurements on GCP, TCB policy, the guest image, the KMS's trust and the roadmap from a single KMS to threshold release are in the [trust assumptions doc](verified-tee-order-book-trust.md#intel-tdx-in-depth).

## Replicas, replay and recovery

The finalized block log, with the batches it references, is the source of truth. Any TD holding the epoch keys can rebuild state from genesis or from a snapshot.

- **Replicas.** Run two or more TDs, ideally in different zones, all consuming the same block stream. One is designated to serve client sessions; the others verify. Commitments are compared per block.
- **Snapshots.** Every N blocks, a TD writes an encrypted snapshot (state plus the `BlockCommitment` it matches) to untrusted storage. A restarting TD loads the snapshot, checks its `state_root` against the signed commitment, and replays from there.
- **Divergence.** Replicas exchange signed commitments. If they differ at some height, every replica halts output signing and alerts, since a disagreement can't say which side is wrong. Replaying from the last agreed snapshot on a fresh TD identifies the faulty replica. Replicas compare what they computed (height, block hash, outcomes root, state root and market data hash), not the code measurement or the commitment chain, so replicas on different approved builds during an upgrade are still compared.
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
| Block and batch log | Not held by the TD | Stored by notaries |

Persistence is therefore just snapshots. The log already lives with the notaries, and every secret can be re-obtained from the KMS.

**Snapshots**

- Taken at a block boundary every N blocks, from that block's immutable change-set image, and encrypted and written by a background worker. N trades snapshot I/O against replay time on restart.
- **Contents:** the state in committed form, meaning every tree leaf (namespace, entity ID, encoded value) with the height it was last written at, which is its blinding version. Plus the light client's checkpoint, and the two secrets the tree doesn't commit to: channel keys, and the full notary set (only its hash is committed). The snapshot worker maintains this image from each block's change set, so `apply` never pauses for a snapshot.
- **Verified, not trusted.** Restore rebuilds the state from leaves alone, recomputes every blinded value hash, and requires the root to equal the commitment's `state_root`. The rebuilt state must also re-encode to exactly the committed leaves. Only the secrets rely on the AEAD alone. This required committing everything restore needs: chunk 7 found that each market's next time-priority number lived only in memory, and moved it into the market leaf.
- Encrypted with XChaCha20-Poly1305 under a KMS-released snapshot key, in 1 MiB segments that seal and open in parallel. Each segment's nonce is a random prefix plus its index. Its AAD is the clear header: format version, chain, the `BlockCommitment` the snapshot matches, and the segment count. So segments can't be reordered, dropped or moved between snapshots.
- Recovery tries the newest snapshot, falls back to older ones if one fails to open or verify, and falls back to genesis if none does.
- The host can serve an old snapshot. That is safe, because the TD replays forward from it. But the TD must not serve clients until it reaches the latest certified height (see TD I/O boundary).
- The snapshot key is released per measurement policy, and must also be released to approved *successor* measurements so upgrades can read old snapshots.

**Restart without downtime**

With two or more replicas, a restart is a failover:

1. The serving role moves to a caught-up replica.
2. Clients reconnect and re-attest.
3. The restarted TD attests, gets keys, restores, replays, and rejoins as a verifier.

Recovery time is snapshot load plus tree rebuild plus replay of up to N blocks, and replay has to outrun blocks that keep arriving. Measured in chunk 7 (Apple M4, 100k inputs/s of new blocks):

| Live orders | Restore (before replay) | Replay rate | Caught up, snapshot 150 blocks old |
| --- | --- | --- | --- |
| 1M | 0.75 s | 17.8 blocks/s | about 13 s |
| 10M | 10.2 s | 9.7 blocks/s | about 55 s |

Snapshots are about 76 bytes per leaf (79 MB at 1M live orders). Proposed N: 150 blocks (30 s). At 10M live orders, writing a snapshot slowed `apply` by about half for the 2 s it took, which needs a look on production hardware (see open questions).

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
    crypto/       # HPKE envelope, signatures, domain separation
    sequencer/    # batch producer: admission checks, batching, durable log, receipts (sans-IO)
    notary/       # notary batch store: verification, equivocation, proposals, availability check, gap repair, retention
    lightclient/  # TD-side block, certificate, notary-set and batch verification
    sim/          # deterministic simulation of ingress, ordering, availability and TD replicas
    td-node/      # TD binary: stream in, apply, sign, snapshot, serve sessions
    attest/       # configfs-tsm quotes, REPORTDATA binding, dcap-qvl verification and policy,
                  # Google firmware endorsements, event-log replay
    devnet/       # roles as processes, including the KMS (key release by policy) and the
                  # image approval tool
    client/       # order signing + encryption SDK
    feed/         # market-data relay: fan-out, history, gap fill (untrusted)
  deploy/image/   # reproducible TD guest image (mkosi: UKI, dm-verity root, no way in)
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
| Envelope encryption | `hpke` | P-256 + ChaCha20-Poly1305 (X25519 for one-time wrapping keys) |
| Quote verification | `dcap-qvl` | Pure Rust, SGX and TDX |
| Consensus (later) | Malachite | Reuse its certificate verification in `lightclient` |
| Async I/O (outside `state`) | `tokio` | Never inside `apply` |
| Property tests | `proptest` | Replay and invariant tests |

## Milestones and acceptance tests

Build outside the TEE first, behind traits for quote generation and key release, then move onto TDX. Each milestone has a test that must pass before the next one starts.

1. **M1: Deterministic core.** Build `types`, `book` and `state`, plus a mock light client.
    - Acceptance: replaying the same 1M-order log twice, and in two processes, yields identical `state_root` at every height. Property tests hold: no crossed book, conserved balances, monotonic nonces. A tree bulk-built from a snapshot's leaves has the same root as one maintained incrementally. A benchmark reports merkleization cost per block at 10k, 100k and 1M leaf changes per second.
2. **M2: Crypto and inputs.** Add HPKE envelopes, order signatures, deterministic rejections, and a sequencer plus a single notary emitting batches and `FinalizedBlock`s.
    - Acceptance: tampered, replayed, expired and undecryptable inputs each produce the expected recorded rejection. A block with a bad certificate halts processing.
3. **M3: Commitments and replicas.** Add signed `BlockCommitment`s, snapshots, and two replicas plus a divergence checker.
    - Acceptance: killing a replica and restoring from a snapshot reaches the same commitments. Injected nondeterminism is caught at the first divergent height. A blue/green switch at an announced height produces no gap in commitments. Recovery time is reported. The market-data feed hashes match `market_data_hash` across replicas.
4. **M4: TDX on GCP.** Build a reproducible guest image, configfs-tsm quotes, a dcap-qvl KMS with policy, and epoch-key release.
    - Acceptance: a TD with a modified binary, or with DEBUG on, is refused a key. Published expected measurements match the running TD's quote.
5. **M5: Latency and load.** Run the client SDK and load generator end to end.
    - Acceptance: report p50, p99 and p99.9 for order-to-ack and order-to-final, and throughput, on GCP TDX against a non-TDX baseline. There is no fixed target yet; the goal is real numbers.
6. **M6: Malachite.** Replace the single notary with a small Malachite notary set.
    - Acceptance: no changes to `state` or `book`. Notary-set rotation is verified by the TD.

## Open questions

- [x] Envelope format: order channels with signed orders (113 bytes) as the primary path; per-order HPKE (184 bytes with P-256) as the fallback.
- [ ] Anti-spam for `OpenChannel` and for per-order HPKE on notary endpoints: fee proof, anonymous rate-limit tokens, or per-IP limits?
- [ ] Header blinding: worth having the sequencer hold a KMS-issued header key, so notaries can't link a channel's orders?
- [ ] Order channel collection defaults: 24-hour max lifetime, 1-hour idle timeout and 16 channels per account are proposed; confirm against expected client behavior.
- [x] Block-time target: 200 ms (batch-design measurements). Propose timeout about 300 ms (modeled; confirm with the prototype's failure test).
- [ ] Market-data disclosure policy per market: full L2 every block leaks most orders in thin markets (90% at one order per market per block). Proposed default for thin markets: top 5 levels, quantities in buckets, no counts, published every 5 blocks; full L2 for liquid markets. Needs a per-market policy setting, and a rule for when a market counts as thin.
- [ ] Snapshot interval: 150 blocks (30 s) proposed, from chunk 7's recovery measurements. At very large books (10M live orders), snapshot export slows `apply` by about half while it runs: confirm on production hardware, and if it holds, use incremental snapshots or a structure with cheap clones.
- [ ] Key-context activation for pipelining: do registrations, rotations and channel opens take effect at h+2, so pre-validation of h+1 can overlap `apply(h)`, or does pre-validation wait for `apply(h)`?
- [ ] Multiple sequencer instances: several batch chains merged into one log by one notary set, or separate notary sets?
- [x] Batch delivery: the sequencer pushes; a notary fetches missing batches by hash (implemented and measured in the prototype). TD replicas fetch from notaries.
- [ ] Inclusion: honest-proposer rule for now (bound f + 1 heights). Whether to add availability certificates via vote extensions for a tighter, enforced bound k. Batch interval 20 ms and cap 5,000 transactions, as measured.
- [ ] Batch acks: only needed for availability certificates; they would ride on Malachite vote extensions.
- [ ] Run the sequencer in a TD, so its arrival-order code is attested?
- [ ] Retention: a 24–72 hour hot window on notaries, then content-addressed object storage (proposed; about 1 TB per day per notary at 100k tx/s).
- [ ] Client acks: pre-confirmation at proposal time, or ack only at finality?
- [ ] Settlement target for the first checkpoint verifier: which chain, and on-chain quote verification (Automata) or an attestor-quorum signature? Proposed in the [settlement doc](verified-tee-order-book-settlement.md): k-of-n TD checkpoint signatures, with keys registered by a custody signature.
- [x] Canonical encoding: borsh.
- [ ] Protocol hash: SHA-256 (recommended: already in the TCB, EVM precompile, zkVM acceleration) unless settlement becomes a zkVM proof in a zkVM that favors BLAKE3. The spike found no meaningful performance difference.
- [ ] Epoch key rotation cadence, and whether old epochs are kept for auditors.
- Trust and attestation questions (guest image, TCB recovery, settlement threshold, cloud binding) are tracked in the [trust assumptions doc](verified-tee-order-book-trust.md#open-questions).
- [ ] Where Signet fits: threshold key release for epoch keys as the first integration point.


> **Review — suggested answers:**
> - **Encoding:** borsh. It is specified and designed to be canonical; bincode's defaults vary by version. Either way, reject trailing or non-canonical bytes when decoding.
> - **Client acks:** ack only at finality for the PoC. Pre-confirmations add a trust story you don't need yet.
> - **Signet:** threshold epoch-key release is the right first integration point. Do it early (see Attestation).
