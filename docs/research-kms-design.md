# KMS Design: Epoch Key Management for the Verified Order Book

7 October 2026 · Paul O'Leary

## Summary

The KMS is a small, separate set of nodes that generates a fresh encryption key every epoch, publishes the public half to clients, and releases the private half only to attested order-book TEEs. It is the root of trust for order confidentiality. It is much simpler than Signet: it manages protocol keys only, has no external auth, and never needs to reshare a long-lived key.

Decisions in this doc:

| Topic | Decision |
| --- | --- |
| Epoch key | Fresh FROST-style (Pedersen) DKG per epoch on a curve; one shared public key |
| Threshold | 2/3+1 of KMS nodes, for key reconstruction and for governance |
| Membership source of truth | A registry contract on Ethereum |
| Membership changes | Take effect at the next epoch boundary; no resharing |
| Node identity | LMS hash-based signatures (RFC 8554), verified on-chain, one signature per epoch |
| Client trust in the epoch key | Quorum of registered KMS identities, not the TEE attestation chain |
| Future-proofing | Versioned cipher suite per epoch, an on-chain minimum suite, and a generic per-node key layer that works with any encryption scheme |
| Transport | TLS 1.3 with hybrid key exchange; identity bound to the session at the application layer |

The threat that prompted this design is a mathematical break of elliptic-curve cryptography, possibly AI-driven and arriving before quantum computers. The design does not assume any single replacement is safe. It relies on short key lifetimes first, and on the ability to add independent layers by configuration.

PoC scope is deliberately small: curve-only epoch keys, an ordinary Ethereum account as node identity, and the plumbing that makes every later upgrade a switch. See Phasing.

## Threat model

We design for a "post-AI" break, not only a post-quantum one. The trigger was Justin Drake's 7 October 2026 warning, following OpenAI's release of 722 machine-generated mathematical manuscripts, that fast classical key recovery for elliptic curves could arrive in months. Nothing in that release breaks elliptic curves, and the timeline is speculative. The useful conclusion is narrower: "experts have tried for decades" is weaker evidence than it was, for every scheme built on structured mathematics.

### What that implies

| Primitive | Structured assumption? | Position |
| --- | --- | --- |
| Hash functions (SHA-256) | No | Safe basis for signatures |
| Elliptic curves | Yes | In use today; treat as breakable with effort |
| Lattices (ML-KEM, ML-DSA) | Yes | A quantum hedge, not an AI hedge |
| Code-based (Classic McEliece) | Yes, unrelated to the two above | Useful as an independent layer |
| Symmetric encryption | No | Safe; needs a way to share keys |

Two consequences drive the design:

- **Signatures can avoid structure entirely.** Hash-based signatures need only a hash function. We use them for node identity.
- **Encryption cannot.** There is no hash-only public-key encryption. For epoch keys we rely on short exposure, then on stacking unrelated assumptions, then on pre-shared symmetric keys where a client can support them.

### Bounded secrecy is the main defence

Order data does not need to stay secret forever, and may be deliberately unblinded after a delay. An epoch key therefore only has to survive its exposure window:

```
T_exposure = T_lead + T_epoch + T_unblind_delay
```

An attack matters only if it recovers a key faster than this window. Drake's scenario was about one week per key on a large GPU cluster. A one-day epoch with a short lead time beats that with curve keys alone. If attacks get faster, shortening the epoch is the first response and needs no new cryptography.

This argument fails against an attack with a large one-time precomputation per curve and cheap per-key work afterwards. That shape is why the design keeps the ability to add non-curve layers.

### Adversaries considered

| Adversary | Goal | Main defence |
| --- | --- | --- |
| Fewer than 1/3 of KMS operators, colluding | Read order flow | Threshold; shares held in TEEs |
| A single compromised KMS enclave | Extract key material | Threshold; vendor diversity |
| Notaries / sequencer | Read or front-run orders | They only see ciphertext |
| Network observer recording traffic | Decrypt later | Short key lifetime; hybrid transport |
| Party able to forge curve signatures | Impersonate a KMS node, join key generation | Hash-based identity |
| Operator feeding a stale chain view to its enclave | Use a revoked measurement or member | Verified chain state inside the enclave |

### Out of our control

- **TEE attestation.** TDX quotes are signed with ECDSA P-256 up to Intel. If curves break, attestation is forgeable. We limit what depends on it: clients do not rely on it, only the KMS-to-TEE key release does.
- **Ethereum itself.** Its transaction signatures and consensus are curve-based. The registry inherits Ethereum's own migration.
- **A compromised order-book TEE.** It sees plaintext by design. Nothing in the KMS prevents that.

## Roles and trust model

Four roles and an on-chain registry, with the KMS as the root of trust for confidentiality. KMS nodes are cheap and simple to run, so they can be numerous and diverse; notaries are heavier and are not trusted with secrets.

```mermaid
flowchart LR
    C["Client<br/>encrypts to epoch key"]
    N["Notaries (Malachite)<br/>order ciphertext only"]
    T["Order-book TEEs<br/>decrypt and match"]
    K["KMS nodes, 2/3+1 threshold<br/>fresh DKG key per epoch; hold shares only"]
    R["Registry contract on Ethereum<br/>members, allowed measurements,<br/>minimum suite, key hashes; read by all"]
    C -- "encrypted orders" --> N
    N -- "ordered ciphertext" --> T
    K -- "epoch public keys" --> C
    K -- "key shares, after attestation check" --> T
    K -- "one signed post per epoch" --> R
```

Orders flow left to right as ciphertext. Keys flow from the KMS: public keys to clients, private shares only to attested TEEs.

| Role | Job | Sees plaintext orders? | Trusted for |
| --- | --- | --- | --- |
| Client | Encrypts orders to the epoch key | Its own | Nothing |
| Notary (Malachite node) | Orders encrypted inputs | No | Ordering and liveness |
| Order-book TEE | Decrypts, matches, produces deterministic output | Yes | Correct execution, via attestation |
| KMS node | Generates epoch keys, holds shares, releases to attested TEEs | No | Confidentiality, as a 2/3+1 quorum |
| Registry contract (Ethereum) | Holds membership, allowed measurements, minimum suite, key commitments | No | Being the single source of truth |

### Trust statements

- **Confidentiality holds unless** 2/3+1 KMS nodes collude or are compromised, or an order-book TEE is compromised.
- **KMS nodes run in TEEs as hardening, not as the guarantee.** With shares inside enclaves, colluding operators would also have to break their own enclaves. The security argument still rests on the threshold.
- **KMS nodes should be diverse.** If every node runs TDX on one cloud, one flaw defeats the threshold. Spread nodes across TEE vendors (TDX, SEV-SNP, Nitro) and clouds. This is practical for the KMS and probably not for the order-book TEEs.
- **Clients trust the registry and a KMS quorum.** They do not need to verify a TEE quote to trust an epoch key.
- **KMS nodes trust attestation only at key release**, checked against the on-chain measurement allowlist.

### Threshold

The reconstruction threshold is t = floor(2n/3) + 1. Orders stay secret unless t nodes collude. The system stays live with up to n − t nodes offline. Lowering t trades secrecy for liveness; the value is set per epoch in the registry.

## Requirements

### Functional

| ID | Requirement |
| --- | --- |
| F1 | Generate a fresh epoch encryption key each epoch with no single party ever holding the private key outside an attested TEE. |
| F2 | Publish the next epoch's public key before that epoch starts, authenticated by a quorum of registered KMS identities. |
| F3 | Release epoch key material only to order-book TEEs whose attestation matches an allowed measurement. |
| F4 | Keep the KMS out of the per-order path. Clients and TEEs talk to the KMS at most once per epoch. |
| F5 | Support adding and removing KMS nodes, effective at the next epoch boundary, without resharing. |
| F6 | Epoch length is a protocol parameter. One day is the default. |
| F7 | Support unblinding an epoch by releasing its private key after a configured delay, authorised by a quorum. |
| F8 | Manage protocol keys only. No external authentication (OAuth, SIWE) and no per-user keys. |

### Security

| ID | Requirement |
| --- | --- |
| S1 | Order confidentiality holds against any coalition smaller than 2/3+1 of KMS nodes. |
| S2 | No KMS secret outlives its epoch. Private key shares are deleted at epoch end unless held for unblinding. |
| S3 | Node identity signatures are hash-based, so forging a node does not depend on curve security. |
| S4 | The governance threshold is at least the key threshold. |
| S5 | Clients reject any epoch announcement whose suite is below the on-chain minimum. |
| S6 | A KMS enclave verifies chain state itself and does not trust its operator's view of the registry. |
| S7 | A node restored from backup cannot be made to reuse a one-time signing key. |

### Agility

| ID | Requirement |
| --- | --- |
| A1 | The encryption suite is versioned per epoch and can change at any epoch boundary. |
| A2 | Adding an encryption layer of a new type requires no new threshold cryptography. |
| A3 | The identity scheme can be replaced by registering a new (scheme, public key) pair signed by the old one. |
| A4 | Clients ship support for a layer before it is activated. |

### Non-goals

- Resharing long-lived keys across membership changes (Signet's core problem).
- Threshold signing on behalf of users.
- Hiding order data from the order-book TEEs.
- Permanent secrecy of order data.

## Key hierarchy

Each KMS node has one long-lived key that signs once per epoch, and everything else is derived fresh each epoch. Keeping the root key's job this small is what makes a hash-based scheme practical.

```mermaid
flowchart TD
    ROOT["LMS root identity key<br/>long-lived; signs one post per epoch"]
    TK["Epoch transport key<br/>one epoch; authenticates channels"]
    PN["Per-node layer keys<br/>optional; one epoch; any KEM"]
    SK["Shared epoch key<br/>from the DKG; held as shares"]
    CS["Client session key<br/>one per client per epoch; encrypts orders"]
    ROOT -- "commits to hash" --> TK
    ROOT -- "commits to hash" --> PN
    TK -- "authenticates the DKG" --> SK
    SK -- "clients encapsulate" --> CS
    PN -- "clients encapsulate" --> CS
```

| Key | Holder | Lifetime | Used for | Type |
| --- | --- | --- | --- | --- |
| Root identity | Each KMS node | Long; rotated by registering a new root | One on-chain post per epoch; governance votes | LMS (hash-based) |
| Epoch transport key | Each KMS node | One epoch | Node-to-node channels; releasing shares to TEEs | Any; short-lived |
| Shared epoch key | KMS set, as shares | One epoch | Clients encapsulate to it | Curve key from DKG |
| Per-node epoch keys (optional layer) | Each KMS node | One epoch, or longer for large keys | Clients encapsulate a share to each | Any KEM |
| Client session key | Client and order-book TEEs | One epoch | Symmetric encryption of orders | AEAD key |

Rules:

- The root key never signs a handshake or a protocol message. It signs the node's epoch post, which commits to the hashes of that node's transport key and per-node keys.
- All off-chain authentication uses the epoch transport key.
- The transaction that carries an epoch post can be sent by anyone. Authority comes from the LMS signature the contract verifies, so the gas-paying account carries no trust.

## Epoch encryption scheme

A client sets up one session key per epoch by encapsulating to the epoch's published keys, then encrypts each order symmetrically. The set of published keys is a versioned suite, so layers can be added without changing the flow.

### Base layer: shared curve key

- **Generation.** The current KMS set runs the existing FROST-style Pedersen DKG. Output: a public key Y and one share per node. The private scalar never exists in one place inside the KMS.
- **Curve.** Use P-256, secp256k1 or ristretto255. Do not use X25519 for this key: its scalar clamping does not compose with secret sharing.
- **Client.** Generates an ephemeral key pair, computes the Diffie-Hellman shared secret with Y, and sends the ephemeral public key. This is standard HPKE-style DHKEM.
- **Order-book TEE.** Reconstructs the private scalar from shares released at epoch start, then computes the same shared secret locally.
- **Limit.** The DKG produces curve keys only. It cannot produce lattice, code-based or hash-based keys.

### Session model

1. Once per epoch, the client sends a **session setup** message containing its encapsulations. It goes through the notaries like any other input.
2. Each order is then encrypted with the session key using an AEAD and a per-message counter.
3. Every order-book TEE processes the session setup in sequence order and derives the same session key.

This keeps per-order overhead to an AEAD tag and avoids a public-key operation per order. The cost is that the sequencer can link one client's orders within an epoch. Clients that care can open several sessions.

### Session key derivation

The session key is a hash over a list of shared secrets, one per active layer, plus context:

```
session_key = HKDF(
  secrets = ss_1 || ss_2 || ... || ss_k || [psk],
  info    = suite_id || epoch || H(announcement) || H(session_setup_ciphertexts)
)
```

The KDF takes a list from day one, even though the PoC has one entry. Binding the announcement hash prevents a key from one epoch or suite being replayed in another. An optional pre-shared key per client is the only input that depends on no structured assumption.

### Epoch announcement

One object per epoch, fetched by clients and committed on-chain by hash:

```
EpochAnnouncement {
  epoch:        uint64
  suite_id:     uint16            // must be >= registry.minSuite
  valid_from, valid_to: timestamp
  members:      [node_id]         // the KMS set for this epoch
  threshold:    uint16
  shared_key:   bytes             // Y from the DKG
  dkg_commitments_hash: bytes32   // lets TEEs verify released shares
  node_keys:    [ { node_id, transport_key, layer_keys: [ {scheme, pubkey} ] } ]
}
```

Each node's epoch post on-chain commits to the hash of its own entries. The announcement is valid when 2/3+1 members have posted matching commitments.

### Generic layer: per-node keys

This is the mechanism for every scheme the DKG cannot produce. It needs no coordination between KMS nodes and works with any key-encapsulation scheme.

1. Each KMS node generates its own key pair of the layer's scheme and publishes the public key in the announcement.
2. The client picks a random 32-byte secret, splits it into n Shamir shares with threshold t, and encapsulates share i to node i's key.
3. The client also sends a hash commitment to the secret.
4. KMS nodes release their per-node private keys to attested order-book TEEs at epoch start, alongside their DKG share.
5. A TEE decapsulates t shares, reconstructs the secret, checks it against the commitment, and feeds it to the KDF as one more entry.

With several layers active, the client encapsulates each share under every layer for that node and hashes the results. An attacker must break all layers to learn one share, and still needs t shares.

### Determinism rules

All order-book TEEs must reach the same result, so three rules are mandatory:

- **Agreed key set.** Which nodes' keys were released for an epoch is a sequenced record. TEEs reconstruct from the lowest-indexed t nodes in that record, not from whichever keys they happen to hold.
- **Commitment check.** If the reconstructed secret does not match the client's commitment, every TEE rejects the session the same way. A client cannot make replicas diverge by sending inconsistent shares.
- **Share verification.** A TEE verifies each released DKG share against the DKG's public commitments before use, and verifies the reconstructed key against Y.

### Sizes per session setup

| Layer | Client ciphertext | Announcement cost |
| --- | --- | --- |
| Base (shared curve key) | ~33–65 bytes | One public key |
| Per-node, curve | ~80 bytes per node | 32 bytes per node |
| Per-node, ML-KEM-768 | ~1.1 KB per node | ~1.2 KB per node |
| Per-node, Classic McEliece | ~130–250 bytes per node | ~261 KB per node |

Figures are approximate and should be confirmed against the specifications before wire formats are fixed.

### Alternatives considered

| Alternative | Why not the default |
| --- | --- |
| KMS threshold-decrypts each session without releasing the key | Puts the KMS in the session path; violates F4 |
| One seed shared among KMS enclaves, deriving non-curve keys | Security then rests on the TEE, not the threshold. Acceptable only as an additional layer |
| Reconstruct the DKG scalar and use it as a seed for other key types | DKG commitments are curve-based; a curve break reveals the seed and everything derived from it |
| Per-node keys only, no DKG | Viable and simpler for the KMS. Costs a larger client ciphertext and loses the single compact key. See Open questions |

## Epoch lifecycle

Epoch N+1's key is generated and published during epoch N, released to TEEs at the boundary, and deleted or unblinded after it ends. Each KMS node signs with its root key exactly once per epoch.

```mermaid
flowchart LR
    subgraph EN["Epoch N"]
        A["DKG<br/>from 50%"] --> B["Posted on-chain<br/>by 75%"]
    end
    subgraph EN1["Epoch N+1"]
        C["Released to attested TEEs<br/>at the boundary"] --> D["In use<br/>clients encrypt to this key"]
    end
    subgraph EN2["Epoch N+2 onward"]
        E["Held for unblinding<br/>(optional)"] --> F["Shares published,<br/>or deleted"]
    end
    B --> C
    D --> E
```

The exposure window runs from "Posted" to "Shares published, or deleted": lead + epoch + unblinding delay. The diagram is schematic; every duration is a registry parameter.

### Steps for epoch N+1

1. **Snapshot membership.** At a fixed point in epoch N, every node reads the registry at a finalized block. That set and threshold are fixed for epoch N+1.
2. **Generate per-node keys.** Each node creates its epoch N+1 transport key and any per-node layer keys.
3. **Run the DKG.** Nodes connect over channels authenticated by their epoch N transport keys. DKG messages are individually signed with the transport key, so a complaint against a misbehaving node is verifiable evidence.
4. **Post once.** Each node sends one on-chain post, signed with its LMS root key, committing to the hash of the epoch N+1 announcement and of its own transport and layer keys.
5. **Announcement becomes valid** when 2/3+1 members have posted matching commitments. Clients fetch the announcement bytes from any KMS node and check them against the chain.
6. **Release at the boundary.** Each order-book TEE presents an attestation quote that binds a fresh encryption key and the epoch number. Each KMS node checks the measurement against the on-chain allowlist, then sends its DKG share and per-node private keys encrypted to that TEE.
7. **Record the release set.** Which nodes released is written as a sequenced record, for the determinism rule above.
8. **Serve the epoch.** Clients set up sessions and submit orders. The KMS is idle apart from serving late-joining TEEs.
9. **End of epoch.** TEEs delete the epoch's key material. KMS nodes delete theirs, or hold it until the unblinding time.

### Default timing

| Parameter | Default | Note |
| --- | --- | --- |
| Epoch length | 24 hours | Protocol parameter in the registry |
| DKG for next epoch starts | 50% through the current epoch | |
| Posts due | 75% through the current epoch | Gives clients about 6 hours of lead |
| Exposure window | About 30 hours plus the unblinding delay | Lead + epoch + delay |

### Unblinding

If order data is to be published after a delay, unblinding is the release of the epoch's private key:

- For the shared key, a quorum of nodes publishes their shares. Anyone can reconstruct the key, check it against the published public key, and decrypt the sequenced log.
- For per-node layers, each node publishes its per-node private key.
- A single node cannot unblind early. That property is the main reason to keep a threshold-held key even though the order-book TEEs see plaintext anyway.

Identity or account linkage may need to stay hidden longer than order contents. If so, it must be encrypted under a separate, longer-lived key, which then needs stronger protection than the epoch key. See Open questions.

### Replay and new replicas

Once an epoch's keys are deleted, its ciphertext log cannot be replayed. A new order-book TEE therefore starts from an attested state snapshot taken at an epoch boundary, not from genesis. After unblinding, anyone can verify an epoch by replay.

### Failure handling

| Failure | Behaviour |
| --- | --- |
| Up to n − t KMS nodes offline at release | No impact; a TEE needs t shares |
| A node misbehaves in the DKG | Signed messages identify it; rerun without it; evidence can go to governance |
| Fewer than 2/3+1 posts by the deadline | No valid announcement for N+1. Proposed: extend epoch N's key for at most one epoch, then stop accepting new sessions |
| A TEE joins mid-epoch | Requests release as normal; catches up from the latest snapshot |
| A member is removed mid-epoch | It keeps its share for the current epoch only; it is excluded from the next DKG |

## Registry contract

One contract on Ethereum is the source of truth for who the KMS nodes are, what software may receive keys, and which keys belong to each epoch. Clients, KMS enclaves and order-book TEEs all read the same place.

### State

| Item | Contents | Changed by |
| --- | --- | --- |
| Members | Per node: (scheme ID, identity public key), last used signature index, status | Governance vote |
| Allowed measurements | TEE measurements for KMS nodes and for order-book TEEs | Governance vote |
| Parameters | Epoch length, threshold rule, minimum suite, unblinding delay | Governance vote |
| Epoch posts | Per node per epoch: commitment hash | That node, with an identity signature |
| Verifiers | Scheme ID to verifier contract address | Governance vote |

### Governance

The current KMS set governs itself: a proposal passes when 2/3+1 of members sign it with their identity keys.

- **The vote threshold must be at least the key threshold.** If a simple majority could admit members, a majority could pack the set until it controlled 2/3+1, and the real secrecy threshold would silently become one half.
- **Measurement changes use the same vote.** A code upgrade is effectively a membership change for every node at once.
- **Changes take effect at the next epoch boundary**, through the membership snapshot.
- **New member registration includes** its identity key, scheme ID and an initial transport key commitment, so it can join the next DKG.
- **Each vote consumes one LMS signature.** Size the identity tree for daily posts plus governance activity.

### Pluggable identity verification

The contract never hard-codes a signature scheme. Each member record carries a scheme ID, and the contract dispatches to a verifier:

```solidity
interface IIdentityVerifier {
    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external view returns (bool);
}
```

For the PoC, scheme 0 is a plain ECDSA check against an Ethereum address. The LMS verifier is scheme 1. A node moves between schemes by registering a new (scheme ID, public key) pair signed with its current key.

### Signed message format

Every identity-signed message is domain-separated so a signature cannot be replayed elsewhere:

```
message = H( "KMS-REGISTRY-V1" || chain_id || registry_address || node_id || kind || epoch || payload_hash )
```

### Where the bytes live

Ethereum holds hashes only. The announcement bytes are served by the KMS nodes over HTTPS, and clients verify them against the on-chain hash.

| Option for the bytes | Fit | Note |
| --- | --- | --- |
| Served by KMS nodes | Default | The system cannot run without them anyway |
| Blobs | Optional second source | Suits short-lived data; guards against selective withholding |
| Calldata | Small keys only | Too expensive for McEliece-sized keys |

If blobs are used, clients must still check our own keccak hash stored in the contract. Blob commitments are pairing-curve cryptography, which is among the things this design assumes could fail.

### Reading the registry from inside a TEE

An operator controls its enclave's network and can present a stale or forged chain view, for example one that still lists a revoked measurement. Each KMS enclave and each order-book TEE must verify chain state itself, through a light client or agreement across several independent RPC sources, and must reject state older than a freshness bound. This is requirement S6 and is not yet designed in detail.

## Node identity with LMS

Node identity keys use LMS, the stateful hash-based signature scheme standardised in RFC 8554 and approved in NIST SP 800-208. Its security rests on SHA-256 alone, and a candidate on-chain verifier already passes the RFC's test vector.

### Why LMS

| Need | How LMS meets it |
| --- | --- |
| Address-like identity on-chain | The public key is 56 bytes: two type codes, a 16-byte identifier and a 32-byte Merkle root |
| No dependence on curve security | Verification is SHA-256 calls only |
| Verifiable in the EVM today | SHA-256 is a precompile; no protocol change needed |
| Low signing volume | A height-10 tree gives 1,024 signatures; height-15 gives 32,768 |
| Not homemade | Independent signer libraries exist to test against (Rust hbs-lms, Python pyhsslms, a JDK verifier) |

Stateless SPHINCS+ (SLH-DSA) was rejected because it solves a state problem we do not have, at several times the size and cost. XMSS is equally valid but more intricate to verify. Gas-tuned keccak variants are cheaper but leave the standard and its test vectors.

### Parameters

- **Tree:** `LMS_SHA256_M32_H10` for the PoC; H15 for production, to leave room for governance votes and retries.
- **One-time signature:** `LMOTS_SHA256_N32_W4`. Signatures are about 2.5 KB.
- **Single tree.** No multi-level HSS wrapper; rotation is done by registering a new root.

### How verification works

1. Hash the message with the key identifier, leaf index and a per-signature random value.
2. Split that hash plus a checksum into 67 four-bit digits.
3. For each digit, run a hash chain from the value in the signature to the chain's end. Hash the 67 results into the one-time public key.
4. Hash that into a leaf and walk the Merkle path to the root.
5. Accept if the result equals the root in the registered public key.

Every hash includes the key identifier, the leaf index and its position. That ties each hash to one key and one place, which blocks attacks that target many keys at once. It is the reason to follow the RFC byte for byte.

### Candidate verifier

A Solidity library, `LMS.sol`, implements RFC 8554 Algorithms 4b and 6a. It is 176 lines with comments, about 130 of code, in five short functions. It has one line of assembly, inside a bounds-checked helper. It uses no storage and makes no external calls. Source is in the Appendix.

| Test | Result |
| --- | --- |
| RFC 8554 Appendix F, Test Case 1, both signatures in the chain | Pass |
| 12 signatures from pyhsslms across 6 parameter sets | Pass |
| 9 corruptions per signature: message, identifier, root, leaf index, random value, chain value, path, length, type code | All rejected |

Measured execution gas for one verification, before calldata (add roughly 40–100k):

| Parameter set | Signature size | Gas |
| --- | --- | --- |
| H10, W4 | 2,508 bytes | ~500,000 |
| H15, W4 | 2,668 bytes | ~570,000 |
| H5, W2 | 4,460 bytes | ~390,000 |
| H5, W8 | 1,292 bytes | 2.8–3.8 million |

These are from the readable, unoptimised version, compiled with solc 0.8.28 and run under Foundry. Worst case for W4 is about twice the typical figure. At one signature per node per day, cost is not a constraint.

**Status: unaudited candidate code.** Passing vectors shows it accepts valid signatures and rejects simple corruptions. It does not replace a review. Because the scheme is standard, an auditor can differential-test it against several independent implementations.

### State handling

A leaf must never sign two different messages. The verifier library does not enforce this; the registry and the node do.

- **The registry stores the last used leaf index per node** and rejects any signature whose index is not strictly greater.
- **Gaps are allowed.** If a signed transaction fails to land and the node needs to sign something different, it must move to a fresh leaf. A leaf may only ever re-sign the identical message.
- **The chain is the counter.** Before signing, the node reads its last used index from the registry and signs with the greater of that and its local high-water mark, plus one. A restore from backup therefore cannot cause reuse. This satisfies S7.
- **Private key storage** is a seed inside the KMS enclave; leaf keys are derived from it.

### Rotation

- When a tree is close to exhausted, the node registers a new (scheme ID, public key), signed by the current key.
- The same operation changes scheme. This is requirement A3.
- A node that exhausts or loses its key without rotating must be re-admitted by governance.

## Channels

All KMS channels use stock TLS 1.3 with hybrid key exchange for secrecy, and authenticate peers at the application layer against the registry. Certificates carry no trust.

### Pattern

1. **Channel.** TLS 1.3 with the X25519MLKEM768 hybrid group. It is on by default in Go 1.24+ and built into OpenSSL 3.5, so this is mostly a version requirement.
2. **Certificates.** Self-signed and throwaway, generated per process start. Peers do not validate them.
3. **Identity.** After the handshake, each side signs a value derived from that specific session (the TLS exporter) with its epoch transport key. The peer checks the signature against the transport key committed on-chain for that node and epoch.

Step 3 binds identity to the session, so a forged certificate gains an attacker nothing. libp2p's TLS transport uses a similar pattern, if the team prefers to build on it.

### Channel types

| Channel | Authenticated by | Carries |
| --- | --- | --- |
| KMS node to KMS node | Both sides' epoch transport keys | DKG messages, each also individually signed |
| Order-book TEE to KMS node | TEE: attestation quote binding the session. KMS: epoch transport key | Released shares and per-node private keys |
| Client to KMS node | KMS side only, optional | Announcement bytes; integrity comes from the on-chain hash |

### Notes

- **Why hybrid key exchange.** Recorded traffic can be decrypted later if key exchange breaks, so it is the part worth hardening first. TLS has deployed this widely; it costs nothing to adopt.
- **Why not rely on TLS certificates for identity.** The TLS ecosystem is moving to lattice signatures for authentication, sized for web use. We have no certificate authorities and a registry of our own, so application-layer identity is simpler and lets the transport key be any type.
- **Released key material is additionally encrypted** to the key bound in the TEE's quote, so TLS is not the only protection on shares in transit.

## Crypto agility

Every defence beyond the base scheme is a switch that takes effect at an epoch boundary. The work is making sure each switch can be flipped by configuration, because a break may not be announced and there may be no clear moment to react.

| Switch | What it changes | What must already exist |
| --- | --- | --- |
| Shorten the epoch | Shrinks the exposure window | Epoch length as a registry parameter |
| Raise the minimum suite | Forces clients onto a stronger suite | Clients enforcing the on-chain minimum (S5) |
| Add a per-node layer | Adds an independent assumption to epoch encryption | List-based KDF; per-node key slots in the announcement; client support shipped |
| Require a client pre-shared key | Adds a symmetric-only input | KDF slot for it; an onboarding process |
| Change identity scheme | Replaces LMS or its parameters | Pluggable verifier; (scheme ID, public key) records |
| Change transport key type | Replaces the off-chain signature scheme | Transport key type recorded in the announcement |

### Candidate layers for epoch encryption

Choose layers whose mathematics are unrelated, so one breakthrough does not defeat two.

| Order | Layer | Assumption family | Why |
| --- | --- | --- | --- |
| Base | Shared curve key from DKG | Elliptic curve | Already built; compact |
| First | Per-node ML-KEM-768 | Structured lattice | NIST standard, well supported, about 1 KB per node |
| Second | Per-node Classic McEliece | Codes; unbroken since 1978 | Independent of both above; tiny ciphertexts; large public keys |
| Per client | Pre-shared symmetric key | None beyond symmetric crypto | The only layer outside structured mathematics |

More conservative variants exist within each family: FrodoKEM for lattices without ring structure, at about 10 KB per key. Isogeny-based schemes and RSA are excluded.

### Policy

- An extra layer costs about 1 KB per KMS node per client per epoch. That is cheap enough to turn on preemptively once past the PoC.
- Large keys such as McEliece can be given a longer lifetime than the epoch, for example a week, to limit publication cost. It is a backstop layer, so longer exposure is acceptable.
- Agility is mainly for schemes that do not exist yet. The per-node construction is what makes those a configuration change.

## Phasing

The PoC builds the base scheme and all the plumbing for later switches, and defers every scheme that is not already in hand.

| Phase | Epoch encryption | Node identity | KMS runtime | Registry governance |
| --- | --- | --- | --- | --- |
| 0. PoC | Shared curve key from DKG | Ethereum account behind the pluggable verifier | Plain servers or single-vendor TEE | Admin key or multisig |
| 1. Hardened | Add per-node ML-KEM layer; hybrid TLS | LMS, after verifier audit | TEEs with on-chain measurement allowlist | 2/3+1 vote of members |
| 2. Diverse | Add per-node McEliece; optional client pre-shared keys | LMS H15; rotation exercised | Multiple TEE vendors and clouds | Same, with measured chain-state verification |

### PoC build list

- [ ] KMS node service: membership snapshot, per-epoch DKG, share storage, deletion at epoch end
- [ ] Epoch announcement format with suite ID, and list-based session key derivation
- [ ] Registry contract: members, measurements, parameters, epoch posts, pluggable verifier interface (scheme 0 = ECDSA)
- [ ] Key release: attestation check against the allowlist, share encryption to the TEE's quoted key
- [ ] Order-book TEE: share verification, key reconstruction, session setup handling, release-set record
- [ ] Client SDK: announcement fetch and hash check, minimum-suite enforcement, session setup, AEAD per order
- [ ] Signed DKG messages for verifiable complaints
- [ ] Unblinding path: quorum share release and public verification

### Parallel track

- [ ] Review and harden `LMS.sol`; add differential tests against a second library
- [ ] Registry support for last-used-index tracking and (scheme ID, public key) rotation
- [ ] LMS signer inside the KMS node, with the chain-as-counter rule
- [ ] External audit of the verifier before it becomes scheme 1

### Gates between phases

- **0 to 1:** LMS verifier audited; chain-state verification inside enclaves designed; client SDK ships the per-node layer dormant.
- **1 to 2:** A second TEE vendor running a KMS node in test; announcement distribution proven at McEliece sizes.

## Open questions

- [ ] **How long must order data stay secret, and what is unblinded?** Working assumption: not forever. Decide the unblinding delay, and whether account linkage is unblinded with order contents or kept under a separate longer-lived key.
- [ ] **Keep the DKG, or run per-node keys only?** Per-node-only is simpler for the KMS and extends to any scheme. The DKG gives one compact key and a small client ciphertext. Current plan keeps the DKG as the base.
- [ ] **How does an enclave verify Ethereum state?** Light client versus multiple RPC sources, and the freshness bound. Applies to KMS nodes and order-book TEEs.
- [ ] **What happens when a DKG round fails?** Proposed: extend the current key for at most one epoch, then stop accepting new sessions.
- [ ] **Which curve for the shared key?** P-256, secp256k1 or ristretto255. Depends on what the existing FROST implementation supports.
- [ ] **Initial KMS set size and operators.** Sets the threshold and the per-client ciphertext size for per-node layers.
- [ ] **Who bootstraps the registry?** The genesis member set and the handover from an admin key to member governance.
- [ ] **Recovery if more than a third of KMS nodes are lost.** With self-governance and a 2/3+1 threshold there is no path back without an escape hatch. Decide whether one exists and who holds it.
- [ ] **Is the per-epoch client session linkability acceptable?** If not, define a multi-session or per-order mode.
- [ ] **Snapshot format and attestation** for new order-book TEEs joining after keys are deleted.
- [ ] **Does Signet reuse any of this?** The LMS identity work and hybrid transport apply there directly; the epoch key scheme does not.

## Appendix

### Glossary

| Term | Meaning here |
| --- | --- |
| Epoch | The period one encryption key is valid for; one day by default |
| Encapsulation | Using a public key to produce a fresh shared secret plus a ciphertext only the private-key holder can open |
| KEM | A key-encapsulation scheme: key generation, encapsulate, decapsulate |
| DKG | Distributed key generation: nodes jointly create a key so that each holds only a share |
| Suite | The versioned list of encryption layers active in an epoch |
| Layer | One encryption scheme contributing a shared secret to the session key |
| LMS | Leighton-Micali Signatures, a stateful hash-based signature scheme (RFC 8554) |
| Leaf index (q) | Which one-time key inside an LMS tree produced a signature |
| Measurement | The hash identifying the exact software running in a TEE |
| Unblinding | Publishing an epoch's private key so its order data becomes readable |

### Candidate LMS verifier source

Unaudited. The test suite and vector generator accompany this doc as `LMS.t.sol`, `LMSRfc.t.sol` and `gen_vectors.py`.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title LMS signature verification (RFC 8554), SHA-256 with 32-byte hashes.
/// @notice CANDIDATE CODE - UNAUDITED. Verifies a single-tree LMS signature
///         (no HSS wrapper). Byte formats follow RFC 8554 exactly:
///
///   public key : u32 lmsType | u32 otsType | I[16] | root[32]             (56 bytes)
///   signature  : u32 q | u32 otsType | C[32] | y[p][32] | u32 lmsType | path[h][32]
///
///         Verification is RFC 8554 Algorithm 4b (recompute the one-time
///         public key from hash chains) followed by Algorithm 6a (walk the
///         Merkle path to the root).
///
///         This library only answers "is this signature valid for this key".
///         One-time use of each leaf index q is the CALLER's job: store the
///         last used q and reject anything not strictly greater.
library LMS {
    // Domain separators, RFC 8554 section 7.1.
    bytes2 private constant D_PBLC = 0x8080;
    bytes2 private constant D_MESG = 0x8181;
    bytes2 private constant D_LEAF = 0x8282;
    bytes2 private constant D_INTR = 0x8383;

    struct Params {
        uint256 h; // tree height
        uint256 w; // Winternitz width in bits (1, 2, 4 or 8)
        uint256 p; // number of hash chains
        uint256 ls; // left shift applied to the checksum
    }

    function verify(bytes calldata pk, bytes calldata message, bytes calldata sig)
        internal
        pure
        returns (bool)
    {
        if (pk.length != 56) return false;
        Params memory prm = _params(bytes4(pk[0:4]), bytes4(pk[4:8]));
        if (prm.h == 0) return false; // unknown parameter set

        // Exact length check: 4 (q) + 4 (otsType) + 32 (C) + 32p (y) + 4 (lmsType) + 32h (path)
        uint256 pathStart = 44 + 32 * prm.p;
        if (sig.length != pathStart + 32 * prm.h) return false;
        if (bytes4(sig[4:8]) != bytes4(pk[4:8])) return false; // otsType must match key
        if (bytes4(sig[pathStart - 4:pathStart]) != bytes4(pk[0:4])) return false; // lmsType too

        uint32 q = uint32(bytes4(sig[0:4]));
        if (q >= (1 << prm.h)) return false;

        bytes16 id = bytes16(pk[8:24]);
        bytes32 kc = _otsCandidate(prm, id, q, message, sig[8:pathStart - 4]);
        return _merkleRoot(prm.h, id, q, kc, sig[pathStart:]) == bytes32(pk[24:56]);
    }

    /// RFC 8554 Algorithm 4b. `ots` is C[32] followed by y[p][32].
    function _otsCandidate(
        Params memory prm,
        bytes16 id,
        uint32 q,
        bytes calldata message,
        bytes calldata ots
    ) private pure returns (bytes32) {
        bytes32 Q = sha256(abi.encodePacked(id, q, D_MESG, ots[0:32], message));
        return _chains(_digits(Q, prm), (1 << prm.w) - 1, id, q, ots[32:]);
    }

    /// Complete each hash chain and hash the results together.
    /// digits[i] is where chain i starts; every chain ends at position `last`.
    function _chains(uint256[] memory digits, uint256 last, bytes16 id, uint32 q, bytes calldata y)
        private
        pure
        returns (bytes32)
    {
        // Chain step input, 55 bytes:  I[16] | q[4] | i[2] | j[1] | tmp[32]
        bytes memory step = new bytes(55);
        _put(step, 0, bytes32(id));
        _put(step, 16, bytes32(bytes4(q)));

        // Final hash input:  I[16] | q[4] | D_PBLC[2] | z[p][32]
        bytes memory kbuf = new bytes(22 + 32 * digits.length);
        _put(kbuf, 0, bytes32(id));
        _put(kbuf, 16, bytes32(bytes4(q)));
        _put(kbuf, 20, bytes32(D_PBLC));

        for (uint256 i = 0; i < digits.length; i++) {
            _put(step, 20, bytes32(bytes2(uint16(i))));
            bytes32 z = bytes32(y[32 * i:32 * i + 32]);
            for (uint256 j = digits[i]; j < last; j++) {
                step[22] = bytes1(uint8(j));
                _put(step, 23, z);
                z = sha256(step);
            }
            _put(kbuf, 22 + 32 * i, z);
        }
        return sha256(kbuf);
    }

    /// RFC 8554 Algorithm 6a.
    function _merkleRoot(uint256 h, bytes16 id, uint32 q, bytes32 kc, bytes calldata path)
        private
        pure
        returns (bytes32 tmp)
    {
        uint256 node = (1 << h) + q;
        tmp = sha256(abi.encodePacked(id, uint32(node), D_LEAF, kc));
        for (uint256 i = 0; i < h; i++) {
            bytes32 sibling = bytes32(path[32 * i:32 * i + 32]);
            uint32 parent = uint32(node >> 1);
            if (node & 1 == 1) {
                tmp = sha256(abi.encodePacked(id, parent, D_INTR, sibling, tmp));
            } else {
                tmp = sha256(abi.encodePacked(id, parent, D_INTR, tmp, sibling));
            }
            node = parent;
        }
    }

    /// Split (Q || checksum) into p digits of w bits each, most significant
    /// first. The checksum is RFC 8554 Algorithm 2.
    function _digits(bytes32 Q, Params memory prm) private pure returns (uint256[] memory digits) {
        digits = new uint256[](prm.p);
        uint256 w = prm.w;
        uint256 mask = (1 << w) - 1;
        uint256 inQ = 256 / w; // digits taken from Q; the rest come from the checksum
        uint256 sum = 0;
        for (uint256 i = 0; i < inQ; i++) {
            uint256 d = (uint256(Q) >> (256 - w * (i + 1))) & mask;
            digits[i] = d;
            sum += mask - d;
        }
        uint256 cksm = (sum << prm.ls) & 0xffff;
        for (uint256 i = inQ; i < prm.p; i++) {
            digits[i] = (cksm >> (16 - w * (i - inQ + 1))) & mask;
        }
    }

    /// Parameter sets from RFC 8554 (SHA-256, n = m = 32).
    /// Returns h == 0 if either type code is not supported.
    function _params(bytes4 lmsType, bytes4 otsType) private pure returns (Params memory prm) {
        uint256 h;
        if (lmsType == 0x00000005) h = 5;
        else if (lmsType == 0x00000006) h = 10;
        else if (lmsType == 0x00000007) h = 15;
        else if (lmsType == 0x00000008) h = 20;
        else if (lmsType == 0x00000009) h = 25;
        else return prm;

        if (otsType == 0x00000001) (prm.w, prm.p, prm.ls) = (1, 265, 7);
        else if (otsType == 0x00000002) (prm.w, prm.p, prm.ls) = (2, 133, 6);
        else if (otsType == 0x00000003) (prm.w, prm.p, prm.ls) = (4, 67, 4);
        else if (otsType == 0x00000004) (prm.w, prm.p, prm.ls) = (8, 34, 0);
        else return prm;

        prm.h = h;
    }

    /// Overwrite 32 bytes of `buf` starting at `offset`. The only assembly in
    /// the library; bounds are checked so it can never write outside `buf`.
    function _put(bytes memory buf, uint256 offset, bytes32 word) private pure {
        require(offset + 32 <= buf.length, "LMS: write out of bounds");
        assembly ("memory-safe") {
            mstore(add(add(buf, 32), offset), word)
        }
    }
}

/// @notice Thin wrapper so the library can be called and tested externally.
contract LMSVerifier {
    function verify(bytes calldata pk, bytes calldata message, bytes calldata sig)
        external
        pure
        returns (bool)
    {
        return LMS.verify(pk, message, sig);
    }
}
```

### Sources

Figures marked approximate in this doc are from memory and should be confirmed against the specifications.

- [Justin Drake's "bunker mode" proposal, as reported by Crypto Briefing](https://cryptobriefing.com/justin-drake-bunker-mode-ai-ecdsa/)
- [OpenAI's release of 722 mathematical manuscripts, as summarised by Latent Space](https://www.latent.space/p/ainews-quasi-riemann-hypothesis-openai)
- [RFC 8554: Leighton-Micali Hash-Based Signatures](https://www.rfc-editor.org/info/rfc8554/)
- [NIST SP 800-208: Recommendation for Stateful Hash-Based Signature Schemes](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf)
- [pyhsslms, the independent implementation used for test vectors](https://github.com/russhousley/pyhsslms)
- [hbs-lms, a Rust LMS implementation](https://docs.rs/hbs-lms)
- [poqeth: post-quantum signature verification on Ethereum (XMSS, W-OTS+, SPHINCS+ in the EVM)](https://eprint.iacr.org/2025/091.pdf)
- [Quip Network hashsigs-rs (SHRINCS and related EVM verifiers)](https://github.com/quipnetwork/hashsigs-rs)
- [Riva Labs Ephemeral Keys protocol (FORS+C and WOTS+C gas figures)](https://github.com/RivaLabs-Core/Ephemeral-Keys-Protocol)
- [Fireblocks ML-DSA-44 EVM verification cost, as reported by Crypto Briefing](https://cryptobriefing.com/ethereum-post-quantum-signatures-gas-cost-fireblocks/)
- [Post-quantum TLS deployment status (GoodTLS)](https://goodtls.com/post-quantum-tls)
- [Post-quantum TLS in 2026 (GRC Lens)](https://www.grclens.net/blog/post-quantum-tls-hybrid-key-exchange)
