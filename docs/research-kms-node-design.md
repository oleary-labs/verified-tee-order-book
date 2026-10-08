# KMS Node Design

8 October 2026 · Paul O'Leary · **Design draft**, following [KMS design research](research-kms-design.md) and the [identity spike](research-kms-identity-spike.md)

How one KMS node is built and runs: what it holds, what it talks to, how it moves through an epoch, and how order-book TDs get keys from the set. Decisions in the research doc stand: per-epoch keys, a 2/3+1 threshold, a registry on Ethereum, LMS identity, and no long-lived shared secret. This doc turns them into components, state and messages. Product-level decisions (epoch length, unblinding versus retention) stay parameters.

## Summary

| Topic | Design |
| --- | --- |
| Where a node runs | One process in a locked TEE image, built like the TD image: no shell, measured, configured by untrusted metadata. Everything the host provides (network, disk, Ethereum RPC) is untrusted I/O |
| Epoch key | P-256. Pedersen DKG with proofs of possession (FROST's DKG, `frost-p256`); clients use standard HPKE `DHKEM(P-256, HKDF-SHA256)` |
| What a node persists | Nothing secret on the host's disk unencrypted, and nothing it must trust: its identity key is held by its peers, sealed |
| Node identity | Scheme 0 first: an ordinary Ethereum key (ECDSA), behind the registry's pluggable verifier. LMS (scheme 1, from the spike) is a later switch; it then needs peer-witnessed leaves |
| Chain view | No single node's view decides anything that grants access: grants come from the epoch announcement that 2/3+1 nodes posted identically, and block headers are accepted only when t peers report the same hash. Revocations act on any evidence; outages fail closed |
| Release to TDs | One attestation quote per release round, binding nonces from every node asked; each node seals its share to the TD; TDs reconstruct from an agreed release set |
| Snapshot and blinding keys | Derived per epoch from the epoch secret; no separate long-lived keys |
| Code shape | A sans-IO state machine (`kms-node`), driven by a thin I/O shell, like `td-node` |

## What a node holds

| Item | Lifetime | Where it lives | Recovery after a restart |
| --- | --- | --- | --- |
| Identity key (ECDSA now; an LMS seed later) | One boot | Enclave memory only | None: a fresh key, registered with the operator's pre-signed ticket and an attestation (below) |
| Operator key (an Ethereum account) | Long | The operator's wallet, offline | Signs re-key tickets ahead of time; never in the node |
| LMS signing records (leaf, message hash), once on LMS | Forever | Peers (witnesses); a local copy | Read back from peers; a start margin covers the rest |
| Epoch transport key | One epoch; certified by the identity key, and the certificate travels with every message | Enclave memory | Regenerated and re-certified; the node observes the current epoch's DKG and holds a share from the next |
| Per-node layer keys (optional layers) | One epoch, or longer for large keys | Enclave memory | Regenerated at the next epoch |
| DKG share for epoch e | Epoch e, plus the unblinding or retention period if one is set | Enclave memory; escrowed with peers only if retention is on | Lost shares are fine while at least t nodes hold theirs |
| Public DKG transcript (commitments, verifying shares) | Epoch e | Anywhere; it is public | Re-fetched from any peer |
| Ethereum account (gas only) | Long | Host side | Carries no authority: any account may submit a post |

**Identity across restarts: re-key, don't recover.** TDX has no sealing key and no monotonic counter, and the host controls the disk, so a node can't keep its identity key across restarts without trusting the host. It doesn't try: each boot makes a fresh key (built in step 2, `kms_node::rekey`).

- **Ticket.** The operator signs, ahead of time, a standing ticket for the node's next rotation: the registry digest for `(node, REKEY, rotation)`, naming no key. The host holds it. The registry accepts each ticket once, since the rotation count moves on; the operator pre-signs the next one (or calls `rekey` itself).
- **Attestation.** The new node quotes, binding the registry, its node ID and its new address. Anyone submits `rekey(node, key, evidence, ticket)`. The registry checks the ticket and logs the evidence; it can't check a TDX quote cheaply. Peers check the evidence against their policy and leave a member whose key isn't attested out of the membership snapshot.
- **What a thief gets.** A stolen ticket registers a key, but peers ignore any key not in an approved TD; at worst the node stays out until the operator signs the next ticket. A host that restarts the node gets nothing: the key never leaves the TD.
- **Cost.** One registry transaction per restart (about 46k gas plus the evidence as calldata and log, roughly 25 gas per byte), and the node misses any DKG that started before its key landed: it observes that epoch and holds a share from the next.
- **Why not escrow.** The first step 2 build split the identity key among peers and recovered it after a restart (commit `77df610`). It rejoined in about 120 ms, but a fleet-wide restart, exactly what an urgent security upgrade looks like, would lose every identity for good, since no node would be left to return shares. The escrow threshold also tolerated one fewer absent holder than the KMS itself. Re-keying has neither problem.

- **Witnessed leaves, once identity moves to LMS** (the spike's finding). ECDSA, the starting scheme, is stateless and needs none of this. Before signing with leaf q, the node asks peers to record `(node, q, H(message))`. A peer refuses a different message hash for the same node and leaf. The node signs only after t peers acknowledge. After any restart it asks peers for its highest recorded leaf. Two quorums of size t = floor(2n/3) + 1 overlap in more than n/3 nodes, so at least one honest peer refuses a conflicting reservation. A start margin (`kms_identity::node::START_MARGIN`) stays as a backstop.

**Where peers keep what they hold for others** (on LMS). Witness records live on each peer's own disk, encrypted under a key derived from that peer's identity seed, which its own peers can restore. A host can still roll back its node's copy, which makes that peer forget a reservation; a peer whose records were rolled back counts as faulty, and the threshold tolerates fewer than n/3 faulty peers. Rollback-proof records would need hosts to collude across the set.

If more than n − t nodes lose their state at once, the seeds can't be recovered; those nodes re-join through governance with new keys. That is the research doc's open question about losing more than a third of the set; this design doesn't close it, but confines it to that case.

## Components

```mermaid
flowchart LR
  subgraph TEE["KMS node (locked TEE image)"]
    SM["kms-node<br/>sans-IO state machine"]
    ID["Identity<br/>ECDSA now, LMS later"]
    DKG["DKG<br/>frost-p256"]
    AT["attest<br/>quote verification"]
    CV["Chain view<br/>headers + proofs"]
    SM --- ID
    SM --- DKG
    SM --- AT
    SM --- CV
  end
  H["Host: network, disk, RPC<br/>(untrusted)"]
  P["Peer KMS nodes"]
  R["Registry contract<br/>(Ethereum)"]
  T["Order-book TDs"]
  C["Clients"]
  SM <-->|"DKG, witnessing<br/>(TLS + transport-key auth)"| P
  SM -->|"one identity-signed post per epoch<br/>(any gas account)"| R
  CV -->|"own Ethereum node first;<br/>headers agreed with peers;<br/>state by Merkle proof"| R
  T -->|"release request: quote + nonces"| SM
  SM -->|"sealed share, layer keys"| T
  C -->|"announcement bytes, checked against chain"| SM
  TEE --- H
```

The node is structured like `td-node`: a deterministic state machine that takes events (a message, a timer, a chain update) and returns actions (send, post, persist). A thin shell does the I/O. That makes the epoch lifecycle testable in simulation, with faults, the way chunk 6 and chunk 7 tested ordering and replicas.

## Epoch lifecycle

```mermaid
stateDiagram-v2
  [*] --> Snapshot: at 40% of epoch N
  Snapshot --> Keygen: membership and threshold for N+1 fixed
  Keygen --> Dkg1: transport and layer keys for N+1
  Dkg1 --> Dkg2: commitments and proofs from all members
  Dkg2 --> Verify: private shares exchanged
  Verify --> Complaint: a share fails verification
  Complaint --> Dkg1: rerun without the members the evidence names
  Verify --> Announce: shares verified; group key Y
  Announce --> Posted: announcement bytes agreed; post signed and sent
  Posted --> Ready: 2/3+1 matching posts on chain
  Posted --> Failed: deadline passes without 2/3+1
  Failed --> [*]: epoch N's key extended once
  Ready --> Serving: boundary; release to attested TDs
  Serving --> Retired: epoch N+1 ends
  Retired --> [*]: share erased (or kept for the retention period)
```

| Step | What happens | Default timing |
| --- | --- | --- |
| Snapshot | Read members, threshold, allowed measurements, minimum suite and parameters from the registry at a finalized block | 40% through epoch N |
| Keygen | Generate the epoch N+1 transport key and any per-node layer keys | — |
| DKG round 1 | Broadcast VSS commitments and a proof of possession (`frost_p256::keys::dkg::part1`); each message signed with the node's epoch N transport key | Starts at 50% |
| DKG round 2 | Send each member its private share, encrypted on the authenticated channel (`part2`) | — |
| Verify | Check every received share against its sender's commitments (`part3`); derive own share, verifying shares and Y | — |
| Complaint | A participant without a valid share from a dealer complains in public; the dealer must reveal that share in public (GJKR). A revealed share that verifies is used; otherwise the dealer is excluded and the DKG reruns. A dealer answers complaints that arrived before it dealt as soon as its shares exist. At least f + 2 attempts per epoch | Within the DKG window |
| Announce | Every node builds the same `EpochAnnouncement` bytes: canonical encoding, members sorted by node ID, every member's transport and layer keys, the threshold, **the allowed measurements and TCB rules for the epoch**, Y and the hash of the DKG transcript | — |
| Post | Sign `H(announcement)` with the identity key and post it to the registry (on LMS: after t peers witness the leaf) | Posts due by 75% |
| Ready | The announcement is valid once 2/3+1 members posted the same hash | — |
| Serving | Release shares to attested TDs from the boundary on; serve announcement bytes to clients | Epoch N+1 |
| Retired | Erase the share, or keep it for the retention or unblinding period, a registry parameter | After epoch N+1 |

The DKG gives every honest node the same group key, so 2/3+1 matching posts is also a check that the DKG agreed. A node that disagrees (a different transcript) posts a different hash and simply isn't counted.

**Agreeing on the round-1 set** (from the step 1 simulation). Today each node takes the round-1 packages that arrived, directly or by echo, before a deadline. A faulty member can send its package late to one honest node only. That node's view then diverges and it is excluded with the attacker; two such attackers in seven leave fewer than t, and the epoch fails (safety holds). The fix is to agree on the round-1 set through an ordered log: post the packages, which are public, through the notaries' chain or the registry, and take the set from there. That also removes the echo, whose traffic grows with n² (about 22 MB per node per epoch at n = 100). See [`bench/results/kms-step1`](../bench/results/kms-step1/results.md).

**Upgrades and emergency epochs** (step 2). Every share lives only in memory, so a restart loses the node's share of the current epoch's key as well as its identity. Two ways to upgrade:

- **Rolling.** At most n - t nodes restart per epoch, early enough to re-key before the next snapshot. Every epoch's key keeps t live holders to its end, and the restarted nodes hold the next one. At n = 7 that takes four epochs.
- **All at once, then an emergency epoch.** For an urgent fix. Every node restarts on the new image and re-keys; the current key dies with them. Governance then calls `emergencyEpoch(lead)`: epoch c+1 starts `lead` from now instead of on schedule, posts already made for it are void, and nodes run its DKG at once. Fixed-length epochs continue from that anchor. A fresh key is what an urgent fix wants anyway: the vulnerability may have exposed the old shares. Running TDs keep the key they hold; only TDs starting during the gap wait.

The new image's measurement must be in the policy before any node restarts on it, or peers won't accept the new keys.

## Release to TDs

This replaces today's single-KMS exchange in `crates/devnet/src/kms_role.rs` and `td_role.rs`.

```mermaid
sequenceDiagram
  participant T as Order-book TD
  participant K as KMS nodes (each)
  participant N as Notaries
  T->>K: nonce request (epoch e)
  K-->>T: nonce_i
  Note over T: one quote, REPORTDATA = H("vtob/v1/kms-release", e, wrap_pk, output_pk, sorted nonces)
  T->>K: evidence + every nonce + wrap_pk
  Note over K: check own nonce is in the list; attest::verify against the registry's allowed measurements; check e is current or next
  K-->>T: HPKE(wrap_pk, share_i, layer keys_i), signed with K's transport key
  T->>N: ReleaseSet(e, node IDs that answered), as a system input
  Note over T: every TD uses the lowest t node IDs in the sequenced ReleaseSet; verifies each share against its verifying share; reconstructs the scalar; checks it against Y
```

- **One quote for the whole set.** REPORTDATA binds a hash of every nonce the TD collected, so a single quote serves all the nodes it asks, and each node checks that its own fresh nonce is included. That's one quote per release round rather than one per node.
- **The agreed release set.** For the DKG key, any t valid shares reconstruct the same scalar, and each share is checked against its public verifying share, so the release set doesn't matter there. It matters for per-node layer keys, where a client's shares might be valid for some nodes and not others. The first TD to collect t releases sequences a `ReleaseSet` through the notaries, and every TD uses the lowest t IDs in it (the research doc's determinism rule).
- **Continuing TDs.** A TD that already holds epoch e's secret can authenticate its request for e+1 with a key derived from e (`HKDF(secret_e, "release e+1")`, each node checking it against the same derivation from its share), instead of a new quote. Attestation, which is curve-based (TDX quotes are ECDSA P-256), is then needed only when a TD first boots. Proposed as an option, off by default.
- **What a node checks before releasing:** the quote under `attest::verify`, with the policy from the registry (measurements, TCB rules); that its nonce is fresh and included; that the epoch is the current or next one; and that its chain view is fresh.

## Keys derived from the epoch secret

Today's KMS also releases a snapshot key and a blinding key, which the research doc doesn't cover. Under "no long-lived shared secret", both become per-epoch derivations, so the KMS releases one thing per epoch:

- `snapshot_key_e = HKDF(secret_e, "vtob/v1/snapshot")`. A snapshot taken at the start of epoch e is sealed under epoch e's key; a new TD joining in epoch e restores from it (the research doc's "start from an attested snapshot" rule).
- `blinding_key_e = HKDF(secret_e, "vtob/v1/blinding")`. The state tree is re-blinded at each epoch boundary, as part of the first block of the epoch, deterministically on every replica. Chunk 4 measured a bulk rebuild of 1M leaves at about 0.5 s on the GCP machines, once per epoch. If epoch e is later unblinded, its blinding key becomes public with it, which is consistent with the intent.

## Chain view inside the enclave

The node must not trust its host's view of the registry (requirement S6): a host could present a stale chain that still lists a revoked measurement. A quorum of RPC providers per node isn't enough on its own. The KelpDAO exploit of April 2026 showed why: attackers poisoned two RPC nodes so they returned correct data to monitoring and false data to a verifier, then DDoS'd the external providers so the verifier failed over to the poisoned ones, and its single attestation unlocked $292M ([LayerZero's report](https://layerzero.network/blog/layerzero-labs-kelpdao-incident-report)). The same three weaknesses would apply here: failover to whatever answers, selective lies invisible to monitoring, and every node depending on the same few providers. So no single node's chain view may decide anything that grants access.

- **Grants come from the announcement, not the live view.** Each epoch's announcement commits to the membership, the threshold and the allowed measurements and TCB rules, and is valid only when 2/3+1 members post it identically. A node releases keys only to TDs whose measurement is in its epoch's *announced* set, and runs the DKG only with announced members. A node with a poisoned view builds a different announcement, isn't counted, and can't grant anything. Fooling the set means poisoning the views of t independent operators, which is the same bar as compromising the KMS.
- **Headers agreed among peers.** Each node reads the latest finalized header from its own sources and signs `(block number, hash)` with its transport key. A node accepts a header once t members report the same hash. Registry state is then read with `eth_getProof` and checked against that header's state root, so the providers are trusted for nothing beyond the header, and the header is trusted only with peer agreement.
- **Asymmetry: revocations act on any evidence.** Adding a member or a measurement needs the agreed view (and takes effect at the next epoch). Removing one, such as an urgently revoked measurement, takes effect as soon as any of the node's sources shows it. A poisoned view can therefore hide a revocation until the epoch ends, but never invent a grant.
- **Fail closed.** If a node can't reach agreement on a fresh header (proposed: within 30 minutes of the chain's finalized head), it stops releasing and stops posting; it never falls back to fewer sources. TDs keep running on keys they hold. Availability depends on providers; safety doesn't.
- **Independence is a membership rule.** Each KMS operator runs its own Ethereum node (execution and consensus clients) as its primary source, with at least one third-party provider not shared with another operator as a secondary. Governance admits members on that basis.
- **Clients don't depend on RPC for the epoch key.** Each announcement also names the next epoch's membership, and is signed by 2/3+1 of the current members. A client pins a membership in the app, follows the chain of announcements from there and verifies the signatures itself, much as a light client follows validator sets, so a poisoned client RPC can't hand it an attacker's key. The registry stays the place announcements are published and members are governed.

## Channels and messages

TLS 1.3 with hybrid key exchange, self-signed certificates, and identity bound after the handshake by signing the TLS exporter value with the epoch transport key (the research doc's pattern). The order book's sessions use rustls with the ring provider; check which rustls provider offers `X25519MLKEM768` when building this (aws-lc-rs did, as of this writing).

| Channel | Messages |
| --- | --- |
| Peer to peer | `Dkg1`, `Dkg2`, `Complaint`; `Announcement` (exchanged to confirm agreement before posting); `WitnessLeaf(node, q, H(m))` → `Witnessed` or `Refused` |
| TD to node | `ReleaseNonce(e)` → `Nonce`; `ReleaseRequest(evidence, nonces, wrap_pk, output_pk, e)` → `Release` or `Refused(reason)` |
| Client to node | `GetAnnouncement(e)` → bytes, checked against the registry |

Every peer and TD message carries the epoch and the sender's node ID, and is signed with the sender's transport key, so complaints and refusals are verifiable evidence.

## Failure handling

| Failure | Behaviour |
| --- | --- |
| Up to n − t nodes down at release | No impact; a TD needs t shares |
| A node restarts mid-epoch | It recovers its seed and signing records from peers, regenerates its transport key, and sits out the rest of the epoch's duties; its share for the current epoch is lost, which is fine while t remain |
| A node misbehaves in the DKG | Signed evidence identifies it; the DKG reruns without it; the evidence can go to governance |
| No 2/3+1 matching posts by the deadline | No valid announcement for N+1. Epoch N's key is extended for at most one epoch, then the system stops accepting new sessions (the research doc's proposal) |
| The chain view goes stale | The node stops releasing keys; TDs keep running on keys they hold |
| The chain view of fewer than t nodes is poisoned | Their announcements don't match and aren't counted; releases follow the announced set |
| RPC providers are DoS'd | Nodes without an agreed fresh header stop releasing and posting (fail closed); TDs keep their keys; the next epoch may fail and extend the current key once |
| A rolled-back node tries to reuse an LMS leaf (once on LMS) | Peers refuse to witness a different message for a recorded leaf; the node can't sign |
| More than n − t nodes lose their state together | Their seeds are unrecoverable; they re-join through governance with new keys |

## Code plan

| Piece | Where | Notes |
| --- | --- | --- |
| Epoch state machine | `crates/kms-node` (new) | Sans-IO; events in, actions out; epoch, DKG and release logic |
| DKG | `frost-p256` | `keys::dkg::{part1, part2, part3}`; identifiers from the membership snapshot |
| Identity | `crates/kms-node` | Scheme 0: a secp256k1 ECDSA key (as an Ethereum address in the registry), fresh each boot and re-keyed with an operator ticket. LMS (`crates/kms-identity`, the spike) later, with witnessed signing |
| Envelope suite | `crates/crypto` | Add HPKE `DHKEM(P-256)` beside X25519 (the `hpke` crate's `p256` feature), selected by the announcement's suite ID; session key derivation from a list of shared secrets |
| Release, TD side | `crates/devnet/src/td_role.rs` | Release from t nodes; reconstruct and check against Y; sequence `ReleaseSet`; derive snapshot and blinding keys |
| Registry reads | `crates/kms-node` | Header quorum plus `eth_getProof` verification |
| Registry contract | `contracts/` (spike) | Add member governance, measurements, parameters |
| Simulation | `crates/sim` or `kms-node` tests | Many nodes, faults, restarts, rollbacks, a stale chain |
| Devnet | `crates/devnet` | n KMS processes instead of one; anvil for the registry |

**Build order.**

1. The state machine and DKG in simulation, with faults. **Done** ([results](../bench/results/kms-step1/results.md)).
2. ECDSA identity (scheme 0), re-keyed on restart, and emergency epochs. **Done** ([results](../bench/results/kms-step2/results.md)).
3. Release to TDs in the devnet, with the P-256 envelope suite.
4. Registry reads against anvil, with peer-agreed headers and the announcement-bound grant rule.
5. Packaging the node as a locked TEE image, reusing `deploy/image`.
6. Later: LMS identity (scheme 1) with witnessed leaves, and the announcement chain in the client SDK.

## Parameters (not decided here)

| Parameter | Default proposed | Note |
| --- | --- | --- |
| Epoch length | 24 hours | Registry parameter |
| Membership snapshot, DKG start, posts due | 40%, 50%, 75% of the epoch | |
| Threshold | floor(2n/3) + 1 | Same for release and witnessing |
| DKG window | 60% of the epoch now; a fixed window (say 30 minutes) for long epochs | Each step is a lead time before the epoch starts (`Params::windowed`), so an emergency epoch takes one window, not most of a day |
| Emergency lead | Just over the DKG window | Called by governance after an upgrade, once the upgraded nodes have re-keyed |
| DKG attempts per epoch | f + 2 | Then the epoch extends the last key once ([step 1](../bench/results/kms-step1/results.md)) |
| Chain view | Own Ethereum node plus one unshared provider per operator; headers accepted at t matching peer reports; 30-minute freshness; fail closed | |
| Retention after an epoch | 0 (erase) | Unblinding or regulatory retention sets this |
| Continuing-TD release without a quote | Off | |
