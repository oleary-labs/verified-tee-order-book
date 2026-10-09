# KMS Node Design

8 October 2026, revised 9 October (round 3) · Paul O'Leary · **Design draft**, following [KMS design research](research-kms-design.md) and the [identity spike](research-kms-identity-spike.md)

How one KMS node is built and runs: what it holds, what it talks to, how it moves through an epoch, and how order-book TDs get keys from the set. Decisions in the research doc stand: per-epoch keys, a 2/3+1 threshold, a registry on Ethereum, and no long-lived shared secret. Node identity uses a pluggable signature scheme (ECDSA now; LMS shown to fit, see [Identity](#identity)). This doc turns them into components, state and messages. Product-level decisions (epoch length, unblinding versus retention) stay parameters.

## Summary

| Topic | Design |
| --- | --- |
| Registry | The on-chain contract (`contracts/src/KmsRegistry.sol`, a research spike). It holds the members (slot, operator, current key and scheme, rotation count), the epoch schedule and checkpoints of the announcement chain; later the policy and member governance. It is the root for governance, re-keys and recovery, not a per-epoch dependency |
| Epoch agreement | An **announcement chain**: each epoch's announcement is valid when t members of the previous epoch sign it, exchanged peer to peer. Anyone may post a checkpoint of it to the registry. Nodes, TDs and clients verify the links themselves ([below](#the-announcement-chain)) |
| Where a node runs | One process in a locked TEE image, built like the TD image: no shell, measured, configured by untrusted metadata. Everything the host provides (network, disk, Ethereum RPC) is untrusted I/O |
| Epoch key | P-256, from FROST's DKG (`frost-p256`) in a fixed window before each epoch; clients use standard HPKE `DHKEM(P-256, HKDF-SHA256)` |
| What a node persists | Nothing. Its signing key and its shares live only in TD memory; after a restart it makes a new key and re-registers |
| Node identity | A registry slot, controlled by its operator's key. The slot's signing key is made fresh at every boot inside the TD, and registered with a ticket the operator pre-signed plus an attestation. Pluggable schemes: ECDSA now, LMS shown to fit |
| Chain view | No single node's view decides anything that grants access: grants come from the epoch announcement that t members signed, and block headers are accepted only when t peers report the same hash. Revocations act on any evidence; outages fail closed |
| Release to TDs | One attestation quote per release round, binding nonces from every node asked; each node seals its share to the TD; TDs reconstruct from an agreed release set |
| Snapshot and blinding keys | Derived per epoch from the epoch secret; no separate long-lived keys |
| Code shape | A sans-IO state machine (`kms-node`), driven by a thin I/O shell, like `td-node` |

## Identity

**Who is who.** Five keys and IDs are easy to conflate:

| | What it is | Lifetime | Held by | What it can do |
| --- | --- | --- | --- | --- |
| **Node slot** | The node's ID in the registry, with its operator's address | Until governance removes it | The registry | Nothing by itself. It is the node's long-term identity: what peers, clients and governance mean by "node 3" |
| **Operator key** | An Ethereum address: an account, or a contract such as a multisig | Long | The operator, offline | Decides which attested instance speaks for the slot, by signing re-key tickets. Can't sign as the node and can't see shares |
| **Identity key** | The slot's current signing key (ECDSA address now) | One boot | Inside the TD only | Signs the node's announcement links and its transport-key certificates: the node's voice |
| **Transport key** | A per-epoch key, certified by the identity key | One epoch | Inside the TD | Signs every peer and TD message |
| **Gas account** | Pays for transactions | Long | The host | Nothing: any account may submit a checkpoint or a re-key |

So the long-term identity is the slot, and the operator key controls it, but narrowly. It chooses *which instance* speaks for the slot, and peers accept only an instance whose key is attested in an approved image. An operator can run, stop or move its node, but it can't get the slot's key outside a TEE. So it can't see shares or forge the node's signatures. That's the point of the split: the party with long-term control has no access to secrets, and the key with access doesn't outlive the TD.

**What the operator key guards.** Control of the slot, not secrecy. A thief with it can:

- run an approved image as that node on hardware of the thief's choosing;
- burn tickets;
- keep the node out.

The thief still gets no shares, because peers accept only attested keys. Secrecy rests on the operator key *and* the TEE together:

- a stolen operator key plus a TDX break on the thief's own hardware gives up that slot's shares;
- t stolen keys plus such a break give up the epoch key;
- without stolen keys, the same attack needs t operators' own hardware.

So operator keys deserve the care of any long-lived signing key: offline, ideally a multisig.

**Changing the operator.** Because the operator is an address, it can be a contract: a Safe multisig, or a wallet that verifies LMS. `rekey` already accepts a call from the operator itself. Two pieces are missing:

- **`setOperator`,** signed by the current operator, with a governance override for a lost or compromised key;
- **EIP-1271 signatures for tickets,** so a contract operator can pre-sign them.

The operator needs no scheme registry of its own: a contract address covers any scheme.

**Lifecycle.**

1. **Admission.** Governance adds the slot with its operator's address (`addMember`). The spike's `addMember` also takes a first key, to set up a test registry without attestation. In production, add the slot with no key and let the first boot register it like any other.
2. **Every boot, the first included.** The TD makes a fresh key and gets a quote binding the chain, the registry, its node ID and its new address. It submits `rekey(node, key, evidence, ticket)`, retrying until the registry shows the key. The registry checks the ticket and logs the evidence; it can't check a TDX quote cheaply.
3. **Membership.** At each snapshot, peers check every member's evidence against their policy and leave out a member whose key isn't attested. All honest nodes reach the same verdict from the same evidence and policy, which relies on them agreeing on the chain view.
4. **Restart.** Same as boot. The node also loses its share of the current epoch's key. It observes any DKG that started before its key landed and holds a share from the next one.
5. **Removal.** Governance.

**Tickets.** A ticket is the operator's signature over the registry digest `(node, REKEY, rotation, 0)`. It names no key, so it can be signed ahead of time. The host holds the next one, or the next few. Each works once, because the registry's rotation count moves on. The operator may also call `rekey` itself, without a ticket.

A stolen ticket can register a key, but peers ignore any key that isn't in an approved TD. At worst it burns a rotation and keeps the node out until the operator signs the next ticket.

**Re-key and rotate.** These are two ways to change the slot's key, sharing one rotation counter:

- **Re-key** is for a new instance: the operator's ticket and an attestation authorize it.
- **Rotate** is the current key signing over to a new one, for example a change of scheme within a boot.

**Why not keep the key across restarts.** To survive a restart, the key has to be stored outside TD memory, and the only place is the host's disk. Keeping it from the host there means encrypting it under a key the host can't get, and TDX gives a TD no such key: unlike SGX, it has no sealing key. Each place the key could come from means trusting someone:

| Where the key comes from | Who you end up trusting |
| --- | --- |
| Nowhere: the key sits in plaintext on disk | The host, which can read it and sign as the node from anywhere |
| The operator supplies it at boot | The operator, who then holds the node's key and can sign as the node outside any TD. That's worse than now, where the operator only picks which attested TD speaks |
| A cloud KMS that releases it on attestation | The cloud provider |
| Peers (escrow) | Peers, under a threshold. The first step 2 build did this (commit `77df610`) and rejoined in about 120 ms. But a fleet-wide restart, which is what an urgent security upgrade looks like, would lose every identity for good, since no node would be left to return shares. Its threshold also tolerated one fewer absent holder than the KMS itself |
| A virtual TPM inside the TD's trust boundary (a paravisor) | That firmware layer. On GCP the virtual TPM belongs to the host, not the TD, so it doesn't help there (unverified elsewhere) |

There's also rollback. Even an encrypted copy can be swapped for an older one, because TDX has no monotonic counter. That's harmless for an ECDSA key, but fatal for LMS, whose one-time leaves would be reused. A fresh key each boot avoids both problems.

Re-keying costs one registry transaction per restart: about 46k gas, plus about 25 gas per byte of evidence, for an estimated 150–250k with a real quote. A restarted node may also miss one DKG.

**Signature schemes.** The registry verifies through a pluggable verifier and records a scheme per member.

- **Scheme 0 (ECDSA)** is built.
- **Scheme 1 (LMS),** from the [identity spike](research-kms-identity-spike.md), verifies on chain through the same registry, at about 525k gas per signature (optimized). A post-quantum identity is therefore a re-key or rotation to scheme 1, not a redesign.

Per-boot keys also make LMS simple. Each boot gets a fresh tree, and the record of used one-time leaves lives in TD memory, which the host can't roll back. Reusing a leaf would need the same tree across a restart, and that never happens.

The spike's peer-witnessed leaves are needed only if an LMS key ever has to outlive a boot. An H10 tree (1,024 leaves) covers about a year of daily epochs, at one link signature and a couple of certificates per epoch. A node up longer than that rotates to a new tree.

**Which key needs to be post-quantum first.** The identity key, more than the operator key:

- **A forged identity signature** speaks as the node with no TD at all. It can certify a transport key and receive DKG shares outside any TEE.
- **A forged operator signature** only gets a key registered, and peers drop that key unless a TD attests it.

One caveat: TDX quotes are ECDSA P-256, so a quantum attacker could forge attestation too. A post-quantum identity pays off only once attestation is post-quantum as well. Both keys stay switchable meanwhile, since that costs little.

## What a node holds

| Item | Lifetime | Where it lives | After a restart |
| --- | --- | --- | --- |
| Identity key | One boot | TD memory only | A fresh key, re-keyed (above) |
| Epoch transport key | One epoch; certified by the identity key, and the certificate travels with every message | TD memory | Regenerated and re-certified; the node observes the current epoch's DKG and holds a share from the next |
| Per-node layer keys (optional layers) | One epoch, or longer for large keys | TD memory | Regenerated at the next epoch |
| DKG share for epoch e | Epoch e, plus the unblinding or retention period if one is set | TD memory; how to keep it through a retention period is open | Lost; fine while at least t nodes hold theirs |
| Public DKG transcript (commitments, verifying shares) | Epoch e | Anywhere; it is public | Re-fetched from any peer |

The operator key and the gas account live outside the TD (see [Identity](#identity)).

## Components

```mermaid
flowchart LR
  subgraph TEE["KMS node (locked TEE image)"]
    SM["kms-node<br/>sans-IO state machine"]
    ID["Identity<br/>per-boot key, pluggable scheme"]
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
  SM <-->|"DKG<br/>(TLS + transport-key auth)"| P
  SM -->|"re-key at boot, checkpoints<br/>(any gas account)"| R
  CV -->|"own Ethereum node first<br/>headers agreed with peers<br/>state by Merkle proof"| R
  T -->|"release request: quote + nonces"| SM
  SM -->|"sealed share, layer keys"| T
  C -->|"announcements and links, verified by the client"| SM
  TEE --- H
```

The node is structured like `td-node`: a deterministic state machine that takes events (a message, a timer, a chain update) and returns actions (send, post, persist). A thin shell does the I/O. That makes the epoch lifecycle testable in simulation, with faults, the way chunk 6 and chunk 7 tested ordering and replicas.

## Epoch lifecycle

Epoch N+1's key is made in a fixed window before N+1 starts, 30 minutes by default. Each step is an offset before that start (`Params::windowed`), so the window doesn't depend on the epoch length, and an emergency epoch (below) needs one window, not most of a day.

```mermaid
stateDiagram-v2
  [*] --> Snapshot: 30 min before epoch N+1
  Snapshot --> Dkg: members and threshold fixed, transport keys made
  Dkg --> Dkg: rerun without members proven faulty
  Dkg --> Announce: group key Y
  Announce --> Signed: announcement bytes agreed, link signed and exchanged
  Signed --> Ready: t valid link signatures
  Signed --> Failed: deadline passes without t
  Failed --> [*]: epoch N's key extended once
  Ready --> Serving: N+1 starts, release to attested TDs
  Serving --> Retired: epoch N+1 ends
  Retired --> [*]: share erased (or kept for the retention period)
```

| Step | What happens | Default timing (before N+1 starts) |
| --- | --- | --- |
| Snapshot | Read members, threshold, allowed measurements, minimum suite and parameters from the registry at a finalized block; leave out members whose keys aren't attested. Make the N+1 transport key and any per-node layer keys | 30 min |
| DKG | FROST's Pedersen DKG (`frost-p256`). The KMS adds what FROST leaves out, since FROST's DKG simply aborts on a bad participant: <br>• agreement on who is in round 1 (echoes now; an ordered log later, below); <br>• public complaints and reveals for missing or bad shares; <br>• reruns that exclude members proven faulty, at least f + 2 attempts. <br>Messages are signed with the node's epoch N transport key | Starts at 25 min |
| Announce | Every node builds the same `EpochAnnouncement` bytes: canonical encoding, the hash of the previous announcement, members sorted by node ID with each one's identity key, operator address and rotation count, every member's transport and layer keys, the threshold, **the allowed measurements and TCB rules for the epoch**, Y and the hash of the DKG transcript | — |
| Sign | Sign `H(announcement)` with the identity key: the link from epoch N. Exchange signatures with peers | Due by 12.5 min |
| Ready | The announcement is valid once t members of epoch N signed it; otherwise the epoch fails | By 2.5 min |
| Serving | Release shares to attested TDs; serve announcement bytes to clients | Epoch N+1 |
| Retired | Erase the share, or keep it for the retention or unblinding period, a registry parameter | After epoch N+1 |

The DKG gives every honest node the same group key, so t matching link signatures are also a check that the DKG agreed. A node that disagrees (a different transcript) signs a different hash and simply isn't counted.

**Agreeing on who is in round 1** (from the step 1 simulation). Today each node takes the round-1 packages that arrived, directly or by echo, before a deadline. A faulty member can send its package late to one honest node only. That node's view then diverges and it is excluded with the attacker; two such attackers in seven leave fewer than t, and the epoch fails (safety holds). The fix is to agree on the round-1 set through an ordered log: sequence the packages, which are public, through the notaries' chain (as with announcements, below), and take the set from there. That also removes the echo, whose traffic grows with n² (about 22 MB per node per epoch at n = 100). See [`bench/results/kms-step1`](../bench/results/kms-step1/results.md).

**Upgrades and emergency epochs** (step 2). Every share lives only in memory, so a restart loses the node's share of the current epoch's key as well as its identity. Two ways to upgrade:

- **Rolling.** At most n - t nodes restart per epoch, early enough to re-key before the next snapshot. Every epoch's key keeps t live holders to its end, and the restarted nodes hold the next one. At n = 7 that takes four epochs.
- **All at once, then an emergency epoch.** For an urgent fix. Every node restarts on the new image and re-keys; the current key dies with them. Governance then calls `emergencyEpoch(lead)`: epoch c+1 starts `lead` from now instead of on schedule, anything already agreed for it is void, and nodes run its DKG at once. Fixed-length epochs continue from that anchor. A fresh key is what an urgent fix wants anyway: the vulnerability may have exposed the old shares. Running TDs keep the key they hold; only TDs starting during the gap wait. Every member's key has changed, so the link into the new epoch uses the re-key rule (below), and anyone can checkpoint it.

The new image's measurement must be in the policy before any node restarts on it, or peers won't accept the new keys.

## The announcement chain

Built in simulation, with checkpoints in the registry contract ([results](../bench/results/kms-chain/results.md)). It replaces step 2's per-node posts, which cost n transactions per epoch and made readiness depend on every node's Ethereum view. The chain moves per-epoch agreement off chain and keeps Ethereum as the root for governance, re-keys and recovery. In the simulation the notaries' role is an archive: custodians publish each ready link there, and every node verifies what it reads.

- **Links.** Each announcement A(e) carries `H(A(e-1))`. A(e+1) is valid when t members listed in A(e) sign `H(A(e+1))`. Nodes exchange these signatures peer to peer; a node is ready once it holds t valid ones. There's no per-epoch transaction and no per-epoch Ethereum read.
- **Who may sign for a slot.** Either the identity key that A(e) lists for it, or a new key for that slot carrying both:
  - a re-key ticket signed by the operator A(e) lists for the slot, for the rotation count A(e) lists;
  - an attestation that the new key is in an approved KMS image.

  The second form covers a node that restarted since A(e). It also covers a fleet-wide restart, after which nobody holds A(e)'s keys at all. The ticket is essential: anyone can launch an approved image, so an attestation alone would let anyone stand up a fake set. Everything here is checkable from A(e) alone, without reading Ethereum.
- **No forks unless more than f members are faulty.** Two sets of t signers overlap in an honest member, and an honest member signs once per epoch. Keys last one boot, so a past member set can't later sign an alternative history: its keys no longer exist, short of a TEE break.
- **Checkpoints.** Anyone may submit `checkpoint(e, H(A(e)), signatures)` to the registry at any time. The registry accepts it if t members' current registered keys signed it and e is later than the last checkpoint. The authority comes from the signatures; the submitter needs only gas. Epochs may be skipped.
  - **Costs.** Measured at about 24k gas per ECDSA signer (123k for five), because each signature goes through the pluggable verifier contract. That's roughly 1.6M gas at t = 67. Verifying scheme-0 signatures inline with `ecrecover` would cut it to a few thousand per signer. LMS signatures, at about 525k gas each, would need aggregation or a separate checkpoint key.
  - **Timing.** The registry checks signatures against current keys, so a checkpoint should be posted promptly: keys re-registered before it lands no longer count.
- **What stays on chain:**
  - membership and policy, read at the snapshot when they change;
  - re-keys;
  - the emergency schedule;
  - checkpoints;
  - urgent revocations, which can't wait for the next link.
- **Clients** pin an announcement in the app and walk the links forward, checking each one, much as light clients follow sync committees. On a gap, or a pin too old to walk, they fall back to the latest checkpoint.

**How TDs learn the current epoch** (open). A TD pins a trusted announcement, gets newer announcements and their links, checks every link, and takes the newest valid one. Release then proceeds as below. The question is where the TD gets announcements and its pin:

- **Leaning: the notaries.** They would sequence announcements, and checkpoints, as system inputs on the order-book chain, with a genesis pin baked into the TD image as a backstop. The TD already trusts and replays that chain, so this adds no new trust and no Ethereum read inside the TD.
  - The notaries are then trusted only for liveness. They can't forge a link, because the TD checks every signature itself.
  - The worst they can do is withhold or delay announcements. The TD then has no current key and can't serve, but it never has a wrong one, because KMS nodes release keys only for the current or next epoch.
  - It also settles which epoch is current, which a TD can't tell from its clock: TDX has no trusted time, and emergencies move the schedule.
- **Alternatives:**
  - a pin baked into the image only, which grows stale;
  - the latest checkpoint on Ethereum, which means reading Ethereum through an untrusted host, so the TD needs a header quorum and proofs inside it.

**Operator changes must be in the chain too** (open). The re-key rule trusts the operator that A(e) lists for each slot. So `setOperator` (not built) has to take effect through a later announcement, and the new operator's first ticket must be valid under the old listing or through a governance-signed link.

## Release to TDs

This replaces today's single-KMS exchange in `crates/devnet/src/kms_role.rs` and `td_role.rs`. The TD first learns the current epoch's announcement ([above](#the-announcement-chain)); it gives the members, their transport keys, the verifying shares and Y.

```mermaid
sequenceDiagram
  participant T as Order-book TD
  participant K as KMS nodes (each)
  participant N as Notaries
  T->>K: nonce request (epoch e)
  K-->>T: nonce_i
  Note over T: one quote, REPORTDATA = H("vtob/v1/kms-release", e, wrap_pk, output_pk, sorted nonces)
  T->>K: evidence + every nonce + wrap_pk
  Note over K: check own nonce is in the list<br/>attest::verify against the announced measurements<br/>check e is current or next
  K-->>T: HPKE(wrap_pk, share_i, layer keys_i), signed with K's transport key
  T->>N: ReleaseSet(e, node IDs that answered), as a system input
  Note over T: every TD uses the lowest t node IDs in the sequenced ReleaseSet<br/>verifies each share against its verifying share<br/>reconstructs the scalar<br/>checks it against Y
```

- **One quote for the whole set.** REPORTDATA binds a hash of every nonce the TD collected, so a single quote serves all the nodes it asks, and each node checks that its own fresh nonce is included. That's one quote per release round rather than one per node.
- **The agreed release set.** For the DKG key, any t valid shares reconstruct the same scalar, and each share is checked against its public verifying share, so the release set doesn't matter there. It matters for per-node layer keys, where a client's shares might be valid for some nodes and not others. The first TD to collect t releases sequences a `ReleaseSet` through the notaries, and every TD uses the lowest t IDs in it (the research doc's determinism rule).
- **Continuing TDs.** A TD that already holds epoch e's secret can authenticate its request for e+1 with a key derived from e (`HKDF(secret_e, "release e+1")`, each node checking it against the same derivation from its share), instead of a new quote. Attestation, which is curve-based (TDX quotes are ECDSA P-256), is then needed only when a TD first boots. Proposed as an option, off by default.
- **What a node checks before releasing:** the quote under `attest::verify`, with the policy from the epoch's announcement (measurements, TCB rules); that its nonce is fresh and included; that the epoch is the current or next one; and that its chain view is fresh.

## Keys derived from the epoch secret

Today's KMS also releases a snapshot key and a blinding key, which the research doc doesn't cover. Under "no long-lived shared secret", both become per-epoch derivations, so the KMS releases one thing per epoch:

- `snapshot_key_e = HKDF(secret_e, "vtob/v1/snapshot")`. A snapshot taken at the start of epoch e is sealed under epoch e's key; a new TD joining in epoch e restores from it (the research doc's "start from an attested snapshot" rule).
- `blinding_key_e = HKDF(secret_e, "vtob/v1/blinding")`. The state tree is re-blinded at each epoch boundary, as part of the first block of the epoch, deterministically on every replica. Chunk 4 measured a bulk rebuild of 1M leaves at about 0.5 s on the GCP machines, once per epoch. If epoch e is later unblinded, its blinding key becomes public with it, which is consistent with the intent.

## Chain view inside the enclave

The node must not trust its host's view of the registry (requirement S6): a host could present a stale chain that still lists a revoked measurement. A quorum of RPC providers per node isn't enough on its own. The KelpDAO exploit of April 2026 showed why: attackers poisoned two RPC nodes so they returned correct data to monitoring and false data to a verifier, then DDoS'd the external providers so the verifier failed over to the poisoned ones, and its single attestation unlocked $292M ([LayerZero's report](https://layerzero.network/blog/layerzero-labs-kelpdao-incident-report)). The same three weaknesses would apply here: failover to whatever answers, selective lies invisible to monitoring, and every node depending on the same few providers. So no single node's chain view may decide anything that grants access.

- **Grants come from the announcement, not the live view.** Each epoch's announcement commits to the membership, the threshold and the allowed measurements and TCB rules, and is valid only when t members of the previous epoch sign it. A node releases keys only to TDs whose measurement is in its epoch's *announced* set, and runs the DKG only with announced members. A node with a poisoned view builds a different announcement, isn't counted, and can't grant anything. Fooling the set means poisoning the views of t independent operators, which is the same bar as compromising the KMS.
- **Headers agreed among peers.** Each node reads the latest finalized header from its own sources and signs `(block number, hash)` with its transport key. A node accepts a header once t members report the same hash. Registry state is then read with `eth_getProof` and checked against that header's state root, so the providers are trusted for nothing beyond the header, and the header is trusted only with peer agreement.
- **Asymmetry: revocations act on any evidence.** Adding a member or a measurement needs the agreed view (and takes effect at the next epoch). Removing one, such as an urgently revoked measurement, takes effect as soon as any of the node's sources shows it. A poisoned view can therefore hide a revocation until the epoch ends, but never invent a grant.
- **Fail closed.** If a node can't reach agreement on a fresh header (proposed: within 30 minutes of the chain's finalized head), it stops releasing and stops signing links; it never falls back to fewer sources. TDs keep running on keys they hold. Availability depends on providers; safety doesn't.
- **Independence is a membership rule.** Each KMS operator runs its own Ethereum node (execution and consensus clients) as its primary source, with at least one third-party provider not shared with another operator as a secondary. Governance admits members on that basis.
- **Clients don't depend on RPC for the epoch key.** They follow the announcement chain from a pin and verify the links themselves, so a poisoned client RPC can't hand them an attacker's key. They read Ethereum only to fall back to a checkpoint.

## Channels and messages

TLS 1.3 with hybrid key exchange, self-signed certificates, and identity bound after the handshake by signing the TLS exporter value with the epoch transport key (the research doc's pattern). The order book's sessions use rustls with the ring provider; check which rustls provider offers `X25519MLKEM768` when building this (aws-lc-rs did, as of this writing).

| Channel | Messages |
| --- | --- |
| Peer to peer | DKG: FROST's two rounds (`Round1` broadcast, `Round2` point to point), plus `Complaint`, `Reveal` and `Echo`; `Announcement` and `Link(e, signature)`, exchanged until t signatures are held |
| TD to node | `ReleaseNonce(e)` → `Nonce`; `ReleaseRequest(evidence, nonces, wrap_pk, output_pk, e)` → `Release` or `Refused(reason)` |
| Client or TD to node | `GetAnnouncements(from e)` → announcements and links from epoch e to the newest, verified by the caller |

Every peer and TD message carries the epoch and the sender's node ID, and is signed with the sender's transport key, so complaints and refusals are verifiable evidence.

## Failure handling

| Failure | Behaviour |
| --- | --- |
| Up to n − t nodes down at release | No impact; a TD needs t shares |
| A node restarts mid-epoch | It re-keys (one registry transaction), observes the current epoch's DKG and holds a share from the next; its share of the current key is lost, which is fine while t remain |
| A node misbehaves in the DKG | Signed evidence identifies it; the DKG reruns without it; the evidence can go to governance |
| No t link signatures by the deadline | No valid announcement for N+1. Epoch N's key is extended for at most one epoch, then the system stops accepting new sessions (the research doc's proposal) |
| The chain view goes stale | The node stops releasing keys; TDs keep running on keys they hold |
| The chain view of fewer than t nodes is poisoned | Their announcements don't match and aren't counted; releases follow the announced set |
| RPC providers are DoS'd | Nodes without an agreed fresh header stop releasing and signing links (fail closed); TDs keep their keys; the next epoch may fail and extend the current key once |
| More than n − t nodes restart together (say an urgent upgrade) | The current epoch's key is lost; running TDs keep it. The nodes re-key, governance calls an emergency epoch, and the link into it uses tickets and attestations |
| The notaries withhold announcements | TDs can't learn a newer epoch: they keep the key they hold, and new TDs wait. Liveness only; a TD never accepts an unsigned link |
| A re-keyed node's image isn't approved | The registry takes the key (it can't check quotes); every honest peer leaves the node out of the membership |
| An operator key is stolen | The thief can burn tickets, or run an approved image as that node on hardware of its choosing. It gets no shares unless it can also break TDX on that hardware. Governance replaces the operator address (not built yet) |

## Code plan

| Piece | Where | Notes |
| --- | --- | --- |
| Epoch state machine | `crates/kms-node` (new) | Sans-IO; events in, actions out; epoch, DKG and release logic |
| DKG | `frost-p256` | `keys::dkg::{part1, part2, part3}`; identifiers from the membership snapshot |
| Identity | `crates/kms-node` | Scheme 0: a secp256k1 ECDSA key (as an Ethereum address in the registry), fresh each boot and re-keyed with an operator ticket. LMS (`crates/kms-identity`, the spike) fits as scheme 1 through the same verifier |
| Envelope suite | `crates/crypto` | Add HPKE `DHKEM(P-256)` beside X25519 (the `hpke` crate's `p256` feature), selected by the announcement's suite ID; session key derivation from a list of shared secrets |
| Release, TD side | `crates/devnet/src/td_role.rs` | Release from t nodes; reconstruct and check against Y; sequence `ReleaseSet`; derive snapshot and blinding keys |
| Registry reads | `crates/kms-node` | Header quorum plus `eth_getProof` verification |
| Registry contract | `contracts/` (spike) | Add member governance, measurements, parameters; `setOperator` and EIP-1271 tickets; `checkpoint` in place of per-node `post` |
| Announcement chain | `crates/kms-node`, plus a verifier shared with TDs and the client SDK | Links, the re-key rule for signers, sequencing through the notaries |
| Simulation | `crates/sim` or `kms-node` tests | Many nodes, faults, restarts, rollbacks, a stale chain |
| Devnet | `crates/devnet` | n KMS processes instead of one; anvil for the registry |

**Build order.**

1. The state machine and DKG in simulation, with faults. **Done** ([results](../bench/results/kms-step1/results.md)).
2. ECDSA identity (scheme 0), re-keyed on restart, and emergency epochs. **Done** ([results](../bench/results/kms-step2/results.md)).
3. Release to TDs in the devnet, with the P-256 envelope suite.
4. The announcement chain and checkpoints in simulation. **Done** ([results](../bench/results/kms-chain/results.md)). Then: sequencing links and the round-1 set through the notaries, and registry reads against anvil with peer-agreed headers.
5. Packaging the node as a locked TEE image, reusing `deploy/image`.
6. Later: the chain verifier in the client SDK, and LMS identity (scheme 1) if a post-quantum identity is wanted.

## Parameters (not decided here)

| Parameter | Default proposed | Note |
| --- | --- | --- |
| Epoch length | 24 hours | Registry parameter |
| DKG window | 30 minutes before each epoch: snapshot at 30, DKG from 25, link signatures due by 12.5, ready by 2.5 | Fixed, whatever the epoch length (`Params::windowed`); also how long an emergency epoch takes |
| Threshold | floor(2n/3) + 1 | Same for release |
| Emergency lead | Just over the DKG window | Called by governance after an upgrade, once the upgraded nodes have re-keyed |
| DKG attempts per epoch | f + 2 | Then the epoch extends the last key once ([step 1](../bench/results/kms-step1/results.md)) |
| Chain view | Own Ethereum node plus one unshared provider per operator; headers accepted at t matching peer reports; 30-minute freshness; fail closed | |
| Retention after an epoch | 0 (erase) | Unblinding or regulatory retention sets this |
| Continuing-TD release without a quote | Off | |
| Checkpoint cadence | Open | Bounds how far a client or TD may have to walk; any node, operator or client may post |
