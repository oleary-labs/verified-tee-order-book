# KMS Node Design

8 October 2026, revised 14 October (rounds 4–9) · Paul O'Leary · **Design draft**, following [KMS design research](research-kms-design.md) and the [identity spike](research-kms-identity-spike.md)

How one KMS node is built and runs: what it holds, what it talks to, how it moves through an epoch, and how order-book TDs get keys from the set. Decisions in the research doc stand: per-epoch keys, a 2/3+1 threshold, a registry on Ethereum, and no long-lived shared secret. Node identity uses a pluggable signature scheme (ECDSA now; LMS shown to fit, see [Identity](#identity)). This doc turns them into components, state and messages. Product-level decisions (epoch length, unblinding versus retention) stay parameters. KMS nodes are the **custodians** of the [custody doc](verified-tee-order-book-custody.md), and the set is the **custody set**; this doc uses both names.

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
| Release to TDs | One attestation quote per release round, binding nonces from every custodian asked, plus a TD operator's ticket; each custodian seals its share to the TD and signs its output-key registration; the TD reconstructs from any t valid shares |
| Snapshot and blinding keys | Derived per epoch from the epoch secret; no separate long-lived keys |
| Code shape | A sans-IO state machine (`kms-node`), driven by a thin I/O shell, like `td-node` |

## Why a threshold KMS, if it runs in a TEE

Custodians are the most critical trust component. They gate privacy, and they also gate participation: without valid keys, nothing can take part in the system. So they must be easy to own and operate, scale in the number of operators, and be predictable and reliable over long periods, outages and emergencies included.

A single KMS in a TEE would already keep keys from the host and release them only to attested TDs. That is enough only if TDX were unbreakable and its one operator honest. The threshold adds:

| Risk | One KMS in a TEE | A threshold custody set |
| --- | --- | --- |
| **A TDX break** (side channels; physical memory-interposer attacks on TDX and SEV-SNP were published in 2025) | One break on one machine gives the root: every future epoch's key, and the power to issue keys to anything | t breaks, across independent operators and hardware |
| **A malicious or coerced operator** | Controls the policy and upgrades: it can approve a backdoored image, release to it, or censor TDs | Needs t operators; every announcement needs t signatures |
| **Availability** | One machine down: no new TDs, no rotation | Survives n − t down |
| **Credibility** | "Trust us, it's in a TEE" | No single party can decrypt or decide who gets keys |

What it doesn't buy: every order-book TD holds the epoch key, so one TD break exposes that epoch's orders whatever the KMS looks like. The threshold limits that to one epoch; it protects the *root* (future keys, and who receives them), not the current epoch. In short, the TEE removes trust in the host, and the threshold removes any single machine, vendor flaw or organization as the root.

**Trust sits with custodians, not with TDs.** Custodians scale, so there can be many more of them than order-book TDs, which are always few. So every trust decision rests on custodians:

- which TDs get keys (release);
- whose outputs count (output-key registrations signed by t custodians);
- which epochs are valid (links signed by t custodians);
- what the registry says (headers agreed among custodians).

TDs never vouch for each other. The only TD-to-TD interaction is the divergence alarm, where replicas compare commitments and halt on a mismatch. That affects liveness, not what counts as true.

**Diversity.** What matters first is that custodians are **different, reputable operators**: independence is a membership rule, as it is for each operator's Ethereum sources ([Chain view](#chain-view-inside-the-enclave)). Spreading custodians across cloud providers helps but isn't required. Mixing TEE vendors (some custodians on AMD SEV-SNP, say) would stop a vendor-wide flaw from reaching t custodians; it is a later option, and needs SEV-SNP support in `attest`. Any host must let us run a TDX guest we fully control (no provider software inside the TD), with our image measured into the RTMRs, quotes taken directly by the guest, and firmware we can approve: GCP does this with signed launch endorsements; bare metal can, with a reproducible firmware build; Azure's paravisor model would need a different measurement path. Check current offerings before choosing.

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

**What an epoch is.** Governance state (the operator set, membership, policy and parameters) changes rarely, through registry transactions that custodians pick up at the next snapshot. The rollover itself happens off chain, between custodians, and is mostly key refresh:

- custodians run a fresh DKG and sign a new link;
- TDs re-attest under the epoch's policy and get new shares;
- clients open new sessions;
- the snapshot and blinding keys derived from the epoch secret change too.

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
| DKG | FROST's Pedersen DKG (`frost-p256`). The KMS adds what FROST leaves out, since FROST's DKG simply aborts on a bad participant: <br>• agreement on who is in round 1 (echoes now; an ordered log later, below); <br>• public complaints and reveals for missing or bad shares, counted only against members still in the attempt; <br>• reruns that exclude members proven faulty, at least f + 2 attempts, all of which must fit before the link deadline; <br>• a member that would send its round-1 package more than half a round late sits the attempt out, so a slow node is missing for everyone alike rather than splitting them; <br>• a holder waits for its own share before declaring the epoch ready, even if peers' link arrives first. <br>Messages are signed with the node's epoch N transport key | Starts at 25 min |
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

**What an announcement commits to** (`crates/kms-node/src/announce.rs`):

| Field | What it is | Why |
| --- | --- | --- |
| `chain_id`, `registry` | The deployment | A link for one deployment is useless for another |
| `epoch`, `generation` | The epoch, and how many emergency anchors apply to it | A later generation replaces an earlier one |
| `prev` | (epoch, hash) of the previous announcement | Makes the chain; names whose members must sign this one |
| `start_ms` | When the epoch starts, from the registry's schedule | A shared time to appraise attestations in the next link |
| `members` | Each member's node ID, identity key, operator address and rotation count | Who may sign the next link, and how to check a re-keyed member's ticket, without the registry |
| `holders`, `threshold` | Who holds shares; t | How many shares reconstruct the key, and how many of these members sign the next link |
| `policy` | A hash of the TD policy | What custodians release under this epoch |
| `custodian_policy` | The custodian-image policy, in full | What a re-keyed custodian's attestation must meet in the next link |
| `transport` | Each holder's transport key | Authenticates custodians to TDs and to each other |
| `group_key` | Y | What clients encrypt to |
| `verifying_shares` | Each holder's verifying share | Lets a TD check a released share |
| `transcript` | Hash of the round-1 packages | Binds the announcement to the DKG run |

To add, so an epoch needs no registry read:

- **the TD policy in full,** not only its hash, as for the custodian policy;
- **a suite ID** for the client envelope (HPKE `DHKEM(P-256, HKDF-SHA256)` and its AEAD);
- **the epoch length,** so clients and TDs know when it ends and can switch without the registry's schedule (an emergency still overrides it, through a later generation);
- **per-node layer keys,** as an optional list, if layers stay in scope;
- **the TD operator list** (or its hash, with the list in registry storage), so a release check needs no registry read.

**How TDs learn the current epoch: through blocks** (built in step 3a, [results](../bench/results/kms-step3a/results.md)). Custodians submit each ready link as a `Tx::Custody` transaction, and it lands in a block like any other input. Pre-validation checks the link against the chain head kept in replica state (genesis at first), so every replica accepts the same links. State then keeps a **key schedule**: each epoch, and when it starts in block (BFT) time. Its hash is committed in the global state leaf, and the schedule travels in snapshots.

- **Allowed epochs are deterministic.** At a block with BFT time t, an envelope may use the epoch in force at t, or the previous one within a grace window (5 s in the devnet). Any other epoch is rejected the same way on every replica.
- **A missing key stalls; it doesn't reject.** If an envelope uses an allowed epoch whose key a replica doesn't hold, the replica stops applying blocks and fetches the key, rather than rejecting what other replicas accept.
- **TDs fetch ahead.** When a link lands, each TD fetches that epoch's shares, so in practice no block waits.
- **The notaries are trusted only for liveness.** They can't forge a link, because every replica checks t signatures itself. They can withhold or delay links; TDs then keep the keys they hold, and envelopes to an epoch not yet scheduled are rejected.
- **Block time also settles which epoch is current,** which a TD can't tell from its own clock: TDX has no trusted time, and emergencies move the schedule.

Alternatives considered: a pin baked into the image only, which grows stale; or the latest checkpoint on Ethereum, read through an untrusted host, which needs a header quorum and proofs inside the TD.

**Operator changes must be in the chain too** (open). The re-key rule trusts the operator that A(e) lists for each slot. So `setOperator` (not built) has to take effect through a later announcement, and the new operator's first ticket must be valid under the old listing or through a governance-signed link.

## Release to TDs

This replaces today's single-KMS exchange in `crates/devnet/src/kms_role.rs` and `td_role.rs`. The TD first learns the current epoch's announcement ([above](#the-announcement-chain)); it gives the members, their transport keys, the verifying shares and Y.

```mermaid
sequenceDiagram
  participant T as Order-book TD
  participant K as Custodians (each)
  T->>K: nonce request
  K-->>T: nonce_i
  Note over T: one quote, REPORTDATA binds output_pk, TLS cert, wrap_pk and a digest of every nonce
  T->>K: epochs wanted, evidence, every nonce, wrap_pk, TD operator's ticket for output_pk
  Note over K: check own nonce is in the list and fresh<br/>check the ticket against the listed TD operators<br/>attest::verify against the TD policy<br/>release only the previous, current and next epochs
  K-->>T: HPKE(wrap_pk, share_i), and a registration signature with K's transport key
  Note over T: verify each share against its verifying share<br/>reconstruct from any t<br/>check against Y<br/>keep t registration signatures
```

- **One quote for the whole set.** REPORTDATA binds a hash of every nonce the TD collected, so a single quote serves all the nodes it asks, and each node checks that its own fresh nonce is included. That's one quote per release round rather than one per node.
- **No release set is needed for the epoch key.** Any t valid shares reconstruct the same scalar, and each share is checked against its public verifying share. A release set would matter only for per-node layer keys, where a client's shares might be valid for some custodians and not others. If layers come back, the custodians sequence it, not a TD.
- **Every release gets a fresh attestation.** An earlier draft let a TD that held epoch e's secret authenticate its request for e+1 with a key derived from e, instead of a new quote. That's dropped: it would lean on TD integrity rather than on custodians checking a fresh attestation.
- **Registering the TD's output key.** Today the KMS signs each TD's output-key registration, and replicas and clients accept a TD's signed outputs only from a registered key (`td_role.rs`). With a custody set, each releasing custodian signs `(output key, measurement, epoch)` with its transport key, and a registration with t such signatures is valid, checkable against the epoch's announcement. Proposed; not built.
- **Who may run a TD.** Attestation proves what code runs, not who runs it: anyone who boots the reproducible image on an accepted platform passes the policy. The system isn't meant to be fully permissionless, so TDs get operator slots like custodians. The registry lists approved TD operators. A release needs a **TD ticket**: a listed operator's signature over the TD's output key, so it can't be reused by another instance, alongside the attestation. This reuses the custodian ticket machinery. Removing an operator acts at once, like a policy revocation. Proposed; not built. Open: tickets per TD or standing per operator, and how many TDs an operator may run.
- **What a node checks before releasing:**
  - the quote under `attest::verify`, with the policy from the epoch's announcement (measurements, TCB rules, accepted providers);
  - a TD ticket from a listed TD operator, bound to the quoted output key;
  - that its nonce is fresh and included;
  - that the epoch is the current or next one, or the previous one while its share is retained (for a TD replaying recent blocks);
  - that its chain view is fresh.

## Keys derived from the epoch secret

Today's KMS also releases a snapshot key and a blinding key, which the research doc doesn't cover. Under "no long-lived shared secret", both become per-epoch derivations, so the KMS releases one thing per epoch:

- `snapshot_key_e = HKDF(secret_e, "vtob/v1/snapshot")`. A snapshot taken at the start of epoch e is sealed under epoch e's key; a new TD joining in epoch e restores from it (the research doc's "start from an attested snapshot" rule).
- `blinding_key_e = HKDF(secret_e, "vtob/v1/blinding")`. The state tree is re-blinded at each epoch boundary, as part of the first block of the epoch, deterministically on every replica. Chunk 4 measured a bulk rebuild of 1M leaves at about 0.5 s on the GCP machines, once per epoch. If epoch e is later unblinded, its blinding key becomes public with it, which is consistent with the intent.

## Clients

How a client (a trading UI, say) finds and trusts the key it encrypts to. Not built: the client SDK verifier is step 6.

- **Discovery and trust.** The client ships with a pinned announcement, so it trusts what the UI bundle trusts. It fetches announcements and links from any source: custodians, TDs, the notaries' chain or a mirror. They verify themselves. It walks the links from its pin, checking t signatures per step, and takes the newest valid announcement for Y, the suite and any layer keys. If there's a gap, or the pin is too old, it starts instead from the registry's latest checkpoint, read through any RPC, and walks on from there. No server is trusted; a source can only withhold.
- **Sessions.** The client sets up its per-epoch session key with HPKE to Y and seals orders with it. Each order names its epoch.
- **Boundaries.** Epoch N+1's announcement is ready 2.5 to 12.5 minutes before N+1 starts, so a client fetches and verifies it early and switches sessions at N+1's start. TDs already hold N+1's key, since custodians release the current and next epochs.
- **Grace window.** TDs accept orders sealed to N for a short window after N+1 starts, while they still hold N's key. After an emergency epoch the window is zero: the old key may be compromised.
- **What says which epoch is current.** The client's clock gives the schedule, but emergencies move it. The authoritative signal is the order-book chain, if announcements are sequenced through the notaries (the leaning). TDs reject orders sealed to a superseded epoch.
- **Freshness.** A stale client (one served old announcements, or one that missed an emergency) would seal to an old, possibly compromised key, and the TD's rejection comes only after the order is exposed. So a client needs fresh evidence of the current epoch before sealing, such as the notaries' chain head naming the current announcement, not just the newest link it has seen. The maximum age of that evidence is a parameter.

## Chain view inside the enclave

The node must not trust its host's view of the registry (requirement S6): a host could present a stale chain that still lists a revoked measurement. A quorum of RPC providers per node isn't enough on its own. The KelpDAO exploit of April 2026 showed why: attackers poisoned two RPC nodes so they returned correct data to monitoring and false data to a verifier, then DDoS'd the external providers so the verifier failed over to the poisoned ones, and its single attestation unlocked $292M ([LayerZero's report](https://layerzero.network/blog/layerzero-labs-kelpdao-incident-report)). The same three weaknesses would apply here: failover to whatever answers, selective lies invisible to monitoring, and every node depending on the same few providers. So no single node's chain view may decide anything that grants access.

- **Grants come from the announcement, not the live view.** Each epoch's announcement commits to the membership, the threshold and the allowed measurements and TCB rules, and is valid only when t members of the previous epoch sign it. A node releases keys only to TDs whose measurement is in its epoch's *announced* set, and runs the DKG only with announced members. A node with a poisoned view builds a different announcement, isn't counted, and can't grant anything. Fooling the set means poisoning the views of t independent operators, which is the same bar as compromising the KMS.
- **Headers agreed among custodians.** Each custodian reads the latest finalized header from its own sources and signs `(block number, hash)` with its transport key. A custodian accepts a header once t custodians report the same hash. (These peers are custodians, never order-book TDs.) Registry state is then read with `eth_getProof` and checked against that header's state root, so the providers are trusted for nothing beyond the header, and the header is trusted only with peer agreement.
- **Asymmetry: revocations act on any evidence.** Adding a member or a measurement needs the agreed view (and takes effect at the next epoch). Removing one, such as an urgently revoked measurement, takes effect as soon as any of the node's sources shows it. A poisoned view can therefore hide a revocation until the epoch ends, but never invent a grant.
- **Stale view: stop releasing, carry forward.** If a node can't reach agreement on a fresh header (proposed: within 30 minutes of the chain's finalized head), it stops releasing; it never falls back to fewer sources. TDs keep running on keys they hold. At a snapshot with a stale view, it **carries forward** the previous announcement's membership and policy instead of failing the epoch. That can't create a grant, so rotation doesn't depend on Ethereum's liveness. The cost is that removals and additions wait for the view to recover; revocations still act on any evidence.
- **A continuous view, not only at the snapshot.** Custodians keep watching for:
  - revocations, which act at once;
  - emergency anchors, which start the new generation's DKG;
  - peers' re-keys, to check their attestations;
  - governance changes, applied at the next snapshot;
  - checkpoints landing.

  A custodian that misses an emergency still follows: the new generation's link, signed by t, reaches it through peers and the archive. A fake emergency from a poisoned view only starts a DKG that never gets t signatures.
- **Where the TD policy lives.** Today, two places:
  - in the devnet, the Ansible deploy writes it from `deploy/ansible/approved.json` (filled by the `approve` tool) and TCB rules in `group_vars`;
  - in the simulation, each node gets it in its configuration.

  **Accepted providers.** The policy accepts TDX only from vetted providers, without binding the system to one. It lists each accepted provider with its own check that a quote comes from that provider's hosts:
  - **GCP**, first: Google's launch endorsements of the firmware (checked today), plus host provenance (Google Cloud Attestation against Google's host registry) or pinned platform identifiers (FMSPC, PPID).
  - **Others** are added the same way, through policy governance: the provider's own evidence, or a reproducible firmware build plus platform identifiers for vetted bare metal.

  That check is what closes the forged-quote hole: an attacker who extracts an attestation key from any recent Xeon can forge a quote with our measurements. It closes only as far as each provider's check is strong, so the policy records that strength per provider. Not built: today's policy checks Google's firmware endorsement but not host provenance.

  In the design, governance defines it in the registry contract (the admin, for now), in contract storage so custodians can read it with storage proofs. It's a few KB, roughly 1–2M gas per change, and changes are rare. Each custodian reads it at the snapshot. The announcement then carries it, signed by t, which is what keeps it consistent: a custodian with a different or poisoned view builds a different announcement, which isn't counted. Not built: the contract has no policy storage yet.
- **Independence is a membership rule.** Each KMS operator runs its own Ethereum node (execution and consensus clients) as its primary source, with at least one third-party provider not shared with another operator as a secondary. Governance admits members on that basis.
- **Clients don't depend on RPC for the epoch key.** They follow the announcement chain from a pin and verify the links themselves ([Clients](#clients)), so a poisoned client RPC can't hand them an attacker's key. They read Ethereum only to fall back to a checkpoint.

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
| The chain view goes stale | The node stops releasing keys; at the snapshot it carries forward membership and policy, so rotation continues. TDs keep running on keys they hold |
| The chain view of fewer than t nodes is poisoned | Their announcements don't match and aren't counted; releases follow the announced set |
| RPC providers are DoS'd | Nodes without an agreed fresh header stop releasing; rotation carries forward membership and policy; TDs keep their keys |
| A client is served stale announcements | It must refuse to seal without fresh evidence of the current epoch; otherwise its orders may go to an old key |
| More than n − t nodes restart together (say an urgent upgrade) | The current epoch's key is lost; running TDs keep it. The nodes re-key, governance calls an emergency epoch, and the link into it uses tickets and attestations |
| The notaries withhold announcements | TDs can't learn a newer epoch: they keep the key they hold, and new TDs wait. Liveness only; a TD never accepts an unsigned link |
| A re-keyed node's image isn't approved | The registry takes the key (it can't check quotes); every honest peer leaves the node out of the membership |
| Someone runs the approved image themselves | They get no keys without a TD ticket from a listed TD operator, and no quote passes unless it comes from an accepted provider |
| A TD operator is removed | Custodians stop releasing to its TDs at once; its TDs keep the keys they hold until the epoch ends |
| An operator key is stolen | The thief can burn tickets, or run an approved image as that node on hardware of its choosing. It gets no shares unless it can also break TDX on that hardware. Governance replaces the operator address (not built yet) |

## Code plan

| Piece | Where | Notes |
| --- | --- | --- |
| Epoch state machine | `crates/kms-node` (new) | Sans-IO; events in, actions out; epoch, DKG and release logic |
| DKG | `frost-p256` | `keys::dkg::{part1, part2, part3}`; identifiers from the membership snapshot |
| Identity | `crates/kms-node` | Scheme 0: a secp256k1 ECDSA key (as an Ethereum address in the registry), fresh each boot and re-keyed with an operator ticket. LMS (`crates/kms-identity`, the spike) fits as scheme 1 through the same verifier |
| Envelope suite | `crates/crypto` | Add HPKE `DHKEM(P-256)` beside X25519 (the `hpke` crate's `p256` feature), selected by the announcement's suite ID; session key derivation from a list of shared secrets |
| Release, TD side | `crates/devnet/src/td_role.rs` | Release from t custodians; reconstruct and check against Y; fetch scheduled epochs ahead; derive snapshot and blinding keys (later) |
| Registry reads | `crates/kms-node` | Header quorum plus `eth_getProof` verification |
| Registry contract | `contracts/` (spike) | Add member governance, the TD policy (measurements, TCB rules, accepted providers), parameters, TD operators; `setOperator` and EIP-1271 tickets; `checkpoint` in place of per-node `post` |
| Provider checks | `crates/attest` | Per-provider provenance (GCP host provenance or platform identifiers first) |
| Announcement chain | `crates/kms-node`, plus a verifier shared with TDs and the client SDK | Links, the re-key rule for signers, sequencing through the notaries |
| Simulation | `crates/sim` or `kms-node` tests | Many nodes, faults, restarts, rollbacks, a stale chain |
| Devnet | `crates/devnet` | n KMS processes instead of one; anvil for the registry |

**Build order.**

1. The state machine and DKG in simulation, with faults. **Done** ([results](../bench/results/kms-step1/results.md)).
2. ECDSA identity (scheme 0), re-keyed on restart, and emergency epochs. **Done** ([results](../bench/results/kms-step2/results.md)).
3. Release to TDs, with the P-256 envelope suite. **3a done in the local devnet** ([results](../bench/results/kms-step3a/results.md)): custodian processes, release with TD tickets, links sequenced through blocks and a key schedule in state, epochs rolling over. 3b: the same on GCP TDX.
4. The announcement chain and checkpoints in simulation. **Done** ([results](../bench/results/kms-chain/results.md)). Links are now also sequenced through blocks (3a). Remaining: the round-1 set through the notaries, and registry reads against anvil with peer-agreed headers.
5. Packaging the node as a locked TEE image, reusing `deploy/image`.
6. Later: the chain verifier in the client SDK, and LMS identity (scheme 1) if a post-quantum identity is wanted.
7. **A simulation soak,** as soon as practical: thousands of epochs of random faults, restarts, upgrades and emergencies, in minutes.
8. **The custodian soak testnet,** after steps 3–5 (below).

## Testing: the custodian soak testnet

Because custodians gate both privacy and participation, the evidence that matters most is a long stretch of correct, boring operation. The simulation proves the logic; only a real fleet proves operability.

- **Custodians** run production code and images: n = 7 (f = 2), across zones and ideally two or more providers, against Sepolia (registry, re-keys, checkpoints), each with its own RPC providers.
- **Epochs are compressed** (say 1 hour, with a 5-minute window): about 100 epochs over four days, plus a day at a longer epoch as a control.
- **One harness node we control plays everything else:**
  - *TDs:* it requests releases every epoch as several TDs and checks that shares reconstruct to Y.
  - *Clients:* it walks the chain from a pin, seals test orders to Y and decrypts them as the TD would.
  - *Notaries:* it sequences announcement links.
  - *Chaos:* restarts, a rolling upgrade, a fleet-wide upgrade plus an emergency, partitions, slow nodes, RPC outages and a lying RPC proxy, clock skew, and a deliberately faulty custodian (the simulation's behaviours, behind a test-only build flag).
  - *Invariants and metrics:* every epoch ready, honest agreement, releases reconstructing Y, no chain gaps, checkpoints landing; readiness time, reruns, release latency, gas and memory over time.
- **Attestation for the harness, in two phases.** In both, custodians run byte-identical production code; only the testnet registry's policy differs.
  1. *Mock attestation:* `attest` already supports a mock attestor named in the policy, which the simulation uses. The testnet policy names the harness's key, and the harness runs anywhere. Production must never accept mock evidence: custodians refuse a policy with a mock attestor except on a test chain ID, or the registry refuses to store one.
  2. *A real TD:* a small harness image built on the TD image pipeline, with its measurement in the testnet policy. This exercises the real quote path: collateral, TCB evaluation and firmware endorsements.
- **The harness holds the chaos credentials** (VM restarts). Custodians never can reach them.
- **Cost:** roughly 7 TDX VMs plus the harness for four days, on the order of $150–250 on GCP (to check). VMs start only with approval.
- **Pass criteria** (to set): no safety violations; every epoch ready, or extended by the rules; recovery from each chaos event within a set number of epochs.

## Parameters (not decided here)

| Parameter | Default proposed | Note |
| --- | --- | --- |
| Epoch length | 24 hours | Registry parameter |
| DKG window | 30 minutes before each epoch: snapshot at 30, DKG from 25, link signatures due by 12.5, ready by 2.5 | Fixed, whatever the epoch length (`Params::windowed`); also how long an emergency epoch takes |
| Threshold | floor(2n/3) + 1 | Same for release |
| Emergency lead | Just over the DKG window | Called by governance after an upgrade, once the upgraded nodes have re-keyed |
| DKG attempts per epoch | f + 2 | Then the epoch extends the last key once ([step 1](../bench/results/kms-step1/results.md)). The window must fit them: from DKG start to the link deadline, at least (f + 2) × 3 rounds, since each fault can surface in a different attempt ([soak](../bench/results/kms-soak/results.md)). A 30-minute window fits hundreds |
| Chain view | Own Ethereum node plus one unshared provider per operator; headers accepted at t matching peer reports; 30-minute freshness; fail closed | |
| Retention after an epoch | 0 (erase) | Unblinding or regulatory retention sets this |
| Checkpoint cadence | Open | Bounds how far a client or TD may have to walk; any node, operator or client may post |
| Grace window for the previous epoch's orders | About a minute; zero after an emergency | TD-side |
| Client freshness | Open | Maximum age of a client's evidence of the current epoch before it seals |
