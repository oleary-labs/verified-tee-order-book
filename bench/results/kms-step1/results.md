# KMS step 1 results: the epoch state machine and DKG, in simulation

Oct 8, 2026. Recorded with the commit that adds this file. Design: [docs/research-kms-node-design.md](../../../docs/research-kms-node-design.md).

**Machine:** Apple M4 (Mac16,10), Rust 1.97.1, release profile.

**What was built.** The `kms-node` crate.

- **`node`:** one node's epoch state machine, sans IO. It takes time, messages and registry updates, and returns sends, broadcasts and posts. In each epoch it:
  - snapshots the membership (t = floor(2n/3) + 1);
  - runs FROST's Pedersen DKG on P-256 (`frost-p256` 3.0), with echoes, verifiable complaints, public reveals and reruns;
  - builds the epoch announcement;
  - posts its hash, signed by its identity key;
  - becomes ready on t identical posts, or extends the previous key once;
  - erases its share when the epoch ends (or after a retention period).
- **`msg`:** messages are signed with a per-epoch transport key and carry that key's certificate, signed by the node's identity key. So a restarted node is heard again at once.
- **`announce`:** the announcement, built identically by every honest node from the public transcript. It includes the holders, the threshold, the policy hash, the transport keys, the group key and the verifying shares.
- **`sim`:** n nodes, a network with random delays, and a registry that accepts one identity-signed post per node per epoch. Faults are crashes, restarts, and eight adversarial behaviours applied to a node's outgoing messages.
- **Identity** is an Ed25519 placeholder behind three functions; step 2 swaps in ECDSA.

## Gates

`crates/kms-node/tests/sim.rs`. A run simulates several 20-second epochs, with 400 ms rounds and 5–60 ms delays unless stated.

Every test checks safety for every epoch:

- honest nodes that consider it ready agree on one announcement;
- two different t-subsets of honest holders' shares reconstruct the same secret;
- that secret's public key is the announced group key;
- a single share alone gives some other key.

| Test | Result |
| --- | --- |
| No faults, n = 4, 7, 10, three epochs | **Pass.** Every epoch ready on every node; every member a holder |
| One faulty member of seven, each behaviour in turn | **Pass.** See the next table |
| Two faulty members of seven (withholding shares; equivocating) | **Pass.** Both excluded; the other five hold the key |
| Crashes: one before the snapshot (back next epoch), one between rounds 1 and 2 (for good) | **Pass.** Both excluded from that epoch through a rerun; the first is a holder again from the next epoch |
| A restart in the middle of a DKG | **Pass.** The restarted node observes that epoch (it learns readiness from the posts but holds no share), then holds a share from the next |
| Too few members (2 of 4 down for good) | **Pass.** The next epoch extends the last key once; the one after has no key |
| Retention 0 | **Pass.** Shares are erased when their epoch ends |
| 40 random runs: n = 4, 7 or 10, up to f faulty members with random behaviours, delays up to 147 ms | **Pass.** Safe and live in every run |
| Adversarial timing (below) | **Pass.** One attacker: still live. Two: safety holds |

| Behaviour of the faulty member | What happens | Holder? |
| --- | --- | --- |
| Silent | Missing in round 1; excluded | No |
| Deals bad shares and won't reveal | Complaints go unresolved; a rerun excludes it | No |
| Deals bad shares, reveals the right ones | The victims use the revealed shares; no rerun | Yes |
| Withholds shares and won't reveal | As bad shares | No |
| Equivocates in round 1 (two packages) | The echoes expose both; excluded | No |
| Falsely accuses an honest member | The accused reveals; nothing else happens | Yes (and so is the accused) |
| Posts a wrong hash | Outvoted: t identical honest posts | Yes |
| Sends round 1 late, to one honest node only | Below | No |

## Measurements

**DKG cost per node** (`cargo run --release -p kms-node --example dkg_cost`):

| n | t | Round 1 (ms) | Round 2: deal n-1 shares (ms) | Round 3: check n-1 shares, derive (ms) | Round-1 package (bytes) | Sent per node (KB) |
| --- | --- | --- | --- | --- | --- | --- |
| 4 | 3 | 1.0 | 1.4 | 4.9 | 171 | 0.6 |
| 10 | 7 | 0.9 | 2.1 | 11.6 | 303 | 3.1 |
| 31 | 21 | 1.7 | 5.7 | 101 | 765 | 24 |
| 64 | 43 | 3.4 | 12 | 437 | 1,491 | 96 |
| 100 | 67 | 5.2 | 19 | 1,035 | 2,283 | 230 |

Round 3 grows with n × t. A second per node at n = 100 is negligible for a once-a-day DKG.

**Network, including echoes, in the simulation:** n = 4, 80 messages per epoch (about 33 KB); n = 10, 1,320 messages (about 1 MB). The echo relays every round-1 package through every node, which grows with n². At n = 100 that's about 22 MB per node per epoch.

## Findings

1. **A late round-1 package to one honest node costs two members, not one.** A faulty member sends its round-1 package to a single honest node, just before the deadline, and to no one else. That node includes it; the rest exclude it; their views diverge, so the next attempt excludes the honest node as well.
   - One such attacker in seven leaves exactly t = 5: still live.
   - Two leave fewer than t: the epoch fails, though safety holds. No honest nodes disagree on a key, and nothing leaks.
   - The cause is agreeing on the round-1 set by "what arrived within a deadline". **Recommendation:** agree on it through an ordered log instead: post round-1 packages (public data) through the notaries' chain or the registry, and take the set from there. That removes this attack and most of the echo traffic.
2. **Attempts must scale with f.** Each such attacker can cost about two attempts. The floor is now f + 2 attempts per epoch, and the ordered-log fix would make this moot.
3. **A complaint can arrive before the accused has dealt its shares** (a fast false accuser). Without care, an honest dealer then has nothing to reveal and is excluded. A dealer now answers complaints already recorded as soon as its shares exist. A false-complaint test caught this.
4. **Transport keys need their own certificate,** signed by the identity key, not only a listing in the announcement. Otherwise a restarted node, which loses its transport key, can't be heard until it appears in some later announcement, which needs a DKG it can't take part in. With certificates it observes the current epoch and holds a share from the next.

## Not covered (later steps)

ECDSA identity and key escrow (step 2), release to TDs and the P-256 envelope (step 3), peer-agreed registry reads (step 4), and running in a TEE (step 5). Round-2 shares travel in the clear in the simulation; between real nodes they go inside the authenticated TLS channel.
