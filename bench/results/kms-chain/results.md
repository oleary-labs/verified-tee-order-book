# KMS announcement chain results: links and checkpoints, in simulation

Oct 9, 2026. Recorded with the commit that adds this file. Design: [docs/research-kms-node-design.md](../../../docs/research-kms-node-design.md#the-announcement-chain). Previous: [kms-step2](../kms-step2/results.md).

**Machine:** Apple M4 (Mac16,10), Rust 1.97.1, release profile.

## What was built

**The announcement chain** (`kms_node::chain`). Each announcement names the one before it, and is valid once `threshold` members of that one sign its hash: a **link**.

- **Who may sign for a slot.** Either the key the previous announcement lists, or a new key carrying a **credential**:
  - a re-key ticket signed by the operator the previous announcement lists, for the listed rotation or later;
  - an attestation that the new key is in an image the previous announcement's custodian policy approves.

  Everything is checkable from the previous announcement alone. No registry read is needed.
- **Verification.** `Chain` is the verifier custodians use, and the one TDs and clients will use.
  - It counts each slot once.
  - It refuses links with too few signers, out-of-order epochs, or another registry.
  - It refuses a second announcement for the same (epoch, generation), which would be a fork.
  - For the same epoch, it prefers the later generation, which is how an emergency epoch replaces an agreed key.

**Announcements** now carry:

- the previous announcement's (epoch, hash);
- the generation, and the epoch's start time, at which credential attestations are appraised so every verifier agrees;
- each member's operator address and rotation count;
- the custodian policy, as JSON.

**Custodians** (`kms_node::node`):

- they sign the link to their announcement and exchange signatures peer to peer;
- they become ready on t valid signatures;
- they publish the link to an archive, which is the notaries' role (simulated);
- they send the registry a checkpoint carrying only signatures by keys it has registered;
- a node that missed links, restarted or observed catches up from the archive.

Membership attestations are now appraised at the epoch's start, not at each node's own clock (the item carried from the step 2 review).

**Registry** (`contracts/src/KmsRegistry.sol`):

- **`checkpoint(epoch, hash, nodes, sigs)`** replaces per-node `post`. It needs `threshold()` (floor(2n/3)+1 of active members) distinct registered keys, in increasing node order, and a later (epoch, generation) than the last checkpoint.
- **Emergencies:** an emergency raises an epoch's generation, so its new checkpoint supersedes the old one.
- **Rename:** `Kind::Post` / `POST` is now `Kind::Link` / `LINK` (the same value, 1).

## Gates

`crates/kms-node/tests/sim.rs` (16 tests) and `contracts/test/KmsRegistry.t.sol` (10 tests). All pass.

| Test | Result |
| --- | --- |
| Every epoch, n = 4, 7, 10 | **Pass.** Every sequenced link verifies from the genesis pin; every node ends on the same head; every epoch is checkpointed |
| 40 random fault runs (now also checking the chain) | **Pass.** Same chain and head everywhere, under up to f faulty members (including one signing links to a wrong hash) |
| Fleet-wide upgrade, then an emergency epoch | **Pass.** No one holds a key the previous announcement lists, so every signature on the link into the new epoch carries a ticket and an attestation. The chain crosses the restart without governance signing anything. The next link uses ordinary keys again. The registry checkpoints the new generation |
| An emergency after the next key was agreed | **Pass.** Two validly linked announcements for epoch 2 (generations 0 and 1); the verifier takes generation 1, and so does the registry's checkpoint |
| Bad links refused | **Pass.** Not counted: a ticket from another key, another node's ticket, a rotation below the listed one, an attestation from an unapproved attestor, the same slot twice. A link with t-1 signers is refused; with t it's accepted |
| A client walks from a pin or a checkpoint | **Pass.** From genesis, or from the announcement whose hash the registry checkpointed, it reaches the same head |
| Restart, unauthorized restart, rolling upgrade, faults (from steps 1–2) | **Pass,** with announcements now listing a restarted node's new key |
| Contract: a checkpoint needs t registered signers | **Pass.** Four of seven refused, a repeated slot refused, a signature by a re-keyed-away key refused, five accepted |
| Contract: emergency supersedes a checkpoint | **Pass.** Generation 1 of epoch 2 replaces generation 0, once |
| Contract: leaf rule, domain separation, rotation, re-key, the Rust signer | **Pass,** through single-signer checkpoints |

## Measurements

**Checkpoint gas:**

| Checkpoint | Execution gas |
| --- | --- |
| Five ECDSA signers | 123k, about 24k per signer |
| One ECDSA signer | 23k |
| One LMS signer | 931k |

Each signature is checked by an external call to the pluggable verifier. At t = 67 that's about 1.6M gas per checkpoint. Checking scheme-0 signatures inline with `ecrecover` would bring it to a few thousand per signer. Checkpoints are optional per epoch, so their cadence is a cost parameter.

**Network:** about the same as before. Links replace posts one for one, and the echo still dominates:

- n = 4: 288 messages (0.1 MB) over three epochs;
- n = 7: 1,512 messages (0.9 MB);
- n = 10: 4,320 messages (3.0 MB).

## Findings

1. **One signer rule covers restarts and emergencies.** Allowing a slot's new key to sign with an operator ticket and an attestation handles three cases with one rule, checkable from the previous announcement alone:
   - a single restarted node;
   - a rolling upgrade;
   - a fleet-wide restart.

   Governance never has to sign a link.
2. **Checkpoints cost more than estimated.** About 24k gas per signer, not 3k, because of the verifier call. That's fine for occasional checkpoints. For frequent ones, add an inline scheme-0 path.
3. **Emergency replacement needs a generation.** Without it, an emergency for an epoch whose key was already agreed would create two valid announcements for one epoch. With it, both stay valid, and the later generation wins for verifiers and the registry alike.
4. **Readiness no longer depends on Ethereum.** A custodian becomes ready from signatures alone. The registry gets a checkpoint, but nothing waits for it.

## Not covered (later)

- **Notaries.** Sequencing links and round-1 packages through the real notaries: the archive here stands in for them.
- **TD side.** TDs learning the epoch from the notaries: the leaning, still open.
- **Operator changes.** Operator changes carried in the chain, and `setOperator`.
- **Chain view.** Peer-agreed headers for registry reads.
- **Client SDK.** The verifier in the client SDK.
- **Gas.** An inline `ecrecover` path for checkpoints.
