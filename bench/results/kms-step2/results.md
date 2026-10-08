# KMS step 2 results: the ECDSA identity, re-keying on restart, and emergency epochs

Oct 8, 2026. Recorded with the commit that adds this version. Design: [docs/research-kms-node-design.md](../../../docs/research-kms-node-design.md). Step 1: [kms-step1](../kms-step1/results.md).

**Machine:** Apple M4 (Mac16,10), Rust 1.97.1, release profile.

## What was built

**Identity (scheme 0).** `kms_identity::ecdsa` holds a secp256k1 key (`k256`), known to the registry as its Ethereum address. Signatures are 65-byte `r || s || v` with low s.

- Solidity checks it with `ecrecover`. `KmsRegistry.t.sol` signs in Rust and verifies on chain.
- Transport certificates and registry posts are ECDSA-signed.
- Receivers verify each (identity, certificate) pair once and cache the result. Each message is then checked with the Ed25519 transport key.

**Re-keying** (`kms_node::rekey`). The identity key lives only as long as its TD; a restarted node makes a fresh one.

- **Ticket.** Signed ahead of time by the operator's Ethereum key over the registry digest `(node, REKEY = 3, rotation, 0)`. It names no key, so the host can hold it.
- **Attestation.** The node's quote binds the chain, the registry, its node ID and its new address.
- **Submission.** The node submits `rekey` and retries every 5 s until the registry shows its key.
- **Registry.** It checks the ticket and the rotation count, then records the key and logs the evidence.
- **Peers.** They check the evidence against their policy and leave a member whose key isn't attested out of the membership snapshot.

**Schedule and emergency epochs** (`kms_node::node`).

- **DKG timing.** Each DKG step is now a lead time before the target epoch starts. `Params::for_epoch` keeps step 1's proportions. `Params::windowed` gives a fixed window for long epochs.
- **Epoch boundaries.** Epochs follow the registry's anchors (`epoch_of`, `epoch_start`, mirrored in Solidity).
- **Emergency.** An emergency anchor moves the next epoch to start `lead` from now. Nodes drop what they had agreed for it and run its DKG afresh, and the registry voids posts for it.

**Registry** (`contracts/src/KmsRegistry.sol`):

- each member gains an operator address;
- `rekey(node, scheme, key, evidence, ticket)`: the operator calls it directly, or anyone calls it with a ticket;
- `epochOf`, `epochStart` and `emergencyEpoch(lead)`, which is admin-only for now;
- posts are tagged with a schedule generation, so an emergency voids those for its epoch and later.

**Simulation.** Every restart comes back with a fresh key and re-keys. Attestation uses `attest::MockQuoter`, and the policy approves the current image and its upgrade.

- Restart variants: re-key, upgrade, a bad ticket, a ticket for the wrong rotation, and an unapproved image.
- Emergency epochs can be scheduled.
- The report records how many running nodes still hold each epoch's key when that epoch ends.

## Gates

`crates/kms-node/tests/sim.rs`. All nine step 1 tests pass.

| Test | Result |
| --- | --- |
| A restart re-keys and rejoins (n = 7) | **Pass.** The new key is registered 500 ms after the restart (one block). The node holds shares of the next two epochs, and its post under the new key is accepted |
| An unauthorized restart: bad ticket, wrong rotation, unapproved image | **Pass.** The registry refuses the tickets. The unapproved image's key is registered (the registry can't check quotes), but every peer leaves it out, and the announcements list six members. The others stay safe and live |
| Fleet-wide upgrade, then an emergency epoch (n = 7, 60 s epochs, 12 s window) | **Pass.** Below |
| An emergency after the next key was already agreed (n = 4) | **Pass.** The agreed key for epoch 2 is voided, and a different one is generated and made ready, with all four holding shares |
| Rolling upgrade (n = 7, two nodes per epoch, four epochs) | **Pass.** Every epoch's key still had at least t = 5 live holders when it ended. Every node re-keyed once, and all seven hold epoch 5's key |

**Fleet-wide upgrade, in numbers.** All seven nodes restart at t = 65 s on the upgraded image. They re-key within a block, and the emergency is called at 68 s with a 13 s lead.

- Epoch 2 is ready at 72.7 s and starts at 81 s. Its scheduled start was 120 s.
- All seven hold its key, and the next epoch follows on schedule from the anchor.
- Epoch 1's key died with the restart: no live holders at its end. That's expected.

Unit tests:

- the schedule with one or two anchors, including an anchor later than the old schedule;
- tickets bind the node, the rotation, the operator and the registry.

Contract tests (`forge test`, all 12 pass):

- re-key with a pre-signed ticket submitted by a relayer;
- the old key can't post and the new one can;
- a ticket works once; a forged ticket fails; the next pre-signed ticket works; the operator can call `rekey` directly;
- an emergency voids later posts but keeps earlier ones, and the schedule math matches;
- only the admin can call an emergency.

## Measurements

**Gas** (`forge test --gas-report`): `rekey` costs about 45k gas with a tiny evidence blob. A real TDX quote plus collateral is several KB, at about 16 gas per byte of calldata and 8 per byte of log. Expect roughly 150–250k gas per re-key, paid once per restart. A post costs about 51–73k gas.

**Network.** Re-keying adds no peer traffic: one registry transaction per restart. Step 1's message counts are unchanged.

## Findings

1. **Escrowing the identity key is fragile exactly when it matters.** The first version of this step split each node's key among its peers and recovered it after a restart (commit `77df610`). It rejoined in about 120 ms. But:
   - **A fleet-wide restart loses every identity for good,** since no node is left to return shares. That restart is exactly what an urgent security upgrade looks like.
   - **Escrow tolerates fewer absent holders than the KMS.** At t-of-(n-1) it tolerated f-1 absent holders, one fewer than the KMS; at n = 7, two faulty holders locked a node out.
   - **Wiped disks can lose an identity permanently.** Holders' disks needed persisting, and losing them could lose an identity permanently.

   Re-keying costs one transaction per restart and a missed DKG at most. It has none of those failure modes, and is much less code.
2. **Any restart loses the node's share of the current key, not only its identity.** Shares live only in memory.
   - **Rolling upgrade.** At most n - t restarts per epoch keeps every key alive: four epochs at n = 7.
   - **Urgent fix.** Restart everyone and call an emergency epoch. It costs about one DKG window from the call, and gives a fresh key, which an urgent fix probably wants anyway.
3. **An emergency epoch needs DKG timing relative to the target epoch's start.** Step 1 measured each step from the previous epoch's start, so an emergency would have waited most of an epoch. With lead times, it takes one window: a few seconds in the simulation, and the window length (say 30 minutes) in production.
4. **The registry can't check a quote, so peers do.** A member whose key isn't attested stays in the registry but out of every honest node's membership snapshot. This is deterministic, since all honest nodes hold the same evidence and policy, but it relies on them agreeing on the chain view (step 4).
5. **The registry needs operator keys.** The ticket must be checkable on chain, so the operator key is an Ethereum address, not the Ed25519 key the escrow version used.

## Not covered (later steps)

- **Policy.** The policy for checking members' keys comes from configuration. Reading it from the registry, along with the peer-agreed chain view, comes in step 4.
- **Governance.** Emergency epochs are admin-only. Member governance comes later.
- **Real quotes.** Gas with a real TDX quote is estimated, not measured. That comes with step 5, packaging in a TEE.
- **Release to TDs** and the P-256 envelope come in step 3. Whether running TDs keep serving through an emergency gap gets checked there.
