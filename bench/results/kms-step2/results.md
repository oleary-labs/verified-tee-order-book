# KMS step 2 results: the ECDSA identity and its escrow with peers

Oct 8, 2026. Recorded with the commit that adds this file. Design: [docs/research-kms-node-design.md](../../../docs/research-kms-node-design.md). Step 1: [kms-step1](../kms-step1/results.md).

**Machine:** Apple M4 (Mac16,10), Rust 1.97.1, release profile.

**What was built.**

- **Identity (scheme 0).** `kms_identity::ecdsa` holds a secp256k1 key (`k256`), known to the registry as its Ethereum address. Signatures are 65-byte `r || s || v` with low s.
  - Solidity checks it with `ecrecover` (`EcdsaIdentityVerifier`). `KmsRegistry.t.sol::test_rust_ecdsa_identity` signs in Rust and verifies on chain.
  - `kms_node::identity` now wraps it. Transport certificates and registry posts are ECDSA-signed, and receivers cache verified certificates.
- **Escrow** (`kms_node::escrow`):
  - **Split.** At first boot, and again whenever the membership changes, the node splits its key among the other n-1 members with FROST's verifiable dealer split (`frost-secp256k1` 3). The threshold is min(t, n-1). It re-sends the shares once per epoch.
  - **Recover.** A restarted node has no key. It sends a `RecoverRequest` carrying:
    - a quote binding its node ID, a one-time HPKE wrapping key and its ticket;
    - the **operator ticket**: an Ed25519 signature by the operator key registered for the node, with an expiry.

    Each peer checks the ticket and the quote against its policy, then seals its share to the wrapping key (`crypto::wrap`).
  - **Check.** The owner keeps only shares that verify against their own commitment and whose commitment is for its registered address. All shares must come from one split. It reconstructs, then checks the address again.
  - **At rest.** A peer keeps the shares it holds for others on its own disk, encrypted with XChaCha20-Poly1305 under a key derived from its identity. After recovering its identity it reads them back.
- **Simulation.** Every restart now comes back without its identity and recovers it this way. Attestation uses `attest::MockQuoter`, appraised against an approved measurement. Added:
  - two holder behaviours: `BadEscrow`, which stores a corrupted share, and `RefuseEscrow`, which never answers;
  - five ways to restart: valid; a bad ticket; an expired ticket; an unapproved image; a wiped disk.

## Gates

`crates/kms-node/tests/sim.rs`.

All nine step 1 tests pass unchanged. Their restarted nodes now recover their identity before rejoining.

| Test | Result |
| --- | --- |
| A restart recovers its identity (n = 7) | **Pass.** Recovered 120 ms after the restart. The node holds a share in the next epoch, and its ECDSA-signed post is accepted |
| An unauthorized restart: bad ticket, expired ticket, unapproved image | **Pass.** It never recovers, and peers log why. The other six stay safe and live, and every epoch is ready |
| Bad or refusing holders (n = 7, 5 of 6 needed) | **Pass.** One bad or refusing holder is outvoted. Two (bad + refusing, or bad + bad) prevent recovery, and the owner never accepts a wrong key |
| A holder restarts, then an owner that needs its share (n = 4, 3 of 3) | **Pass.** With its disk, the holder returns the owner's share and the owner recovers. With a wiped disk, the owner never recovers (below) |

Unit tests in `escrow`:

- any t shares recover the key, and t-1 don't;
- a corrupted share is outvoted;
- shares of another key are refused;
- shares from two splits don't mix;
- the at-rest store round-trips, refuses another key, and refuses tampering.

## Measurements

**Escrow cost** (`cargo run --release -p kms-node --example escrow_cost`):

| n | t | Split among n-1 (ms) | Recover from n-1 shares (ms) | Share (bytes) |
| --- | --- | --- | --- | --- |
| 4 | 3 | 0.7 | 2.5 | 169 |
| 10 | 7 | 2.7 | 15 | 301 |
| 31 | 21 | 8.9 | 54 | 763 |
| 64 | 43 | 14 | 169 | 1,489 |
| 100 | 67 | 41 | 428 | 2,281 |

Each share carries the whole commitment (t points), and recovery checks every share against it, so recovery grows with n × t. This happens once per restart.

**Network.** Escrow adds n-1 shares per node per epoch. The step 1 totals over three epochs are now:

- n = 4: 288 messages (0.1 MB);
- n = 7: 1,512 messages (0.9 MB);
- n = 10: 4,320 messages (3.1 MB).

The DKG echo still dominates.

## Findings

1. **Escrow at t-of-(n-1) leaves almost no room for absent holders.**
   - With n = 3f + 1 and t = 2f + 1, the n-1 = 3f holders tolerate only f-1 absent or bad ones, one fewer than the KMS itself. At n = 7, two faulty holders lock a restarted node out (the gate above).
   - Secrecy needs only f + 1, since f colluding peers mustn't learn the key, and liveness needs at most n-1-f. So f + 1 would tolerate f bad holders.
   - The cost: f + 1 peers together, rather than t, could take a node's identity and sign as it, which is one wrong vote among many.
   - **Recommendation:** use f + 1 for escrow, keep t for epoch keys, and decide when the registry's parameters are set. The code keeps min(t, n-1) until then.
2. **Losing a holder's disk can lose an owner's identity for good.** The owner is the only one who can re-split its key. So if holders lose shares (wiped disks) and the owner restarts before it re-sends, fewer than the threshold may remain, and nothing short of re-registering a new identity brings it back.
   - The at-rest store fixes the ordinary case.
   - The once-per-epoch re-send narrows the window.
   - The threshold in finding 1 widens the margin.
   - The operator's re-registration path (rotate the identity in the registry) is the backstop and should be documented with step 5.
3. **Attestation alone isn't enough to release an identity.** Any approved image, launched by anyone, would pass. Recovery also needs a ticket from the node's operator. The node's membership entry now carries an operator key. `KmsRegistry.sol` doesn't record it yet; that comes with step 4.
   - A ticket is a bearer token for its lifetime, but only for an attested instance.
   - Keep tickets short-lived. The simulation uses two minutes.
4. **ECDSA recovery is costlier than an Ed25519 verify,** so the escrow path verifies each transport certificate once and caches it. Each message is then checked with the Ed25519 transport key. The DKG path still verifies the certificate on every message, and should use the same cache.

## Not covered (later steps)

- In the simulation, escrow shares travel in the clear point to point. Between real nodes they go inside the authenticated TLS channel.
- The policy for recovery quotes comes from configuration. Taking it from the registry comes with step 4.
- Release to TDs and the P-256 envelope come with step 3.
- Round-1 agreement through an ordered log comes with step 4.
