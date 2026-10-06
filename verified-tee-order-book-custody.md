# Verified TEE Order Book — Key Custody

Oct 5, 2026 · Paul O'Leary · **Proposal**

Today one KMS process holds every long-lived secret, so the KMS is the real trust anchor for order privacy (see the [trust doc](verified-tee-order-book-trust.md)). This doc proposes replacing it with a threshold **custody set**: a group of independent custodians who jointly generate keys, release them only to attested TDs, and never hold them whole.

## Decision: custodians are not notaries

| Role | Set | Trusted for | Scales with |
| --- | --- | --- | --- |
| Notaries | Small (4–20) node operators; heavy storage and bandwidth | Ordering and data availability; more than 2/3 honest | Latency: every BFT round costs round trips |
| Custodians | Large (tens to hundreds); light, cheap to run | Key generation and release, and signing approvals; fewer than t colluding | Nothing on the order path: they act at TD boot and at each epoch |
| TDs | Replicas | Matching, on attested code | — |

Three reasons for keeping custody separate:

- **Scale.** Notaries must stay few for latency; custody can be large.
- **Incentives.** Ordering power and decryption power sit with different parties. If the same parties could order and decrypt, they could front-run. Worse, colluding to decrypt leaves no evidence, unlike equivocating on ordering.
- **Business fit.** Notaries are a node-operator business; custody is a light role many parties can hold.

## Keys

| Key | Scheme | Lifetime | Who ever holds it whole |
| --- | --- | --- | --- |
| **Custody signing key** | FROST threshold Schnorr | Long-lived; reshared when membership changes, so its public key stays fixed | No one |
| **Epoch key** (order decryption) | Pedersen DKG, fresh each epoch | One epoch (proposed: a day) plus a grace window | Attested TDs only |
| **Snapshot key** | Fresh DKG each epoch, like the epoch key | One epoch; older snapshots are dropped | Attested TDs only |
| **Blinding key** | One DKG, reshared like the signing key | Long-lived: rotating it would change every blinded leaf | Attested TDs only |

The custody signing key's public key is pinned in the TD image and in clients. It replaces today's KMS key, and it closes the trust doc's "pin the KMS identity" gap.

## Flows

**Each epoch:**

1. Custodians run a DKG for a new keypair. Each ends up with a share of the secret; the public key is known to all.
2. Custodians sign `(epoch, public key, activation height)` with the custody key, and it is posted in a finalized block. Clients encrypt to it from that height on.
3. Each TD attests to the custodians (below), receives t shares and reconstructs the secret inside the TEE.
4. After the grace window, TDs erase the secret and custodians erase their shares. That epoch's ciphertext becomes unreadable to anyone.

**Release to a TD** (at boot, and for each new epoch):

1. The TD sends each custodian it contacts the same evidence it sends today: a quote binding its output key, TLS certificate, a one-time wrapping key and the custodian's nonce, plus collateral, Google's firmware endorsement and its event log.
2. Each custodian verifies it independently with `attest::verify`, under the current policy.
3. If it passes, the custodian seals its share to the wrapping key. Once t custodians have, the custody set FROST-signs the TD's output-key registration.

**Policy changes** (approving an image or an RTMR0 value, a TCB exception, an epoch's parameters) are custody-signed, and posted in a finalized block so everyone sees the same policy. Custodians enforce only policy carrying that signature. This replaces today's operator-written `approved.json`.

## Custodians

- **Shares live in TEEs.** Each custodian runs its share holder in an enclave that attests before it receives a share. Colluding then requires breaking TEEs as well as coordinating. Running a different vendor from the TDs (for example, SEV-SNP custodians and TDX TDs) means one hardware attack isn't enough.
- **Admission has a cost:** stake, or an identity with reputation at risk. A large set with free admission is weaker than a small vetted one.
- **Thresholds:** release needs t of n, with t set so that both liveness (TDs can boot while some custodians are down) and collusion resistance hold. Proposed: t at about half the set, n in the tens to low hundreds. FROST and Pedersen DKG handle thousands, but each DKG costs O(n²) messages, and an epoch DKG runs daily.
- **Membership changes** reshare the long-lived keys (signing and blinding). Epoch keys need no resharing: the next epoch's DKG uses the new set.

## Cryptography

- **Signing:** FROST over Ed25519 (RFC 9591), which TDs and clients already verify.
- **Epoch keys:** threshold shares are scalars that add together, which X25519's clamping breaks. The epoch key therefore moves to a prime-order group: HPKE with DHKEM(P-256), or a Ristretto255 Diffie-Hellman. This changes the envelope format's key encapsulation, not its structure.
- **Not per-envelope threshold decryption.** Having custodians compute partial decryptions for each envelope would mean no full secret ever exists, but it costs an interactive round per order: far too slow at 100k orders/s. The secret is reconstructed inside attested TDs instead.

## What a client trusts

The custody group's public key, pinned with the app. From it the client can:

- check the epoch public key's custody signature (and see it in a finalized block);
- check a TD's output-key registration;
- check that the policy it verifies TDs against is the current custody-signed one.

Breaking order privacy then requires t colluding custodians who also break their TEEs, or one compromised TD. Rotation limits either to the current epoch.

## Trade-offs

- The epoch secret still exists in full inside every TD. One compromised TD still exposes the current epoch: custody protects key generation and release, not key use.
- Forward secrecy means a TD can't replay from genesis: recovery needs a snapshot newer than the oldest live epoch, and notaries need only retain the log from there. Auditors who must replay history need escrowed epoch keys, which reopens the window. That is a privacy-lifetime decision.
- TD boot depends on reaching t custodians. A large n with a moderate t keeps this robust.

## From today

1. Move the KMS role into a TD (one custodian, attested), and have TDs sign the epoch public key, so clients needn't take the KMS's word for it.
2. Move the epoch key to a prime-order group, with fresh keys and erasure per epoch.
3. Threshold custody with a small fixed set (for example, 5 of 7), using FROST signatures and a DKG for epoch keys. This is the Signet integration point.
4. Open membership with resharing, and custody-signed policy in finalized blocks.

## Open questions

- [ ] n, t and admission: stake, identity, or both?
- [ ] Epoch length and grace window, and whether old epoch keys are ever escrowed for auditors.
- [ ] Snapshot keys per epoch versus long-lived: per epoch gives forward secrecy, but drops older snapshots.
- [ ] Do custodians verify Intel collateral themselves (a PCCS of their own), or accept what the TD staples?
- [ ] Should policy changes also need notary finality, or only the custody signature plus publication?
