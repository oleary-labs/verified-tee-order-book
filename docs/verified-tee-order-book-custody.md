# Verified TEE Order Book — Key Custody

Oct 5, 2026, revised Oct 9 · Paul O'Leary · **Proposal**

Today one KMS process holds every long-lived secret, so the KMS is the real trust anchor for order privacy (see the [trust doc](verified-tee-order-book-trust.md)). This doc proposes replacing it with a threshold **custody set**: a group of independent custodians who jointly generate keys, release them only to attested TDs, and never hold them whole. How a custodian is built and runs is in the [KMS node design](research-kms-node-design.md); this doc covers roles, keys, retention and replay, and follows that design where they overlap.

## Decision: custodians are not notaries

| Role | Set | Trusted for | Scales with |
| --- | --- | --- | --- |
| Notaries | Small (4–20) node operators; heavy storage and bandwidth | Ordering and data availability; more than 2/3 honest | Latency: every BFT round costs round trips |
| Custodians | Large (tens to hundreds); light, cheap to run | Key generation and release; fewer than t colluding, with t = floor(2n/3) + 1 | Nothing on the order path: they act at TD boot and at each epoch |
| TDs | Replicas | Matching, on attested code | — |

Three reasons for keeping custody separate:

- **Scale.** Notaries must stay few for latency; custody can be large.
- **Incentives.** Ordering power and decryption power sit with different parties. If the same parties could order and decrypt, they could front-run. Worse, colluding to decrypt leaves no evidence, unlike equivocating on ordering.
- **Business fit.** Notaries are a node-operator business; custody is a light role many parties can hold.

## Keys

There is **no long-lived shared key**. Each custodian has its own identity key, and the set's agreement is expressed as t of those signatures. An earlier draft of this doc had a long-lived FROST custody signing key, reshared on membership changes and pinned in clients; the [announcement chain](research-kms-node-design.md#the-announcement-chain) replaces it.

| Key | Scheme | Lifetime | Who ever holds it whole |
| --- | --- | --- | --- |
| **Custodian identity key** | Per custodian: ECDSA now, pluggable (LMS fits) | One boot of that custodian; re-registered on restart with its operator's ticket and an attestation | That custodian's TEE |
| **Epoch key** (order decryption) | Pedersen DKG (FROST's, P-256), fresh each epoch | In use for one epoch (proposed: a day) plus a grace window. Shares retained for the **retention period**, then erased | Attested TDs: live TDs for the current epoch only; replay TDs for authorized historical epochs |
| **Snapshot key** | Derived: `HKDF(epoch secret, "snapshot")` | As the epoch key | As the epoch key |
| **Blinding key** | Derived: `HKDF(epoch secret, "blinding")`; the state tree is re-blinded at each boundary (about 0.5 s per 1M leaves) | As the epoch key | As the epoch key |

Clients and TDs pin a **genesis announcement**, not a key. Each later announcement is valid once t members of the previous one sign it, so anyone can verify the current epoch key from the pin. This closes the trust doc's "pin the KMS identity" gap.

## Flows

**Each epoch** (details in the node design):

1. Custodians run a DKG for a new keypair, in a fixed window (30 minutes) before the epoch starts. Each ends up with a share; the public key is in the epoch's announcement.
2. Each custodian signs the announcement's hash; t signatures make the link. Links are published (through the notaries, the current leaning), and anyone may checkpoint one to the registry. Clients encrypt to the new key from the epoch's start.
3. Each TD attests to the custodians (below), receives t shares and reconstructs the secret inside the TEE.
4. After the grace window, live TDs erase the secret, and the custodians **reshare it to a t_hist-of-n sharing** (t_hist > t) and erase their t-of-n shares. The new shares are kept, never combined, until the retention period ends, then erased; from then on that epoch's ciphertext is unreadable to anyone. Resharing makes the higher historical threshold cryptographic: without it, t colluding custodians could combine their original shares offline and never ask for authorization.

**Release to a TD** (at boot, and for each new epoch):

1. The TD sends each custodian it contacts the same evidence it sends today: a quote binding its output key, TLS certificate, a one-time wrapping key and the custodians' nonces, plus collateral, Google's firmware endorsement and its event log. It adds a **TD ticket**: a listed TD operator's signature over its output key. Running the approved image isn't enough; TDs, like custodians, have operator slots.
2. Each custodian verifies it independently with `attest::verify`, under the policy the epoch's announcement commits to. That policy accepts only vetted providers (GCP first), each with its own provenance check, so a quote forged with an attestation key extracted from some other Xeon fails. Each custodian also checks the ticket against the registry's TD operators.
3. If it passes, the custodian seals its share to the wrapping key, and signs `(output key, measurement, epoch)` with its transport key. A registration with t such signatures is valid, checkable against the announcement.

**Replay of history** (validating state, audits, regulatory requests):

1. A replay is authorized by a request naming the epochs, the purpose and the replay image's measurement, signed by t custodians (or by governance) and published in a finalized block, so every replay is visible.
2. A replay TD (an approved image, which can be the normal TD image) attests to the custodians as above. Custodians release their historical shares for exactly those epochs only against a published authorization; the TD needs t_hist of them.
3. It replays the archived log from genesis or from an authorized snapshot, and checks every state root against the signed commitments. Plaintext stays inside the TD. Auditors receive what the replay proves (roots match, or the first divergence), plus whatever specific disclosures the authorization covers.
4. The replay TD erases the keys when it finishes.

**Policy changes** (approving an image or an RTMR0 value, a TCB exception, an epoch's parameters) are made by governance in the registry contract, so everyone reads the same policy. Each epoch's announcement carries the policy it releases under, signed by t custodians. Additions take effect at the next epoch; revocations act at once. This replaces today's operator-written `approved.json`.

## Custodians

- **Shares live in TEEs.** Each custodian runs in a TEE that attests before it receives a share. Colluding then requires breaking TEEs as well as coordinating.
- **Different, reputable operators come first.** Independence is a membership rule. Spreading across clouds helps; mixing TEE vendors (for example, SEV-SNP custodians and TDX TDs, so one hardware attack isn't enough) is a later option.
- **Admission has a cost:** stake, or an identity with reputation at risk. A large set with free admission is weaker than a small vetted one.
- **Thresholds:** release needs t = floor(2n/3) + 1 of n, which keeps the DKG safe and live with fewer than a third faulty. n in the tens to low hundreds: the DKG costs O(n²) messages (about 1 s of computation per node at n = 100), and runs daily.
- **Membership changes** take effect at the next epoch: its DKG simply uses the new set, and there are no long-lived keys to reshare. Retained epoch keys are reshared to the new set. A departing custodian's old shares are useless once the remaining ones are reshared, as long as fewer than t_hist of them ever collude with it.

## Cryptography

- **Signing:** each custodian signs with its own identity key (ECDSA now, verified on chain by the registry; LMS fits the same verifier). No threshold signing is needed.
- **Epoch keys:** threshold shares are scalars that add together, which X25519's clamping breaks. The epoch key therefore moves to a prime-order group: HPKE with `DHKEM(P-256, HKDF-SHA256)`. This changes the envelope format's key encapsulation, not its structure.
- **Not per-envelope threshold decryption.** Having custodians compute partial decryptions for each envelope would mean no full secret ever exists, but it costs an interactive round per order: far too slow at 100k orders/s. The secret is reconstructed inside attested TDs instead.

## What a client trusts

A genesis announcement, pinned with the app. From it the client can:

- walk the announcement chain to the current epoch key, checking t signatures per link;
- check a TD's output-key registration (t custodian signatures, against the announcement);
- read the policy the epoch releases under, which the announcement carries.

Breaking privacy of the current epoch requires t colluding custodians who also break their TEEs, or one compromised live TD. Breaking privacy of retained history requires t_hist custodians who also break their TEEs, or a compromised replay TD (which exposes only the epochs it was authorized for). Every historical release is on the record.

## Trade-offs

- The epoch secret still exists in full inside every TD. One compromised TD still exposes the current epoch: custody protects key generation and release, not key use.
- **No forward secrecy within the retention period.** Erasure no longer bounds the damage of custodian collusion, so historical privacy rests on the custody threshold, TEE-held shares, and published releases. Forward secrecy applies only once the period ends. Per-epoch keys still limit what any one TD ever holds.
- **The archive must outlive the keys.** Notaries and the object-storage archive must keep the ciphertext log (and authorized snapshots) at least as long as the key shares, or replay is impossible: about 1 TB a day at 100k tx/s, for years.
- TD boot depends on reaching t custodians. A large n with a moderate t keeps this robust.

## From today

The build order is in the [node design](research-kms-node-design.md#code-plan). The state machine and DKG, the identity and re-keying, emergency epochs and the announcement chain are built in simulation. Next come release to TDs with the P-256 envelope, sequencing through the notaries, the custodian TEE image, and a multi-day custodian soak testnet on Sepolia. Retention and replay (resharing to t_hist, replay authorization) aren't built.

## Open questions

- [ ] n, t and admission: stake, identity, or both?
- [ ] Retention period: which regulatory requirement sets it, and does it differ by market or jurisdiction?
- [ ] t_hist: how much higher than t, and who may request a replay? Resharing each retired epoch costs one resharing round per epoch, and one per retained epoch on every membership change; a multi-year history means thousands of retained keys. Batching them (one resharing protocol over many secrets) needs a design.
- [ ] What a replay may disclose beyond "roots match": per-account histories under legal process?
- [ ] Epoch length (proposed: a day) and grace window (proposed: about a minute; zero after an emergency).
- [ ] Archive: who stores the multi-year ciphertext log, and in how many copies?
- [ ] Do custodians verify Intel collateral themselves (a PCCS of their own), or accept what the TD staples?
- [ ] Replay authorization: t custodian signatures, governance in the registry, or both?
