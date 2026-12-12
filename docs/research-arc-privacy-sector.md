# Circle Arc Privacy Sector (APS): TEE-based private execution

*Research notes, October 22, 2026. Primary source: "Arc Privacy Sector: Keeping Blockchain State, Transactions, and Accounts Private and Quantum Safe" (Belenkiy, Garcia, Gorbunov, Gorenflo, Logelin, Ries, Rotaru, Sarvepalli, Sheth; Circle, June 8, 2026).*

## TL;DR

- Arc's privacy layer runs a **private EVM (pEVM) inside AWS Nitro Enclaves**, not Intel TDX. The paper says the design isn't tied to one TEE or one cloud.
- Public and private execution are **synchronous**: same block, same validator set, same Malachite (Tendermint-style BFT) consensus round. Each block header commits to both the public state root and an **encrypted private state root**.
- **Every consensus validator must run an enclave**, because validating a block means re-executing its private transactions.
- A single **master secret key (MSK)** is Shamir-shared across validator organizations at threshold 2t+1. Each org wraps its share with its own attestation-gated cloud KMS. Enclaved "seed nodes" reconstruct MSK and serve it to approved enclaves over attested TLS.
- **Hybrid post-quantum crypto** on the wire: HPKE with the X-Wing KEM for transactions, TLS 1.3 with X25519MLKEM768 between components.
- About **1,070 TPS** for private transfers vs. 2,800 TPS public, on a Nitro deployment.
- **Status:** public mainnet was scheduled for Sept 16, 2026, and launch coverage said privacy tools would ship with it. Arc's own docs still say privacy is on the roadmap and not yet available. Live status unconfirmed.

## Context

- Arc is Circle's EVM-compatible L1 for stablecoin finance: USDC as gas, deterministic sub-second finality, opt-in privacy.
- Public testnet launched Oct 28, 2025. Public mainnet was scheduled for Sept 16, 2026, with 11 external founding validators.
- Circle raised $222M in an ARC token presale (May 2026) at a reported $3B valuation, with a planned move to proof of stake.
- Arc grew out of Circle's acquisition of Interop Labs (the Axelar team). Sergey Gorbunov leads the privacy work.

## Product-level privacy model

- **Opt-in:** transactions are public by default; participants choose privacy per use.
- **Phase 1, confidential transfers:** amounts are encrypted, addresses stay visible so existing chain-analytics and compliance tooling still works.
- **View keys** grant controlled read access to auditors, regulators, and counterparties (Travel Rule, AML, KYC).
- **Modular backend:** TEEs first for performance and maturity. MPC, FHE, or ZK are positioned as future backends without application-layer changes.
- **Target use cases** from the paper: payroll, lending markets with private positions, confidential asset issuance, intraday repo.

## Architecture

### One chain, two execution environments

- The **public EVM** executes plaintext transactions under normal rules.
- The **private EVM** runs in an enclave on every enclaved node. It executes encrypted transactions against private state.
- Both produce state roots that go into the same block header, so the two ledgers advance in lockstep.

### Node types

| Role | What it is |
|---|---|
| Validator | Arc node + pEVM enclave + that organization's KMS |
| Full node | Arc node + pEVM enclave (no KMS) |
| Dealer | Single trusted enclave that generates MSK and its shares at bootstrap |
| Seed node | Enclave that reconstructs MSK from shares and serves it to approved enclaves |
| Non-enclaved, archive, and relay nodes | Supported for operational needs; see public state only |

The live validator set and the **KMS attestation policy** (approved dealer, seed, and validator enclave builds) are published in a public contract on Arc. Each organization verifies the policy and loads it into its own KMS.

### Private transaction lifecycle

1. The user builds a normal EVM transaction and signs it as EIP-712 typed data with their usual ECDSA key.
2. The user wraps it into a precompile payload, optionally with an ephemeral public key for receiving results.
3. The user encrypts the payload with HPKE under the APS global public key.
4. The ciphertext is submitted as calldata to the `executePrivateTx` precompile. Anyone can submit it and pay gas, not only the originating user.
5. The proposer, which must run an enclave, executes the block. Public transactions run normally. Each private call is dispatched to the proposer's pEVM, which decrypts it, verifies the EIP-712 signature to recover `msg.sender`, and executes it. The precompile returns a **fixed, predefined gas cost** regardless of actual execution.
6. The proposer puts the public root, the encrypted private root, and a validator-set hash (plus a validator-set diff when the set changes) into the header.
7. Every enclaved validator **re-executes** the private transactions and checks its own encrypted root against the header; a mismatch invalidates the block. Non-enclave nodes treat the private fields as opaque bytes.
8. After more than 2/3 of voting power signs, the in-enclave light client verifies chain continuity, the validator-set hash, the commit certificate, and the encrypted root, then atomically commits private state.
9. Results become queryable only after that commit.

### In-enclave light client

- Stateless. It receives the header and commit certificate from the untrusted host and reads persistent state from the pEVM.
- Processes blocks strictly in sequence and buffers any that arrive early.
- Only finalized state is ever queryable. This blocks a malicious host from feeding fabricated inputs to use the enclave as an oracle.

### Encrypted state root

- Encrypted with AES-256-GCM-SIV under a **per-block key** derived from MSK (HKDF-SHA256, with block height as salt), using a fresh random nonce per encryption.
- Other validators re-encrypt their own root under the proposer's nonce and compare the ciphertexts.
- Per-block keys mean unchanged private state produces no visible pattern across consecutive headers.

### Persistence

- Inside the enclave, state is plaintext. Encryption applies only when data crosses to the host.
- The host stores periodic snapshots and per-block write-ahead logs. Each artifact is encrypted under a fresh key derived from MSK with a random 16-byte salt.
- Each validator persists independently. Only the encrypted root is shared across the network.

## Key management

### Bootstrap

- The dealer enclave samples MSK and splits it into Shamir shares at **threshold TRecon = 2t+1**, matching the BFT safety threshold.
- For each organization, the dealer obtains a data key from that org's KMS through an attested unwrap, encrypts the org's share with it, and publishes the encrypted shares on-chain with a dealer attestation.

### Attested-unwrap pattern

1. The org configures its KMS with a root key and an attestation policy listing approved enclave builds.
2. The enclave generates a keypair and attests to its public key.
3. The KMS verifies the attestation and returns a data key encrypted to that public key.
4. The enclave decrypts the data key and uses it to seal or unseal the share.

The paper says this generic flow works with any major cloud's TEE-aware KMS (AWS, Azure, Google). It explicitly mirrors Zama's threshold KMS design.

### Seed nodes

- Seed enclaves read encrypted shares from Arc, unwrap at least 2t+1 of them through org KMSs, reconstruct MSK, and serve it over attested TLS to approved pEVM enclaves.
- New seed nodes need approval from a validator quorum, and each org's KMS independently decides which seeds may unwrap its share.
- Recovery after a seed crash re-runs the same flow.

### What MSK derives

| Key | Algorithm | Purpose |
|---|---|---|
| Network keypair (EPK/ESK) | X-Wing HPKE | Users encrypt transactions to APS |
| Persistence key | AES-256-GCM-SIV, one per emission | Encrypt snapshots and WALs |
| State-root key | AES-256-GCM-SIV, one per block | Encrypt the private root in the header |

### Rotation

- Scheduled, or triggered by suspected compromise. At block X the dealer creates a new MSK, re-shares it, and publishes the new encrypted shares.
- The new network public key is published ahead of the boundary. Transactions encrypted under the old key that miss the old epoch must be resubmitted.
- Cutover completes by block X+d. The old MSK is kept only to decrypt old persisted artifacts and is destroyed after the retention window.
- This gives forward security after cutover and backward security once the old key is destroyed.

## Sandbox and contract model

- **Deny by default:** no cross-contract storage access, calls, or introspection unless explicitly granted.
- **Runtime visibility enforcement:** Solidity visibility is recovered from bytecode markers and enforced on every call by a revm inspector hook.
- **Trust domains:** a contract's admin grants other contracts access per function selector (stored as bitmasks). Trust is one-directional and revocable.
- **Per-selector policies:** Open, Restricted, or Locked. New contracts start fully Restricted.
- **Introspection masking:** `BALANCE` and `EXTCODE*` return zero across trust boundaries. Logs are off unless emitted through a precompile. Revert reasons are not surfaced.
- **Constant gas:** observers see a fixed gas figure per call, set by the deployer at deploy time. Real gas is still metered internally, and the call reverts if it exceeds the allowance.
- **No read path into public state.** The pEVM is fully isolated from the public ledger.

### Public ↔ private bridge

- Value crosses only through the bridge precompile's `shield` and `unshield` functions, which create a Private ERC20 mirror of each public token.
- **Shield** is atomic in block N, since the public burn or lock is already visible.
- **Unshield** burns privately in block N and releases publicly in N+1, after N is final. This prevents a host from learning about other private transactions by reordering or replaying unshields.

### Query modes

| Mode | Caller identity | Output |
|---|---|---|
| `ethCall` | Anonymous (`address(0)`) | Plaintext |
| `ethCallEncrypted` | Anonymous | Encrypted both ways |
| `ethCallAuthorized` | EIP-712 verified | Encrypted |

Authorized queries are bound to chain ID, a block-height validity window, and the target contract. Transaction results are fetched with a signature from the original signing key, only after finalization.

## Cryptography

| Layer | Choice |
|---|---|
| Transaction encryption | HPKE (RFC 9180) Base mode: X-Wing KEM, HKDF-SHA256, AES-256-GCM |
| Inter-component transport | TLS 1.3 with X25519MLKEM768 |
| At-rest and state root | AES-256-GCM-SIV |
| Transaction signatures | Ethereum ECDSA; SLH-DSA-SHA2-128s verification exposed as a function; full PQ migration planned |
| Consensus signatures | Ed25519, moving to BLS; PQ migration deferred |
| Enclave attestation | AWS Nitro (classical, elliptic-curve only) |

Selection criteria: NIST-approved where possible, hybrid (classical plus post-quantum) for anything new, and EVM compatibility. Hybrid KEMs use X25519, which NIST has not standardized, so this is a deliberate exception.

**Why classical attestation is acceptable:** all key material travels inside a post-quantum outer channel, so a future quantum break of attestation signatures alone doesn't expose MSK or its shares.

## Threat model

### Assumed

- Fewer than N/3 Byzantine validators, who may collude.
- Enclaves are secure: secrets can't be extracted and code can't be tampered with.
- The host is untrusted. It may replay, forge, inject, or kill and restart the enclave.

### Explicitly out of scope

- Side channels: timing, traffic analysis, memory access patterns. ORAM is deferred to future work.
- Contract code privacy. Bytecode and deployments are public.
- Physical attacks on the cloud provider's hardware. The paper treats an attacker with physical access observing patterns in encrypted storage as a bounded operational risk.
- Application-level leakage, such as an AMM's slippage revealing pool depth. Called an open research problem.

### Assessment

- **Nitro vs. TDX:** Nitro avoids the Intel PCK-extraction class of attacks (TEE.fail, WireTap), because it doesn't rely on Intel's attestation keys. The trade is trusting AWS's hypervisor, supply chain, and operations, and being locked to one cloud vendor for now.
- **The weakest link is key custody**, not the enclave: compromising 2t+1 org KMSs, or their attestation policies, recovers MSK. That is the same failure class as the June 2026 Taiko enclave-key exposure.
- Validator diversity is real at the organizational level (independent KMSs and policy verification), but every validator runs the same hardware vendor.

## Performance

Setup: AWS Nitro, 32 vCPUs per validator, half for public execution and consensus, half for the enclave. 500 ms block time.

| Metric | Value |
|---|---|
| Private transfer throughput | ~1,070 TPS |
| Public throughput, same setup | ~2,800 TPS |
| Batch size per block | 535 private transfers |
| End-to-end batch latency (p99) | ~51 ms |

Batch latency breakdown:

| Stage | ms |
|---|---|
| HPKE/X-Wing decryption (parallel) | 20.26 |
| ECDSA verification (parallel) | 15.21 |
| Transport over vsock | 11.37 |
| EVM execution (sequential) | 4.19 |
| Other | < 1 |

Decryption and signature checks parallelize. In steady state the bottleneck is sequential EVM execution plus consensus propagation. The paper suggests a parallel runtime could replace the EVM later.

## Comparison to other TEE chains (per the paper)

| System | Approach | Composability with public state |
|---|---|---|
| Secret Network, Oasis Sapphire | Independent chains with their own consensus | Limited |
| TEN Protocol | Encrypted Ethereum L2 | Asynchronous bridging |
| Phala | Confidential compute cloud (dstack) | Separate layer |
| **Arc APS** | Private EVM on the same chain | **Synchronous, same block** |

## Relevance to the verified TEE order book

The overlap with our design is close:

- **Malachite consensus** with an enclave execution engine whose state root is committed in the block header.
- **In-enclave light-client verification** of commit certificates before state is released. Directly reusable thinking for gating order-book reads and fills.
- **Every validator re-executes in an enclave**, the same consequence we face if sequencer validators must verify matching.

Patterns worth borrowing:

1. **Seed nodes plus per-organization attested KMS** for distributing a shared enclave key without any single custodian.
2. **Finalization-gated reads** to prevent the host from using the enclave as an oracle (relevant to quote and depth leakage).
3. **Delayed release (the N+1 unshield)** to stop replay or reorder probing, which maps to settling fills out of the private book.
4. **Constant observable gas or cost**, which maps to constant-size and constant-timing responses for order operations.
5. **Randomized per-block encryption of the state root**, so unchanged book state isn't visible across blocks.

Points of divergence to weigh:

- Arc chose **Nitro**; we're on **GCP TDX**. TDX gives a portable, Intel-rooted attestation and a multi-cloud path, at the cost of TEE.fail-class exposure if we ever allow permissionless or self-hosted operators.
- Arc explicitly punts on **access-pattern side channels**. For an order book these matter more than for transfers (matching reveals price levels), so ORAM or oblivious matching may need to be in scope for us.
- Arc keeps transaction signatures as ECDSA. If we want post-quantum guarantees on order submission, HPKE with X-Wing for order encryption is a ready template.

## Sources

- [Arc Privacy Sector whitepaper (Circle, June 2026)](https://6778953.fs1.hubspotusercontent-na1.net/hubfs/6778953/PDFs/Whitepapers/Arc_Privacy_Sector%20(5).pdf)
- [Arc docs: Opt-in privacy](https://docs.arc.io/arc/concepts/opt-in-privacy)
- [ZK Podcast ep. 405: Sergey Gorbunov on TEEs and the Arc Privacy Sector](https://zeroknowledge.fm/podcast/405/)
- [Circle: Preparing blockchains for Q-Day](https://www.circle.com/blog/preparing-blockchains-for-q-day)
- [Decrypt: What is Arc](https://decrypt.co/340212/what-is-arc-the-stablecoin-blockchain-from-usdc-issuer-circle)
- [Coin360: Circle sets September 16 launch for Arc mainnet](https://coin360.com/news/circle-arc-mainnet-launch-revenue-miss)
- [Everstake: Arc's opt-in privacy](https://everstake.one/resources/blog/arcs-opt-in-privacy-selective-shielding-built-in-auditability)
