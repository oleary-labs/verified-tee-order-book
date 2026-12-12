# Verified TEE Order Book — Loss of Funds

Threat model and controls, Oct 17, 2026. Status: proposal; the vault, attestors, checkpoints and escape hatch are not built. Read with [Settlement on Ethereum](verified-tee-order-book-settlement.md), [Trust assumptions](verified-tee-order-book-trust.md) and [Perps risk transparency](perps-risk-transparency-and-loss-absorption.md).

## Summary

Privacy has no backstop, and that is acceptable. Loss of funds is the risk that matters most, and the design has spent the least time on it.

The central point: **k-of-n checkpoint signatures protect against a broken TD, not against broken code.** Replicas are deterministic, so a bug in `apply` (fees, funding, liquidation, withdrawal accounting, an overflow path) produces the same wrong state root on every replica, and all k sign it. Attestation proves the approved code ran. It does not prove the code is right.

So the vault on Ethereum has to be the last line of defense, with checks that hold whatever the TDs sign. In priority order:

1. **Solvency checks at the vault:** a checkpoint can't claim more liabilities than the vault holds, and can't credit deposits the vault never received.
2. **Timelocked governance:** no image approval, key registration or vault upgrade takes effect before users have had time to exit.
3. **Separate withdrawal authority from trading authority** for each account.
4. **An exit path that needs no TD and no custodians.**
5. **Oracle hardening** before perps launch.

With these in place, what remains is mostly the correctness of the vault contract and of per-account accounting, which audits, invariants and, later, ZK proofs on dispute address.

## Where value sits and what moves it

- **Funds are held by one vault contract on Ethereum.** Nothing off-chain holds user assets.
- **Three things move funds out of the vault:**
  1. A **withdrawal claim**, with a Merkle path into an accepted checkpoint's withdrawals root.
  2. An **exit claim** in exit mode, against the last finalized checkpoint.
  3. A **vault upgrade**, if the vault is upgradeable.
- **Three things decide what a checkpoint says:** the deposits credited (from attestor-signed `Deposit` inputs), the trades and liquidations `apply` computes (from orders and oracle prices), and the withdrawals accounts request.

Anyone who can forge or corrupt any of these can take funds. Each threat below attacks one of them.

## Threats

| # | Threat | Who | Today | Gap |
| --- | --- | --- | --- | --- |
| 1 | Accounting bug in `apply`, identical on every replica | Our own code | Invariant, property and differential tests; rounding favors the protocol | Nothing at the vault catches it. k-of-n doesn't help |
| 2 | Fake deposits credit unbacked balances | Attestor quorum (proposed: the custody set) | Attestors sign after Ethereum finality | t colluding custodians could mint and withdraw others' funds |
| 3 | Forged checkpoint signers | Custody quorum registering keys; a forged quote | Custody-signed registration; host provenance | t custodians could register keys for fake TDs |
| 4 | Malicious or mistaken upgrade | Governance (today: the admin) | Image approval by `approve.yml`, then registry policy | An approved backdoored image signs checkpoints legitimately |
| 5 | Oracle manipulation or compromise | Oracle operators; market manipulators | Oracle updates signed by pinned keys | A bad price marks and liquidates accounts, and the gains are withdrawable |
| 6 | Bad debt from liquidation gaps | Market conditions | Waterfall designed (risk doc) | Insurance fund and backstop capital not built |
| 7 | Account key compromise | Phishing, malware, leaked keys | One account key signs orders and withdrawals | A stolen key drains the account immediately |
| 8 | Vault contract bug | Our own code | Not built | Standard smart-contract risk; an upgrade key is effectively a drain key |
| 9 | Funds stuck after a total failure | Custodians lost, TDs gone | Exit mode designed | The first exit design needs a running TD to produce proofs |
| 10 | Single compromised TD | Physical or side-channel attack on one host | k-of-n signatures; divergence halts | Covered, provided k signers span hosts and zones |

## Controls

### 1. Solvency checks at the vault

The vault already knows two numbers per token: what it has received in deposits and what it has paid out in claims. Make every checkpoint commit to the system's own totals, and refuse it if they don't reconcile.

The checkpoint adds, per token:

- `deposits_through` (already designed) and `deposits_total`: the highest deposit ID credited and the sum of everything credited through it.
- `liabilities`: everything the system owes users: free and locked balances, unclaimed withdrawals, the insurance fund, and, for perps, collateral net of realized and unrealized PnL.

The vault refuses a checkpoint unless:

1. `deposits_total` equals the vault's own sum of deposits through `deposits_through`. This catches fake deposits (threat 2) and mis-credited ones.
2. `liabilities + paid_out ≤ received`, per token. This catches any bug that creates value (threat 1) and any forged checkpoint that inflates balances (threat 3).
3. The checkpoint's new withdrawals don't exceed `liabilities` and fall within the rate limits below.

These are a handful of storage reads and comparisons per token, cheap on the EVM.

**What it doesn't catch: redistribution.** A bug or forged checkpoint that moves value *between* accounts without creating any passes every total. For example, a liquidation bug that credits one account with another's collateral. Defenses against redistribution are per-account correctness: invariants inside `apply`, audits, replicas against a single bad TD, and eventually a ZK proof of a disputed block (settlement doc, "Toward a formal proof").

**Perps note.** In perps, PnL across all accounts sums to zero before fees and funding, so total equity reconciles to collateral deposited, minus withdrawals, plus or minus fees, funding and insurance flows. The checkpoint must commit bad debt and the insurance fund explicitly, so the vault-side check stays meaningful when accounts go negative.

**Cross-collateral debt (Dec 2026).** With multi-asset collateral, an account can owe the settlement asset while holding only other tokens. Its debt then nets against other accounts' claims in that token's `liabilities`. So check 2 passes even when the positive claims on a token exceed what the vault holds of it, and whoever withdraws last comes up short. The value isn't missing; it's in another token. Check 2 should therefore count positive claims only, with `apply` enforcing the same per-token limit on withdrawals. The analysis and options are in [Settlement: cross-collateral debt and per-token solvency](verified-tee-order-book-settlement.md#cross-collateral-debt-and-per-token-solvency).

### 2. Rate limits and delays

Already in the settlement design; restated because they bound every remaining threat:

- per-checkpoint and per-day caps on total withdrawals per token;
- a delay on large withdrawals, during which a pause can stop them;
- an emergency pause by a custody quorum that stops claims but never blocks exit mode.

Set the caps from expected flows, so a successful attack costs at most a day's cap, and the delay window is long enough for monitoring to react.

### 3. Timelocked governance

Every privileged action that can change what checkpoints say, or what the vault accepts, is a way to drain the vault. Each needs a delay longer than the time users need to exit:

| Action | Effect if malicious | Proposed rule |
| --- | --- | --- |
| Approve an image or RTMR0 value | Backdoored code signs checkpoints | Takes effect after the exit window |
| Grant a TCB exception | Accepts vulnerable platforms | Time-limited, after the exit window |
| Change the custody or attestor set | New quorum can mint deposits or register keys | After the exit window |
| Register a TD checkpoint key | Fake signer | On-chain quote verification instead (below) |
| Upgrade the vault | Arbitrary | Immutable core, or after the exit window |
| Pause | Freezes claims | Immediate, but cannot block exit mode; expires |
| Revoke an image, key or member | Only reduces trust | Immediate |

Rollup security frameworks such as L2BEAT's stages are built around the same idea: users must be able to leave before an unwanted upgrade lands. Reviewers will ask how ours compares. The exit window's length is an open question; it has to exceed the forced-withdrawal deadline plus the claim time.

### 4. On-chain registration of checkpoint signers

Replace custody-signed registration of TD checkpoint keys with on-chain quote verification (settlement doc, option 1): the vault, or a registry it trusts, verifies each TD's quote against Intel's root and the approved measurements, and registers the key bound in its report data. ethrex does exactly this with Automata's contracts. Custodians then drop out of the path that authorizes signers (threat 3). Host provenance needs an on-chain equivalent too; until then, keep custody co-signing as a second requirement rather than the only one.

### 5. Deposit attestation

- Attestors sign only after Ethereum finality.
- The vault-side reconciliation in control 1 makes a fake or duplicated deposit fail at the next checkpoint, whoever signed it.
- Longer term, an Ethereum light client in the TD removes attestors entirely, at the cost of a larger trusted base (settlement doc).

### 6. Account key roles

Today one account key signs both orders and withdrawals. Split authority:

- **Account key:** cold. Registers trading keys, sets withdrawal destinations, rotates keys.
- **Trading keys and channels:** can place and cancel orders only. They cannot withdraw or change destinations.
- **Withdrawal destinations:** an allowlist per account. Adding a destination takes effect after a delay (proposed: 24 hours), during which the owner is notified through the session and can cancel.

This addresses the most common way users lose funds at real venues (threat 7). It is the scoped-key pattern: a key bound to one kind of message, like Signet's scoped sub-keys.

### 7. Oracles

Before perps launch:

- multiple independent sources per market, aggregated by median inside `apply`;
- staleness bounds: a price older than N blocks can't drive liquidations;
- per-update and per-window price bands: a move outside the band triggers reduce-only mode for that market instead of liquidations at the new price;
- session rules for stock perps when the underlying is closed or halted (see the risk doc);
- oracle keys under the same governance and timelock rules as other policy.

### 8. Exit without a TD

Exit mode must work with only Ethereum and published data. If custodians are lost and every TD is gone, users still need a way out. The settlement doc's direction ("an exit table published for users") is right. Requirements:

- Each finalized checkpoint commits an exit root over per-account exit equity (for perps, marked at a price the checkpoint fixes).
- The data needed to build exit proofs is published somewhere durable, not held only in TDs. This trades some privacy for safety: account-level equity becomes visible to whoever holds the exit data. Options include encrypting each leaf to its owner, so only the owner can prove it.
- Exit claims verify against Ethereum state alone.

### 9. The vault contract

- Keep it minimal: deposits, checkpoint verification, claims, exit mode, pause.
- Make the core immutable, or upgradeable only under the timelock above.
- External audit, invariant testing (for example, Foundry invariants on the solvency checks), and formal verification of the solvency and exit logic if budget allows.
- A bug bounty sized to the funds at risk.

## What remains

With all of the above:

- **Redistribution bugs** in `apply` that conserve totals. Mitigated by testing, audits and replicas; closed formally only by ZK proofs.
- **A bug in the vault contract itself.** Mitigated by minimality, audits and formal methods.
- **Governance capture** that waits out the timelock while users don't notice. Mitigated by monitoring, notification and a long enough window.
- **Oracle manipulation within the bands.** Bounded by bands, caps and the insurance waterfall.

## Action items

Ordered by value and dependency:

- [ ] Specify checkpoint totals (`deposits_total`, per-token `liabilities`) and the vault's solvency checks; add matching invariants inside `apply`. Count positive claims only, and cap each token's net outflow at its deposits inside `apply` (cross-collateral debt; see control 1).
- [ ] Define the privileged-action table and the exit window; build the timelock into the registry and vault from the start.
- [ ] Split account key roles: trading keys and channels can't withdraw; destination allowlists with a delay.
- [ ] Specify exit mode so it needs no TD: the exit root, where exit data lives, and how leaves stay private.
- [ ] On-chain quote verification for checkpoint signers, keeping custody co-signing until on-chain provenance exists.
- [ ] Oracle design for perps: sources, median, staleness, bands, reduce-only triggers.
- [ ] Vault contract: minimal scope, invariant tests on the solvency checks, audit and bounty before mainnet.

## Open questions

- [ ] Exit window length, and how it relates to the forced-withdrawal deadline.
- [ ] Withdrawal caps and the large-withdrawal delay, from expected flows.
- [ ] Whether the vault core should be immutable.
- [ ] How exit data is published and kept private per account.
- [ ] How host provenance is checked on-chain, if at all, once registration moves on-chain.
