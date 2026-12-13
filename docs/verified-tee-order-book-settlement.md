# Verified TEE Order Book — Settlement on Ethereum

Oct 5, 2026 · Paul O'Leary · **Proposal**

How collateral that originates on Ethereum (or an EVM L2) enters the order book, how it leaves, and what protects it in between. Companion to the [trust doc](verified-tee-order-book-trust.md) and the [custody proposal](verified-tee-order-book-custody.md).

## What exists

- **`Deposit`** (a system transaction): account, asset, amount, and a unique `deposit_id`, co-signed by an attestor quorum. The TD verifies the signatures, rejects a reused `deposit_id`, credits the balance and records a deposit leaf in the state tree.
- **`Withdraw`** (an account operation): an asset, an amount, and a 32-byte destination. It debits the free balance and emits a `Withdrawn` record into the block's `outcomes_root`.
- **Signed commitments** for every block (state root, outcomes root), signed by attested TD output keys.

Missing so far: the vault contract, attestors, checkpoints, and an escape hatch.

## Overview

```mermaid
flowchart LR
  U[User] -->|deposit| V[Vault contract<br/>Ethereum]
  V -->|event, after finality| A[Attestors]
  A -->|signed Deposit| N[Notaries]
  N --> T[TD replicas]
  U -->|signed, encrypted Withdraw| N
  T -->|checkpoint, k of n signatures| V
  U -->|claim with a Merkle proof| V
```

## Flows

**Deposit.**

1. The user deposits ETH or an ERC-20 into the vault, naming an account. The vault emits an event with a sequential `deposit_id`.
2. Attestors wait for Ethereum finality (about 13 minutes on L1), then co-sign a `Deposit`. The custody set can play this role, so there's no new party.
3. The `Deposit` goes through the notaries like any input, and every TD credits it identically.

An Ethereum light client inside the TD (sync committee plus receipt proofs) would remove the attestors, at the cost of a much larger TCB. That's a later option.

**Withdrawal.**

1. The user submits a signed, encrypted `Withdraw` naming an Ethereum destination. The TD debits the account.
2. At the next checkpoint, the withdrawal appears in that checkpoint's **withdrawals root**: an ordered Merkle tree of `(withdrawal_id, token, amount, destination)` over every withdrawal since the previous checkpoint. The account ID doesn't appear.
3. Once the checkpoint is accepted, anyone can claim the withdrawal on Ethereum with its Merkle path. The vault pays the destination and marks the `withdrawal_id` spent.

**Checkpoint.** Every N blocks (proposed: every minute, tunable to gas costs), the TDs sign:

`(chain, height, state_root, withdrawals_root, deposits_through, prev_checkpoint)`, and, if the exit-table idea below is adopted, `exit_root` and per-token `exit_totals`

`deposits_through` is the highest `deposit_id` credited, so the vault can tell which deposits the system has acknowledged.

## Verifying a checkpoint

A checkpoint is the only thing that moves funds out of the vault, so whoever can forge one can drain it.

**First version: k of n TD signatures.**

- The vault accepts a checkpoint only if k distinct registered TDs signed it. Honest replicas are deterministic and sign byte-identical checkpoints, so requiring k costs only liveness (k must be up).
- A threshold rather than one signature defends against a single broken TD: a forged quote (TEE.fail), a key extracted from one host by physical or side-channel attack, or a TDX flaw on one platform. Signers should span zones, and later clouds or TEE vendors.
- **Registration:** each TD's checkpoint key is registered on-chain by a custody-set signature over `(key, measurement, expiry)`. Keys expire, and a TD re-registers at boot.
- **Curves:** Ed25519 costs a lot on the EVM, so TDs get a secp256k1 key for checkpoints, and the custody key used on-chain is secp256k1 FROST. Both verify cheaply with `ecrecover`.

**Limits** (the vault enforces them whatever is signed):

- a per-checkpoint and per-day cap on total withdrawals per token;
- a delay on withdrawals above a size threshold;
- an emergency pause, by a custody quorum, that stops withdrawal claims but can never block exit mode (see the escape hatch).

## Toward a formal proof

A Merkle path proves a withdrawal is *in* a signed root; that the root is *correct* rests on TDX. Stronger options, in order:

1. **On-chain quote verification.** The vault verifies TD quotes directly with Intel's DCAP root (for example, Automata's on-chain verifier), instead of trusting a custody-signed registration. That's still TEE trust, minus one party, and it costs more gas per registration.
2. **Optimistic, with ZK on dispute.** A checkpoint finalizes after a challenge window. A challenger, which must be an attested replay TD or a custodian since only they can see state, disputes one block, and the dispute is settled by a zkVM proof of that one block's `apply`, with the epoch key as a private witness. Formal guarantees, at a cost paid only on dispute.
3. **Validity proofs.** Every checkpoint carries a zkVM proof that `apply`, run from the previous checkpoint over the finalized (encrypted) inputs, produces the new roots. That's the fully formal answer. It is deferred: zkVMs run about 1,000–10,000× slower than native, and `apply` runs about 0.4M inputs/s natively. The design keeps the path open: integer-only deterministic `apply`, a replayable log, and SHA-256 as the protocol hash.

## Escape hatch

If the system halts or censors, users must still be able to get their funds out.

- **Forced withdrawal.** A user can request a withdrawal on Ethereum. The request is a system input the notaries must include within k blocks (forced inclusion). If no checkpoint honours it within a deadline, the vault enters exit mode.
- **Exit mode.** If that deadline passes, or no checkpoint arrives for X days, the vault freezes checkpoints. Users then withdraw their exit equity from the last **finalized** checkpoint (below) by proving it on-chain.

The first draft had users prove their raw balance leaves, with proofs they had to fetch from a TD while the system was still running. That has three problems:

- **It needs a TD.** The state is encrypted and the blinding key lives in TDs, so a user who never fetched their proof, or lost it, can't exit once the TDs are gone.
- **It trusts the latest TD-signed root completely.** Broken TDs could sign balances that drain the vault.
- **Raw balances are wrong for perps,** where an account's value moves with positions, funding and liquidations.

The ideas below address each. They're for planning, not yet decided.

### Exit mode in detail

Exit mode is the vault's last resort: a one-way switch that lets every user get their funds out using only Ethereum and public data, with no running TDs, notaries or operators.

**Triggers.** Anyone may call `triggerExit()` once either condition holds; no operator can prevent it:

- **Liveness failure:** no checkpoint has been accepted for X days (say 7).
- **Censorship:** a forced-withdrawal request made on Ethereum wasn't honoured by any checkpoint within its deadline. Forced requests make censorship provable on-chain.

The switch is one-way. A system that recovers can't turn it off, or a hostile operator could race users to a fresh checkpoint.

**What freezes.**

- The vault accepts no more checkpoints and no more deposits.
- **The anchor** is the latest *finalized* checkpoint: accepted and past its challenge window with no dispute. A more recent checkpoint still inside its window is ignored, so a bad root signed just before the halt can't be used.
- The market is frozen at the anchor:
  - open orders are void;
  - positions are treated as settled at its mark price;
  - funding stops accruing;
  - withdrawals already in its withdrawals root stay claimable as normal.

**What a user does.**

1. Fetch their exit record for the anchor from the data-availability layer, and decrypt it with their account key. The record holds their exit amounts per token, their exit address, and a Merkle path to the anchor's `exit_root`.
2. Call `exit(record, path)`. Anyone can submit it (the user's wallet, or a relayer), because the payout goes to the exit address in the record, not to the caller.
3. The vault:
   - checks the path against the anchor's `exit_root`;
   - checks that this account hasn't exited already;
   - pays each token to the exit address, scaled by the solvency ratio for that token.

**Solvency.** The anchor's per-token totals were checked against the vault's holdings when it was accepted, so normally everyone is paid in full. If claims ever exceed holdings (a bug, or a token that misbehaves), each exit pays `amount × min(1, holdings / total claims)` for that token. Everyone takes the same haircut, and nobody gains by exiting first.

**Edge cases.**

- **Deposits after the anchor** aren't in its exit table. The anchor's `deposits_through` says which deposits the system had acknowledged. Later deposits are refunded from the vault's own record of them, to the address that sent them.
- **Withdrawals after the anchor** that were debited inside the system but not yet in a finalized checkpoint are effectively undone: the anchor's exit record still includes those funds.
- **No exit address:** an account without one can't exit, so setting one must be part of opening an account.
- **Lost keys:** the exit record is encrypted to the account key, so losing that key loses the exit, as with any self-custody. Users could opt to have records also encrypted to a recovery key.
- **Dust:** tiny balances can cost more gas to exit than they're worth. Relayers can batch exits.

**What exit mode doesn't protect against.** It pays what the anchor says. If TDs signed a wrong exit table and nobody challenged it within the window, users exit with the wrong amounts. The solvency invariant caps the total; only validity proofs remove this last piece of trust in TDs.

### Ideas: an exit table published for users

- **Exit table.** Each checkpoint commits an *exit table*: for every account, what it would receive per token if the system stopped at that checkpoint (see Perps below), with the table's root in the checkpoint. The vault verifies exits against this root rather than against the state tree, so it never has to understand the state's encoding or blinding.
- **Encrypted proofs on a DA layer.** With each checkpoint, TDs publish every account's exit-table entry and Merkle path, **encrypted to that account's key**, to a data-availability layer (Ethereum blobs, or the archive). Exiting then needs only the user's own key and public data: no running TD, and nothing fetched beforehand. Cost: one small record per active account per checkpoint. A record could be published only when an account's entry changes, with a pointer to its latest.
- **An exit address.** Each account's Ethereum exit address is fixed in its account record (at registration or first deposit) and included in its exit entry, since verifying the account's Ed25519 key on the EVM is expensive.

### Ideas: trusting TD-signed roots less

Some trust in TDs is unavoidable without validity proofs: the state is private and computed in TEEs, so every per-account amount comes from that computation. Ways to narrow it:

- **Exit only against finalized checkpoints.** A checkpoint becomes exit-eligible only after a challenge window passes without a dispute. A bad recent root can't be exited against before someone has had the chance to challenge it.
- **A solvency invariant.** Each checkpoint carries the exit table's total per token. The vault rejects any checkpoint whose totals exceed its holdings, and in exit mode it pays pro rata if claims ever exceed funds. Broken TDs could still misallocate between accounts, but not mint claims beyond the vault.
- **Validity proofs make exit TEE-free.** A root proven correct (see Toward a formal proof) needs no trust in TDs. This is the strongest reason to move toward them.
- **Rejected: an exit based on public flows only** (deposits minus withdrawals per account). It's TEE-free, but it ignores trading P&L, so losing accounts would exit at their deposit at the expense of winners.

## Ideas: perps and moving balances

With perps an account holds collateral and positions. Its value moves with mark price, funding and liquidations, so a static balance is the wrong quantity to settle or exit against.

- **In normal operation nothing leaves the state machine.** Liquidations, funding and realized P&L are transfers between accounts inside `apply`. Collateral leaves the vault only through withdrawals, and the TD allows an account to withdraw only free collateral above its initial margin, after funding.
- **Exit equity per account:** collateral, plus unrealized P&L at the checkpoint's mark price (an oracle price already in state), minus accrued funding and fees. This is what the exit table holds, computed deterministically by every replica.
- **Losses beyond collateral.** Accounts with negative equity at that mark are covered by the insurance fund, then by socialized loss (pro-rata haircuts on profitable accounts), within the same deterministic computation. So the exit table's total never exceeds what the vault holds, which is the solvency invariant above.
- **Exit mode freezes the market at that checkpoint.** Open orders are void, positions settle at its mark, and no further funding accrues. The mark price used is the one committed in that checkpoint's state.
- **To decide:**
  - how often the exit table is computed: every checkpoint, or less often for spot-only accounts;
  - which mark price is used (oracle, or oracle and book combined);
  - the order of the insurance fund versus auto-deleveraging;
  - whether forced withdrawals may close positions or only take free collateral.

### Cross-collateral debt and per-token solvency

Found while building perps P1 (Dec 2026). With multi-asset collateral, an account can owe the settlement asset while holding only other tokens. The vault pays out per token, so the system can owe more of one token than the vault holds, even though no value is missing overall.

**How it happens.** In P1, perps P&L settles in USDC. A loss beyond an account's free USDC becomes *cash debt*, backed by the account's other collateral (see the perps plan, P1).

| | A | B | Vault holds |
|---|---|---|---|
| Deposits | BTC worth 9,000 | 10,000 USDC | 10,000 USDC, the BTC |
| A's short loses 5,000 to B | owes 5,000 USDC; still holds the BTC | 15,000 USDC | unchanged |
| B withdraws 15,000 USDC | | | owes 15,000 USDC, holds 10,000 |

Nothing is missing: A's BTC in the vault covers A's debt. But it's the wrong token. Until something sells A's BTC for USDC inside the system, B's USDC claim exceeds the vault's USDC by A's debt. Net USDC deposits minus withdrawals goes negative, and the `audit` invariant inside `apply` now allows exactly that.

**Why it matters.**

- **The vault solvency check doesn't catch it.** Its `liabilities ≤ received − paid_out` per token ([loss of funds, control 1](verified-tee-order-book-loss-of-funds.md#1-solvency-checks-at-the-vault)) holds if debt counts as negative liability, because debt nets against B's claim. Counting only positive claims, it refuses the checkpoint instead.
- **Withdrawal order decides who's short.** In normal operation the last USDC withdrawers wait. In exit mode they share a pro-rata haircut on USDC, while A exits with BTC it owes against.
- **The debt can persist.** A stays above maintenance margin (equity 4,000 here), so nothing in P1, or in liquidation as P3 plans it, forces A's BTC to be sold.

**Options.**

1. **Cap each token's net outflow.** The state tracks, per token, deposits minus withdrawals: what the vault holds. A withdrawal that would take it below zero is rejected until debt is repaid. This is simple and deterministic, and it makes the vault check meaningful with positive claims only. But winners can be blocked, and a token running short invites a rush to withdraw first.
2. **Convert debt automatically.** Once an account's debt passes a threshold, as an amount or as a share of its collateral, or after some time, `apply` sells its collateral on the spot book to repay the debt, in deterministic order. Binance's multi-assets mode does something similar ("auto-exchange" of negative balances). This needs spot liquidity in each collateral asset, and the sale's price impact falls on the debtor.
3. **Settle debt in kind at exit.** The exit table nets each debtor's debt against its collateral at the checkpoint's marks, and pays creditors any USDC shortfall in the debtors' collateral tokens, pro rata. Value is preserved in exit mode, but winners receive tokens they didn't hold.
4. **Accept the gap.** Rely on the exit-mode haircut. That's simplest, but it makes USDC creditors bear a cross-token timing risk they can't see.

**Recommendation.**

- **Adopt (1) as a hard invariant now:** no token's net outflow ever exceeds its deposits. This is the per-token form of the vault's solvency check, enforced inside `apply` as well as at the vault, with the vault checking positive claims only. **Built in `apply` (Dec 2026):** a withdrawal that would take a token's deposits-less-withdrawals below zero is rejected with `VAULT`. The amount isn't a new leaf: it equals the token's balances, plus cash less entry cost for the settlement asset, so restore recomputes it.
- **Add (2) in P3**, so the cap rarely binds. Size its threshold so that conversion normally clears debt before winners' withdrawals reach the cap. **Built in P3 (Dec 2026), for bankrupt accounts only:** once one is flat and still in debt, its non-settlement collateral passes to the insurance fund at the haircut index price, and the fund takes on that much of the debt. That moves the debt rather than converting it: the fund holds the collateral and owes the settlement asset until the collateral is sold, which isn't built. Paying for the collateral from the fund's free balance instead would drain it, and the fund would stop covering deficits; P3's model run showed exactly that. Conversion past a threshold for healthy accounts, and of the fund's collateral, stays open.
- **Use (3) for exit mode only**, since no market is running there to convert debt.

## Privacy

Everything that touches Ethereum is public: deposit and withdrawal amounts, tokens and addresses. A deposit names an account, so it links that account to an Ethereum address. Trading stays private; the edges don't. Mitigations to consider: deposits to one-time commitments instead of account IDs, and batching withdrawals per checkpoint, which the withdrawals root already does.

## Changes to the system

- **State:** a withdrawal ID per withdrawal; the withdrawals root per checkpoint; `deposits_through`; an exit address per account; forced-withdrawal inputs; the exit table, its root and per-token totals (ideas above).
- **TDs:** a secp256k1 checkpoint key, bound in the boot quote's report data; checkpoint signing; publishing encrypted exit proofs to the DA layer (ideas above).
- **Mapping** each `AssetId` to a token address and decimals, so on-chain amounts convert exactly to lots.
- **Vault contract:** deposits, checkpoint verification, claims, limits, forced withdrawals, exit mode.

## Open questions

- [ ] Which chain first: L1 (collateral safety, slow deposits, costly checkpoints) or an L2 (cheaper and faster, with the L2's own trust added)?
- [ ] k and n for checkpoint signatures, and the signer-diversity rule (zones, clouds, vendors).
- [ ] Checkpoint cadence against gas cost, and withdrawal limits.
- [ ] Exit-mode deadline (X days), and how forced withdrawals interact with open orders and positions.
- [ ] The DA layer for encrypted exit proofs (Ethereum blobs, an L2, the archive), and how long records must stay available.
- [ ] The challenge window that makes a checkpoint exit-eligible, and who may challenge.
- [ ] Attestors: the custody set, or a separate deposit-attestor set?
- [ ] When to adopt optimistic checkpoints, and who may challenge.
- [ ] Cross-collateral debt: whether to adopt the per-token outflow cap and automatic debt conversion, and the conversion threshold (see Cross-collateral debt and per-token solvency).
