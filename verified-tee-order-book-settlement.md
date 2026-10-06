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
