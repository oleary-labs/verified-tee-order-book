# Risk Transparency and Loss Absorption for a Verified Perps Venue

Draft, Oct 15, 2026

## Why this matters

A verified order book can prove that matching and liquidation followed the rules. It cannot create the capital needed when a position loses more than its collateral. Every leveraged venue needs an answer to one question: when the gap exceeds collateral, whose money pays?

Today there are two answers:

- **Regulated futures:** an FCM guarantees its customers to the clearinghouse from its own capital, behind a default waterfall funded by clearing members. Losses land on capitalized professionals who chose that risk.
- **Crypto perps:** a liquidation engine, then a fee-funded insurance fund, then auto-deleveraging (ADL), which closes profitable opposing positions. Losses land on other users.

ADL is a disclosed, deterministic contract term, and it mostly hits profitable, leveraged, often sophisticated traders. But October 10, 2025 showed two problems disclosure doesn't solve:

1. **Externalities.** ADL closed market makers' hedge legs. Market makers with suddenly unhedged books withdrew, depth collapsed (up to 98% in some pairs), and liquidations cascaded. The cost fell on everyone trading in a market with no liquidity, not just on the people who accepted ADL's terms.
2. **Disaster myopia.** Traders knew ADL existed but priced it at roughly zero because it rarely fired. Disclosure works for risks people can estimate from experience; ADL lives in a tail whose frequency is nearly unobservable until it happens.

Regulated markets aren't immune to surprises (LME nickel trade cancellations in 2022, the Nasdaq Clearing default-fund loss in 2018). What clearinghouses do have is a discipline for making extreme scenarios concrete: mandatory stress testing and public disclosure of resources against those scenarios. This proposal is a stronger, real-time, verifiable version of that discipline.

## Goals

- Make the venue's stressed solvency a live, attested number rather than a quarterly, trust-me disclosure.
- Make each trader's ADL exposure visible and actionable to that trader.
- Tie risk controls to that number automatically, acting early rather than at the bottom.
- Keep the loss-absorbing layer as committed professional capital, with ADL as a true last resort.
- Do all of this without leaking individual positions.

## Loss-absorption design

Treat the default waterfall as a protocol to specify, not a role to eliminate:

1. The account's own collateral, via deterministic liquidation in the TD (partial liquidation first, to limit market impact).
2. The insurance fund, held in the settlement contract.
3. **Committed backstop capital**: professional liquidity providers lock collateral under published terms. They agree in advance to take liquidated positions at a set discount and accept assessments up to a cap, acting like clearing members.
4. ADL, as a genuine last resort, portfolio-aware where possible.

Margin should also scale with position size and market liquidity, since large or illiquid positions are the ones that can't exit at the mark.

**Stock perps have a built-in gap problem.** A 24/7 perp on an underlying that closes trades against an oracle with no live price from Friday close to Monday open, and halts can freeze the reference price mid-move. Margin must cover that gap, or rules must tighten when the underlying is closed or halted.

## Stress scenarios

A published, versioned scenario set. Each scenario specifies:

- **Price shocks** per market: instantaneous moves (for example BTC ±30%), with realistic cross-market correlation.
- **A liquidity assumption**: liquidation slippage under depth withdrawal (for example, 90% of book depth gone).
- **Gap scenarios for stock perps**: the weekend or halt jump, with no chance to liquidate in between.

The scenario set is governed like code. Changes are quorum-approved policy updates and can be folded into the TD's measured configuration, so the market always knows which assumptions stand behind the published numbers.

## Computation

Every N blocks, inside the TD's deterministic state transition:

1. Revalue every account under every scenario, including modeled liquidation slippage.
2. Any stressed loss beyond an account's collateral is a deficit.
3. Sum deficits per scenario. That sum is the venue's stressed shortfall for that scenario.
4. Coverage ratio = (insurance fund + committed backstop capital) ÷ worst-scenario shortfall.
5. Breaking shock = the smallest uniform shock at which coverage falls below 1.0 (a reverse stress test).

Everything runs in integer math over sequenced state, so every replica produces identical results. The output is included in the signed block commitment:

```rust
struct RiskCommitment {
    scenario_set_version: u32,
    coverage_ratio_bps: u64,     // 15_000 = 1.5x covered
    binding_scenario: u16,       // which scenario is worst
    breaking_shock_bps: u64,     // smallest uniform shock where coverage < 1.0
    insurance_fund: u128,
    committed_backstop: u128,
}
```

The breaking shock is likely the most useful single number. "Undercovered if BTC drops 23% instantly" is intuitive, and watching it shrink as leverage builds is the warning disaster myopia needs.

## The capital must be real

The ratio is meaningful only if the numerator is actually committed:

- **The insurance fund** is a balance in the settlement contract, verifiable on-chain.
- **Backstop capital** must be locked collateral under published absorption terms. A pledge or a promise doesn't count.

The TD learns both through ordinary sequenced deposit events, so the ratio is computed from the same verified inputs as matching.

## ADL queue position

For each market and side, the TD ranks accounts by ADL priority, typically a combination of unrealized profit and effective leverage.

- Each account sees only its own rank, privately over its session, as a percentile bucket ("top 10% of the short-side queue").
- Traders can act on it: cutting leverage moves them down the queue.
- The ranking is computed by attested code, so nobody is quietly exempted.
- Ranking should be portfolio-aware, so a position hedged on the same venue isn't treated as naked. Hedges held on other venues remain invisible; this is a known limitation.

## Automatic controls

The ratio should drive policy, not just inform it. Illustrative thresholds:

| Coverage | Response |
| --- | --- |
| > 1.5× | Normal |
| 1.2 to 1.5× | Margin add-ons for new leverage; lower maximum leverage on the most concentrated markets |
| 1.0 to 1.2× | Reduce-only mode for the accounts contributing most to stressed shortfall |
| < 1.0× | Call committed backstop capital; widen margins venue-wide |

**Procyclicality** is the main design risk: raising margin during a crash deepens it. The response is to act early, as the ratio drifts down during calm periods. A live ratio makes that possible; quarterly disclosures cannot.

## Privacy

Detailed public risk data can leak positions. Publishing "the largest account's stressed deficit is $40M" signals that a whale is exposed and invites liquidation hunting.

- **Public:** coverage ratio, breaking shock, binding scenario, insurance fund and backstop totals, all coarse-grained, possibly with a short delay.
- **Private, to the account owner only:** per-account stressed deficit and ADL queue position.
- **Auditors and regulators:** full replay of the encrypted log with an authorized key epoch.

## How this compares to current practice

Clearinghouses publish standardized quantitative risk disclosures, including stress coverage, but quarterly, lagged, and on trust. This proposal is real-time, cryptographically attested, and independently replayable. It is also a concrete "functional equivalence" argument for regulators weighing intermediary-free and direct-clearing models: rather than claiming the FCM's roles are unnecessary, it makes each role's function auditable and minimal.

## Caveats

- **Model risk.** The number is only as good as the scenarios, and October 10 exceeded what most venues considered plausible. Publishing the scenarios lets anyone challenge them, and auditors can recompute the ratio under their own assumptions by replay.
- **Cross-venue risk is out of scope.** The venue sees only its own positions.
- **Backstop providers need a business case.** Committed capital earns a return through discounted liquidation fills and fees; the terms must make that worth providing.
- **Regulatory fit is unresolved.** This strengthens a disclosure-based or functional-equivalence argument; it does not by itself satisfy current FCM and clearing requirements for leveraged US retail products.

## Open questions

- [ ] Initial scenario set and correlation assumptions, including stock-perp gap scenarios.
- [ ] Backstop provider terms: discount, assessment cap, lock-up, eligibility.
- [ ] ADL ranking formula and how much portfolio netting to allow.
- [ ] Public disclosure granularity and delay.
- [ ] Control thresholds, and how far ahead of stress they should act to avoid procyclicality.
- [ ] Computation cadence: every block, or every N blocks, given the cost of revaluing all accounts.

## Sources

- [FTI Consulting: The Crypto Crash of October 2025](https://fticonsulting.com/insights/articles/crypto-crash-october-2025-leverage-met-liquidity)
- [LongPort: Hyperliquid liquidations and ADL controversy](https://longportapp.cn/news/260758053)
- [Crypto Leverage is Built Different (Galaxy Research-derived)](https://das-crypto-newsletter.beehiiv.com/p/crypto-leverage-is-built-different)
- [Cahill: True Perpetuals Come Onshore](https://static.cahill.com/docs/CahillNXT%20Alert%20-%20True%20Perpetuals%20Come%20Onshore%206.2.26.pdf)
- [Orrick: CFTC request for comment on retail direct clearing](https://infobytes.orrick.com/2026-01-09/cftc-seeks-public-input-on-risks-of-direct-clearing-for-retail-derivatives-clearing-organizations/)
