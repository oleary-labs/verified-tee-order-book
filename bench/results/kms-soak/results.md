# KMS simulation soak

Oct 14, 2026. Recorded with the commit that adds this file. Design: [docs/research-kms-node-design.md](../../../docs/research-kms-node-design.md).

**Machine:** Apple M4 (Mac16,10), 10 threads, Rust 1.97.1, release profile.

## What it runs

`cargo run --release -p kms-node --example soak -- 0 1000` runs one random scenario per seed through the `kms-node` simulation (`kms_node::soak`). A failing seed reproduces exactly; `-- log SEED` prints its log.

**Each scenario:**

- n of 4, 5, 7, 10, 13 or 16, and 8–17 epochs;
- up to f faulty members, each silent, dealing bad shares (revealed or not), withholding, equivocating, falsely complaining, or signing links to a wrong hash;
- up to four crashes of honest members: most restart and re-key (some on an upgraded image), and a few come back with a bad ticket, a ticket for the wrong rotation, or an unapproved image, and stay out;
- sometimes an emergency epoch;
- random network delays up to 150 ms;
- several TD release rounds, plus one with a ticket from an unlisted operator.

**Each run is checked for:**

- **Safety:** honest custodians agree on every epoch's announcement, and holders' shares reconstruct the announced key (one share alone doesn't).
- **The chain:** every link verifies from the genesis pin, and every custodian's head is on it.
- **Liveness:** epoch e must get a key whenever the faulty members plus the honest ones unavailable during its DKG window number at most f. An honest member is unavailable from its crash until its re-key has had time to land, or for good if refused.
- **Releases:**
  - a TD with a listed operator's ticket gets the current epoch's key whenever at least t holders still hold their shares;
  - a TD with an unlisted ticket gets nothing.

## Result

| | |
| --- | --- |
| Seeds | 1,000, in 27 minutes |
| Epochs simulated | 12,459 |
| Epochs within the fault budget | 11,582, all with a key (12,148 got one in all) |
| TD releases required | 4,115, all succeeded |
| Messages | 25.5 million |
| Failures | **0** (after the two fixes below) |

## What it found

1. **A false complaint could sink an epoch (protocol bug, fixed).**
   - **What happened.** Complaints were counted against members already excluded from the DKG. Each attempt then "excluded" the same member again and reran, until the attempts ran out.
   - **Impact.** One faulty member could fail any epoch in which another member had been excluded: down, silent or caught cheating. Seed 135 (n = 10, two faulty) lost epoch 1 this way.
   - **Fix.** Complaints count only against members still dealing in the current attempt, and never against oneself. Regression test: `a_complaint_against_an_excluded_member_is_ignored`, which fails without the fix.
2. **The DKG window must fit f + 2 attempts (a sizing rule, now enforced).**
   - **What happened.** Each fault can surface in a different attempt: a member silent in one, another crashing during the next. With enough faults, the last attempt finished after the link deadline. Seed 527 (n = 16, f = 5) had room for about 3.5 attempts of the 7 needed.
   - **The rule.** From DKG start to the link deadline there must be at least (f + 2) × 3 rounds. `Params::attempts_that_fit()` reports it, and custodians log a warning when it doesn't hold. A 30-minute production window fits hundreds of attempts.

The first 1,000-seed run, before fix 2, failed two seeds of 1,000. The run above uses windows sized by the rule.

**Oct 16, after adding stalled processes** (a node whose timers stop while it still receives messages, as a starved process would; `Stall` in the simulation, now in the soak's scenarios):

3. **A slow holder could lose its share (protocol bug, fixed).**
   - **Found** in the devnet under the full test suite's load, then reproduced in simulation: a custodian whose own DKG computation lagged received peers' finished link first. It declared the epoch ready without its share, then dropped the share when it computed it.
   - **Impact.** Under load, holders silently fall below t.
   - **Fix.** A participant counted among the announcement's holders waits for its own result before declaring the epoch ready, but no later than the epoch's start. Regression test: `a_slow_participant_keeps_its_share`.
4. **A benign slow node could split an attempt (mitigated).**
   - **What happened.** A node stalled through round 1 sent its package at the deadline. Some peers received it in time and carried on; the rest reran without it. Each group then excluded the other, failing epoch 1 of seed 82 with only one member unavailable. It's step 1's "late round-1 package" finding, triggered by an honest slow process rather than an attacker.
   - **Mitigation.** A node that would send its round-1 package more than half a round late sits the attempt out, so it's missing for everyone alike. Regression test: `a_node_stalled_through_round_one_sits_it_out`.
   - **Still to do.** A deliberately late sender is still possible until round-1 packages go through an ordered log (build step 4).

The harness itself had three bugs, fixed along the way:

- release outcomes were paired with requests by position rather than by time;
- a link still in flight at the end of a run looked like a lagging custodian;
- the simulated TD ignored emergency anchors when working out the current epoch.

## Not covered

- **Real networks and clocks.** The simulation delivers messages with random delays but no partitions. The custodian soak testnet covers real networks, clocks and RPC providers.
- **Ethereum.** The registry is the simulation's (static apart from re-keys and emergencies); registry reads through agreed headers come with the chain view.
- **`LateRound1`.** It's left out because it costs two members of budget by design. The ordered round-1 log fixes it.
