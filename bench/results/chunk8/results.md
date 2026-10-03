# Chunk 8 results: market data and client sessions

Oct 3, 2026. Recorded with the commit that adds this file.

**Machine:** Apple M4 (Mac16,10), 10 cores, 32 GB, macOS 26.5.2, Rust 1.97.1, release profile.

**What was built.**
- **The feed message.** `apply` now produces one `MarketData` message per block. Per market it carries:
  - trades in execution order (price, size, aggressor side);
  - every price level whose aggregate changed (new quantity and order count);
  - every 50 state heights (10 s at 200 ms blocks), a full image of both sides.

  Its hash goes into `BlockCommitment.market_data_hash`. The book tracks which levels a block touched, so the message costs O(changes). A level that changes and changes back within a block is left out.
- **`feed` crate:**
  - a verifier that checks frames against signed commitments;
  - a client that rebuilds each market's depth from an image plus deltas and checks itself against every later image;
  - an untrusted relay with history, gap fill and late-join starting points.
- **`session` crate:** per-account sessions over TLS 1.3 (rustls, ring).
  - The server's first message is a mock quote binding the TLS certificate and the replica's output key to its measurement.
  - The client authenticates by signing the session's exported keying material with its account key.
  - Balances, open orders and fills are answered only for that account, and only once the replica has caught up. Fills come from an index the node keeps from block outputs.
- **`vtob` commands:** `feed-bench`, `session-bench` and `leakage`.

## Gates

| Gate | Result | Evidence |
| --- | --- | --- |
| Feed consistency | **Pass** | Two replicas produce the same feed hash at every one of 322 heights. A client starting from the first image, and a late joiner starting from the second, match the TD's own depth exactly in every market after every block. Simulation: commitment agreement now covers the feed hash, and 10,000 seeded runs with faults pass (375,649 heights). |
| Tamper detection | **Pass** | An altered quantity fails the hash check. Altering the commitment's hash to match breaks the signature. An unattested replica ID and a frame replayed at another height are both refused. A relay that corrupts every seventh frame gets each one refused; the subscriber refetches from an honest relay and ends exactly at the TD's state. |
| Gap handling | **Pass** | Against a relay keeping 40 frames, a subscriber loses 20% of frames at random plus a 55-frame outage. It fills 25 gaps from history, and restarts once from an image when history no longer reaches back. It matches the TD after every applied frame. |
| Privacy | **Pass** | 534 KB of feed scanned for 51,538 high-entropy identifiers: 80 account keys, plus each of 25,729 transactions' hash and envelope bytes. None appear. Small integers (account IDs, nonces) can't be scanned for, because they collide with prices and quantities by chance; the schema rules them out instead. It has market, side, price, quantity, count and trade fields, nothing else. |

**Sessions** (not gates in the plan, but tested):
- An account gets exactly its own balances, open orders and fills, across 30 accounts.
- Refused:
  - requests before authenticating;
  - another account's key;
  - unknown accounts;
  - an authentication signature replayed on a second connection.
- Clients refuse a server attested by an unpinned attestor, one with an unapproved measurement, and a man in the middle replaying a genuine quote for another certificate.
- A replica behind the latest certified height answers `NotCaughtUp` until it catches up, while queries keep running concurrently.

**Fuzzing.** The new `market_data` target (arbitrary frames, and messages applied to a client) ran 6M inputs over 3 minutes with coverage locally: nothing found. CI runs it with the others.

## Measurements

### Feed size (`vtob feed-bench`, 20k orders/s, 8 markets, 200 ms blocks)

| Profile | p50 per block | p99 | Image block | Rate |
| --- | --- | --- | --- | --- |
| market-maker | 17.7 KB | 24.1 KB | 24.5 KB | 89 kB/s |
| taker | 27.5 KB | 29.1 KB | 30.3 KB | 138 kB/s |
| mixed | 55.5 KB | 59.9 KB | 80.4 KB | 279 kB/s |
| burst | 55.7 KB | 476 KB | 84.3 KB | 486 kB/s |
| single-level | 48.2 KB | 51.6 KB | 49.9 KB | 241 kB/s |
| deep-levels | 8.8 KB | 10.3 KB | 10.6 KB | 45 kB/s |
| cancel-all-storm | 55.3 KB | 153 KB | 77.5 KB | 314 kB/s |
| whale | 19.2 KB | 20.9 KB | 38.5 KB | 97 kB/s |
| max-blocks | 54.6 KB | 127 KB | 120 KB | 282 kB/s |
| adversarial | 48.1 KB | 51.9 KB | 68.2 KB | 242 kB/s |

At most about 0.5 MB/s per subscriber, even in bursts. A level update is 29 bytes, of which 16 are a `u128` quantity; a variable-length encoding would roughly halve the feed if bandwidth ever matters.

### Relay fan-out (TCP loopback, Mixed frames of 56 KB on average)

Relay and subscribers ran in one process on one laptop, so the high subscriber counts mostly measure 1,000 threads on 10 cores.

| Subscribers | Latency at 5 frames/s: p50 / p99 / max | Flat out |
| --- | --- | --- |
| 10 | 0.34 / 1.75 / 1.97 ms | 7,175 frames/s (4.0 GB/s) |
| 100 | 2.27 / 4.85 / 6.22 ms | 1,307 frames/s (7.3 GB/s) |
| 500 | 7.74 / 16.1 / 25.9 ms | 44 frames/s (1.2 GB/s) |

The live rate is 5 frames/s, so even at 500 subscribers one relay has about 9× headroom. Relays are untrusted and stateless apart from history, so fan-out scales by adding relays.

**Subscriber cost:** verifying a frame (signature, hash, canonical decode) and applying it takes 59 µs at 20k orders/s.

**Block to subscriber:** after the commitment is signed, the feed adds one relay hop: 0.3–8 ms on loopback, depending on subscriber count. Network distance dominates in practice.

### Sessions (`vtob session-bench`, loopback)

| | |
| --- | --- |
| Connect, TLS 1.3, quote check, account authentication | 0.31 ms p50, 0.45 ms p99 |
| Balances / open orders / fills (one client) | 15 / 14 / 56 µs p50 |
| 8 clients | 125k queries/s, 0.10 ms p99 |
| 64 clients | 137k queries/s, 0.88 ms p99 |
| 64 clients while blocks apply | 108k queries/s, 0.76 ms p99, **max 51 ms** |

Queries read the replica under a read lock, and applying a block takes the write lock. A query that arrives mid-apply waits for that block: up to 50 ms in this bench, which simulates a 40 ms apply. If that matters, answer from the previous block's snapshot instead. The 54 ms max with 64 idle clients is thread scheduling, not the lock (128 threads on 10 cores).

### Leakage study (`vtob leakage`, Mixed, 4 markets, 40 accounts, 120 s)

**How to read the table:**
- An order is **exposed** if, between two publications, it is the only change at its price level, and the published quantity change equals its exact size. An observer then knows that someone placed an order of exactly that size at that price.
- An exposure is **certain** if the published order count also went up by one, proving it was a single order.
- **Survive** is the share of resting orders that last until a publication at all. Slower publication hides the rest entirely.
- All percentages are of the same base: every order that rested and was seen by a per-block publication.

| Mitigation | 1 order per market per block: survive / exposed / certain | 10 per block | 100 per block |
| --- | --- | --- | --- |
| Full L2, every block | 100 / **90.2** / 90.2% | 100 / 59.2 / 59.2% | 100 / 30.5 / 30.5% |
| No order counts | 100 / 90.2 / 0% | 100 / 59.2 / 0% | 100 / 30.5 / 0% |
| Top 5 levels | 100 / 76.4 / 76.4% | 100 / 40.7 / 40.7% | 100 / 10.7 / 10.7% |
| Quantities in buckets of 10 lots (no counts) | 100 / 9.4 / 0% | 100 / 6.0 / 0% | 100 / 3.0 / 0% |
| Every 5 blocks (1 s) | 86 / 64.4 / 64.4% | 60 / 23.2 / 23.2% | 43 / 6.5 / 6.5% |
| Every 25 blocks (5 s) | 48 / 29.6 / 29.6% | 27 / 5.9 / 5.9% | 16 / 1.1 / 1.1% |
| Top 5 + buckets of 10 + every 5 blocks | 86 / **5.7** / 0% | 60 / 1.3 / 0% | 43 / 0.2 / 0% |

**What it shows:**
- **Full L2 in a thin market reveals almost every order.** At one order per market per block, 90% of resting orders can be read straight off the feed: price, exact size, and (with counts) proof it was one order. Even at 100 orders per market per block, 30% are exposed.
- **Dropping counts removes certainty, not exposure.** The same orders are exposed, but the observer can't prove each change was a single order. In a thin market that is the likely explanation anyway.
- **Top-N helps little in thin markets.** Most activity is near the top.
- **Bucketing is the strongest single mitigation.** Exact sizes mostly disappear; the remaining "exposed" cases are coincidences the observer can't tell apart from rounding. Its cost is precision for honest readers.
- **Slower publication trades latency for privacy.** It hides short-lived orders entirely, and merges the rest.
- **Combined (top 5, buckets of 10, 1 s)** takes thin-market exposure from 90% to under 6%, all of it uncertain. That is a candidate default for thin markets. Per-market policy is a design decision; see the design doc.

The PoC publishes full L2 every block, as planned. These numbers are for choosing the production policy.

## Not done in this chunk

- **The node is still not a networked process.** Sessions run over real TLS on loopback against a replica the test or bench drives; the feed relay is sans-IO plus a TCP fan-out bench. A process that receives blocks from notaries over the network, with its pipeline threads, is chunk 10.
- **Disclosure policy is not configurable per market yet.** The feed is full L2 every block for every market. The leakage study supplies the numbers for choosing a policy.
- **The query lock.** Sessions can wait up to one block's apply time. A per-block read snapshot would remove that; not needed until it shows up in end-to-end latency.
