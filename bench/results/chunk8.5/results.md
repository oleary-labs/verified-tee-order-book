# Chunk 8.5 results: local devnet

Oct 3, 2026. Recorded with the commit that adds this file.

**Machine:** Apple M4 (Mac16,10), 10 cores, 32 GB, macOS 26.5.2, Rust 1.97.1, release profile. Everything ran on this one machine over localhost.

**What was built.** The `devnet` crate and the `vtob-devnet` binary.
- **`vtob-devnet node --role <role>`** runs one role per process, using the same sans-IO components as the simulator but with a real clock and TCP. A small transport carries length-prefixed borsh messages, with one connection per peer and a writer thread per connection.
- **Sequencer:** durable batch log, push to notaries, receipts.
- **Notaries (4):**
  - devnet consensus, the simulator's round protocol over sockets;
  - batches and finalized blocks persisted to append-only logs;
  - batches no longer needed in memory are served from the log;
  - fetches from peers;
  - direct submissions for fallback.
- **TDs (3):**
  - restore from the newest snapshot on start;
  - apply blocks streamed from notaries;
  - exchange commitments and halt on divergence;
  - snapshot to disk;
  - publish feed frames;
  - serve sessions.
- **Relay:** untrusted feed fan-out with history.
- **`vtob-devnet up`** starts every role as a child process. The children exit if the launcher dies. The launcher also runs:
  - the **gateway:** feed verification against attested replica keys, custodial dev accounts, order submission with fallback to notaries, and sessions;
  - **bots:** makers and takers around a drifting mid, at a configurable rate;
  - a **web UI** at `http://127.0.0.1:27050`: books, trades, order entry, balances, open orders, fills, node status, bot rate, and kill/restart for every process.

**Devnet consensus is not BFT-safe under asynchrony.** It has no locking, so two blocks could be decided at one height if a round times out while its votes are in flight. TDs would detect that as equivocation and halt. Malachite replaces it in chunk 12.

## Gates

`devnet_trades_agrees_and_survives_kills` (`crates/devnet/tests/devnet.rs`) runs on real processes with bots at 300 orders/s. It passed 6 consecutive runs of about 28 s each, after the fixes below.

| Gate | Result | Evidence |
| --- | --- | --- |
| Up | **Pass** | Blocks finalize and the feed verifies. An IOC order placed through the gateway fills, and the fill shows in the account's attested session. |
| Agreement under load | **Pass** | After start-up and after every kill, all three TDs report the same height and the same commitment digest. Sweeps at 500, 2,000 and 5,000 orders/s (40 s each): no divergence, and no frame rejected after start-up. |
| Kill tests on real processes | **Pass** | SIGKILL under load of the sequencer, notary-2, td-0 (the replica serving the UI's session), the relay, and td-1, in turn. Finality continued while each was down. Each was restarted and recovered. Afterwards, every receipted order was finalized, and none was refused. |

**Recovery after SIGKILL** (TD snapshots every 25 blocks in the test):

| Role | Back and caught up |
| --- | --- |
| Sequencer | 0.2 s (log replay, re-push of the last batches) |
| Notary | 0.5–0.9 s (log replay, then pulling missed blocks from peers) |
| TD | 0.3 s to serving again (snapshot restore, replay, notary status check) |
| Relay | 0.2–0.3 s; subscribers resume at the next full image (up to 10 s) |

While the sequencer was down, clients' orders went to notaries after a 1 s timeout (about 1,000 per run); all were receipted and finalized.

### Bugs found on real processes

1. **Notaries must follow later rounds.** With one notary down, the first runs finalized only 2 blocks in 3 s. Round timers drift between notaries, so a proposal for round r+1 could reach a notary still in round r. That notary stored it but never voted on it, and rounds kept failing. Now a valid proposal from a later round's proposer moves the notary to that round, and entering a round evaluates a proposal already held for it. Malachite handles round skips itself, but any interim consensus needs this.
2. **Notary catch-up was one block per tick.** A restarted notary took 5.6 s to catch up, pulling one missed block per 250 ms sync tick. Now it pulls the next block as soon as one arrives: 0.5–0.9 s.
3. **A restarted TD must not serve before it learns the latest height.** The session view now refuses queries until the node has heard a certified height from a notary or applied a block (the chunk 7 rule, now enforced in the session layer).

## Measurements

### Latency on localhost (gateway's view, 40 s runs, 200 ms blocks, 20 ms batches)

| Bot rate | Submit to receipt, p50 / p99 | Submit to finality, p50 / p99 |
| --- | --- | --- |
| 500 orders/s | 18 / 52 ms | 121 / 225 ms |
| 2,000 orders/s | 18 / 44 ms | 115 / 221 ms |
| 5,000 orders/s | 18 / 45 ms | 113 / 214 ms |

- **Latency is flat across load.** It is set by the batch interval plus the batch log's fsync (receipts), and by half a block interval plus a round of votes (finality).
- **The simulator's model holds on real sockets.** The chunk 6 simulator modeled 109 / 216 ms; this measured 113–121 / 214–225 ms.
- **Not measured precisely:** submit to fill visible in a session. The gateway polls sessions every 300 ms, so it is about finality plus up to 300 ms.

### CPU and memory per role (5,000 orders/s, `top`, about 25 s in)

| Process | CPU (one core = 100%) | Memory |
| --- | --- | --- |
| TD (each of 3) | 54–55% | 44–46 MB |
| Launcher (gateway, bots, UI) | 59% | 14 MB |
| Sequencer | 5% | 59 MB |
| Notary (each of 4) | 1% | 53 MB |
| Relay | 0% | 10 MB |

The TDs' cost is per-order HPKE pre-validation (the devnet bots don't use order channels yet), single-threaded per block here. At 5,000 orders/s that is about a third of a core; `apply` and commit take the rest. The launcher's cost is mostly building HPKE envelopes for the bots.

## Not done in this chunk

- **No order channels.** Bots and the UI send per-order HPKE envelopes. Channels need the sequencer to learn which connection may submit for each channel, from TD output.
- **The TD process isn't pipelined.** It pre-validates, applies and commits each block in sequence on one thread. Splitting that across threads is chunk 10.
- **The relay doesn't fetch a starting image after a restart.** Subscribers wait for the next image, up to 10 s.
- **Replica keys are trust-on-first-use between TDs.** TDs learn each other's output keys from commitments. The gateway does check them against attested session hellos. Chunk 9 registers keys through attestation.
- **Dev keys are deterministic from a seed.** Nothing about the devnet's key handling is production-like.
