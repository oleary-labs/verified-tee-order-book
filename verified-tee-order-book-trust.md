# Verified TEE Order Book — Trust Assumptions

Oct 4, 2026 · Paul O'Leary

This document says what the order book guarantees, who and what each guarantee depends on, and what happens when one of those parties is compromised. It is written for readers outside the team, including partners and auditors. It describes the system as it runs today (the chunk 9 testnet on GCP) and the system we intend to ship, and it marks clearly which is which.

Companion documents: the [design doc](verified-tee-order-book-design.md) (how the system works), the [operations doc](verified-tee-order-book-operations.md) (how it behaves when run), and the [implementation plan](verified-tee-order-book-implementation-plan.md).

## Summary

The order book runs its matching engine inside Intel TDX trust domains (TDs) on Google Cloud. Notaries order encrypted input; TDs decrypt it, match, and sign the results; a key-management service (KMS) gives decryption keys only to TDs whose hardware quote shows approved code.

Two kinds of guarantee rest on different foundations:

- **Integrity of ordering and availability** (no one can reorder finalized input or forge a block) rests on signatures and on more than two-thirds of notary voting power being honest. It does not depend on TDX.
- **Privacy of orders, and integrity of outputs** (fills, balances and state commitments are what the approved code computed) rest on TDX: on Intel's hardware and attestation keys, on the TD running exactly the approved software, and on the KMS releasing keys only to such TDs.

The second foundation is the weaker one, and most of this document is about it. The short version:

> **Today (testnet, chunk 9)**
> - Real TDX quotes are verified end to end (Intel DCAP collateral, MRTD and RTMR0–3 pinned, DEBUG refused, TCB status checked). The KMS and clients both verify.
> - The TD runs a stock Ubuntu image. Its root filesystem is not measured, operators have root SSH, and our binary's measurement (RTMR3) is self-reported. **Anyone with root on a TD VM can read its keys.**
> - One KMS process on an ordinary VM holds every long-lived secret.
> - Every TD shares the same epoch, snapshot and blinding keys, and they never rotate.
> - Physical attackers, and anyone holding an attestation key extracted from any recent Xeon, can forge quotes the KMS would accept.
> - Collateral is Intel's "standard" track, which lags security fixes by up to a year.
>
> **Target (production)**
> - A reproducible, locked-down guest image: measured kernel, initrd and read-only root, no SSH. Measurements published per release.
> - Firmware (MRTD) accepted by Google's signed endorsement, not learned on first boot.
> - Threshold key release by an attestor quorum, with key epochs that rotate.
> - A TCB policy with advisory allowlists, a minimum TCB evaluation number, cached collateral and a recovery playbook.
> - k-of-n replica signatures on anything settlement acts on, and attestation bound to the cloud platform, so one broken TD or one forged quote is not enough.

## Guarantees and what they depend on

| Guarantee | Depends on | Does not depend on |
| --- | --- | --- |
| Finalized input can't be reordered, forged or withheld | Notary signatures; > 2/3 of notary voting power honest; batch data held by notaries before they vote | TDX, the KMS, the sequencer |
| Every replica computes the same result from the same input | Deterministic code (tested: replay across processes, builds and restarts) | Hardware, timing |
| Order contents stay private | TDX confidentiality; the guest image; the KMS releasing keys only to approved TDs; every key holder staying uncompromised | Notaries, sequencer, network (they see ciphertext only) |
| A signed `BlockCommitment` reflects the approved code's execution | TDX integrity; the guest image; correct attestation policy; the output key never leaving the TD | Notaries, sequencer |
| A client talks to a real TD | Client-side quote verification bound to the TLS certificate | The gateway or any network path |
| Snapshots can't corrupt state | The restore check (state root must match a signed commitment) | Storage, the host |
| Snapshots stay private | The snapshot key staying in TDs and the KMS | Storage, the host |
| Market data matches committed state | `market_data_hash` in each commitment; the verifier | The relay |
| Liveness | Notaries (> 2/3 online), the sequencer or the direct-submission fallback, at least one serving TD, the KMS at TD boot, Google | — |

Encryption provides privacy only. Authenticity always comes from signatures: client signatures on orders, notary signatures on blocks, TD signatures on commitments.

## Parties

The system is correct if a TD runs approved code on genuine TDX hardware and more than two-thirds of notary voting power is honest. This table lists each party, what it is trusted for, and what it can still do within that trust.

| Party | Trusted for | Can still do | Mitigation |
| --- | --- | --- | --- |
| Client | Signing its own orders | Spam, replay its own orders | Nonces inside the signed payload; rate limits at batch producers |
| Sequencer | Low-latency ingress, arrival order | See arrival metadata (IP, timing); delay, censor or reorder before batching; go offline | Receipts and hash-chained batches make censorship and reordering provable; direct submission to any notary; forced inclusion; optionally attested FIFO code in a TD |
| Notaries | Liveness; ordering and data availability with > 2/3 honest | Censor their own endpoints, order by metadata, withhold data, halt if > 1/3 offline | Fixed-size ciphertexts; votes require holding referenced data; forced inclusion of available batches; any notary's endpoint works |
| Single proposer | Nothing beyond its round | Choose which available batches to include, within the inclusion rule | Rotation; deterministic order within the block; forced inclusion after k blocks |
| TD code | Correct matching | Bugs are replicated to every replica | Deterministic tests, replay equivalence, fuzzing, review before a measurement is approved |
| TD guest OS and image | Isolating the TD's keys and code | **Today:** anyone with root reads keys or runs other code | See [The guest is in the TCB](#the-guest-is-in-the-tcb) |
| Host / cloud (Google) | Availability; physical security of its datacenters; the firmware it loads (MRTD) | Drop or delay I/O, read disk and network, restart or stop TDs, observe side channels | TLS terminated in the TD, encrypted snapshots, attestation on every restart, firmware endorsements (target) |
| Intel | TDX hardware and module; the attestation root of trust; TCB status | Revocations or recoveries invalidate quotes; a flaw in TDX breaks every TD | TCB policy; multi-vendor TEEs (later) |
| KMS / attestors | Code approval and key release | **Today:** a single process holds every secret | Threshold release by an attestor quorum (target) |
| Operators | Deploying approved code and policy | **Today:** root on every VM, including the KMS | See [Operator trust](#operator-trust) |
| Oracles | Price inputs (perps, later) | Push bad prices | Signed inputs via the sequenced log; multiple sources |
| Gateway (devnet only) | Everything for its accounts: it holds their keys | Sign any order for its accounts | Not part of the production design: production clients hold their own keys |

The design goal is that no single party above can forge an order, reorder finalized input, read order contents, or make replicas diverge. Today, three parties fall short of that goal: one compromised TD, the KMS, and an operator. The [compromise matrix](#compromise-matrix) shows each.

## Intel TDX in depth

### What TDX promises, and what it doesn't

TDX runs a VM (a trust domain) whose memory is encrypted with a per-TD key and whose CPU state is managed by the Intel-signed TDX module, not by the hypervisor. A quote, signed by a key rooted in Intel's provisioning certificates, reports what was loaded into the TD and lets a remote party check it.

**Inside the threat model:** a malicious hypervisor, host OS or cloud administrator acting through software. They cannot read or change TD memory or registers directly.

**Outside the threat model, by Intel's statement:**

- **Physical attacks on memory.** TDX encrypts memory with AES-XTS, which is deterministic and has no freshness. Intel says it "provides limited confidentiality protection, and no integrity or anti-replay protection against attackers with physical capabilities" [I1], and that the TEE.fail research "does not change Intel's previous out of scope statement for these types of physical attacks" [I2].
- **Side channels and denial of service.** Intel's Linux guest-hardening threat model excludes both [I3]. The host still controls the TD's page mappings (through the TDX module), its scheduling and its interrupts, and shares caches with it.

So the honest description is: TDX protects against a curious or malicious cloud *operator acting through software*, and makes it much harder, but not impossible, to learn data through side channels. It does not protect against someone with physical access to the server.

### Chain of trust

```mermaid
flowchart TB
  IR[Intel root CA] --> PCK[PCK certificate<br/>per CPU, per TCB level]
  PCK --> QE[TD Quoting Enclave key]
  QE --> Q[Quote: MRTD, RTMR0–3,<br/>TD attributes, TEE TCB SVN, REPORTDATA]
  TM[TDX module<br/>Intel-signed, version in TEE TCB SVN] --> Q
  FW[Google firmware: TDVF/OVMF] -->|MRTD| Q
  BOOT[shim, GRUB, kernel, initrd, cmdline] -->|RTMR1–2| Q
  APP[vtob-devnet binary] -->|RTMR3| Q
  Q --> V[Verifier: KMS or client<br/>dcap-qvl + Intel collateral + our policy]
  COL[Intel PCS collateral<br/>TCB info, QE identity, CRLs] --> V
```

A verifier accepts a quote when all of these hold:

1. The quote's signature chains to Intel's root, and nothing on the chain is revoked (Intel CRLs).
2. The platform's TCB level, the TDX module's version and the quoting enclave's identity map to an accepted status under current collateral.
3. MRTD and RTMR0–3 match an approved measurement set.
4. The DEBUG attribute is off.
5. REPORTDATA equals the binding the verifier expects (below).

Items 1 and 2 are Intel's; 3 to 5 are ours. Our verifier is [dcap-qvl](https://docs.rs/crate/dcap-qvl/latest) plus `attest::verify` (`crates/attest/src/lib.rs`).

### Measurements on GCP

| Register | Holds | Who controls it | How we check it |
| --- | --- | --- | --- |
| MRTD | Google's TDVF/OVMF firmware, as loaded | Google | Today: learned at deploy. Target: Google's signed endorsement |
| RTMR0 | Firmware configuration: TD HOB, ACPI tables, boot and Secure Boot variables | Google (host VMM) | Today: learned at deploy. Target: event-log replay, checking each event |
| RTMR1 | shim, GRUB, partition table, boot options | Our image | Learned at deploy, pinned |
| RTMR2 | GRUB config and commands, kernel, initrd, kernel command line | Our image | Learned at deploy, pinned |
| RTMR3 | Free for the guest. We extend it once with SHA-384 of our binary | The guest's root user | Pinned to one extension with the released binary |

The mapping of RTMR0–2 follows the UEFI confidential-computing mapping of TPM PCRs [G4]. The firmware's event log is at `/sys/firmware/acpi/tables/data/CCEL` and can be replayed to rebuild RTMR0–2 [G1][G5].

**Observed:** in the chunk 9 deploy, the TD in us-central1-c reported a different MRTD and RTMR0 (`f21e6b48…`) from the TDs in zones a and b (`c1ee9c16…`), on the same machine type and image. MRTD measures Google's firmware and RTMR0 the configuration its host supplies, so neither says anything about our image. Both change when Google rolls out firmware or host updates [G2][G6]. A staged per-zone rollout is the likely cause, but Google does not document one. Our deploy reads every TD's registers after a reboot and approves each distinct set, which hides this but has two costs:

- **We approve whatever firmware we happen to see.** That is trust-on-first-use of Google's firmware. Google publishes signed launch endorsements for its TDX firmware, one per MRTD, under `gs://gce_tcb_integrity/ovmf_x64_csm/tdx/`, signed by its GCE-cc-tcb-root certificate, with tooling in `google/gce-tcb-verifier` [G1][G3]. Checking those turns "what we saw" into "what Google signed".
- **A firmware rollout can stop a TD from getting keys.** TDX VMs on GCP can't be live-migrated, so host maintenance stops and restarts them [G7]. A restarted VM can come up on newer firmware with a new MRTD that our pinned policy rejects. Accepting any endorsed MRTD fixes availability and integrity together.

### The guest is in the TCB

Attestation proves what *booted*. Everything that runs afterwards with enough privilege is trusted too. Today that is the weakest link.

| Gap today | Effect | Fix |
| --- | --- | --- |
| Stock Ubuntu 24.04 image (`ubuntu-2404-lts-amd64`) | Kernel, initrd and boot chain are measured (RTMR1–2), but the root filesystem, systemd units, sshd and every package are not | Build our own image: a unified kernel image (UKI) carrying the dm-verity root hash, so the whole read-only root is covered by RTMR2 [G8] |
| Operators have root SSH (via IAP) | Root can read the TD's memory through the guest kernel: the epoch, snapshot and blinding keys, the output signing key, and live orders | No sshd or getty in the production image; diagnostics through an attested, read-only API |
| RTMR3 is extended by our own process | RTMR3 is writable by the guest's root. A root user can extend it with the approved binary's hash and then run anything. It catches mistakes, not attacks | Measure the application as part of the verity root; drop the self-extension |
| Packages can update themselves | An unattended kernel update changes RTMR1–2 and the next boot is refused by the KMS (an availability failure, not a privacy one) | A fixed image; updates are new releases with new published measurements |
| Guest kernel hardening is Ubuntu's defaults | Exposure to attacks through untrusted host inputs (MMIO, port I/O, virtio, ACPI) and to Heckler-style injected interrupts [S3] | Track Intel's guest-hardening guidance [I3]; keep the kernel current; minimal drivers |

Several projects already ship this pattern: dstack, Confidential Containers' podvm images, and Google's Confidential Space (a hardened image with dm-verity and SSH disabled in production) [G8][G9]. One caveat: dstack checks GCP's vTPM PCRs rather than MRTD and RTMRs, because Google's firmware publishes no reference values it can use. We want TDX-rooted evidence (the RTMRs), since the vTPM is likely provided by the host.

### Attestation in this system

Two verifiers check quotes, with the same code (`attest::verify`) and the same policy file:

**KMS, at TD boot** (`crates/devnet/src/kms_role.rs`):

1. The TD asks the KMS for a nonce. Nonces are random, single-use and expire after 60 seconds.
2. The TD generates its output signing key, a TLS key and certificate, and a one-time wrapping key. It asks for a quote with `REPORTDATA = binding("vtob/v1/td-boot", output_key, tls_cert, wrap_key, nonce)`, through configfs-tsm. It staples Intel collateral to the quote.
3. The KMS verifies the quote and policy, and checks REPORTDATA against the keys presented.
4. On success it seals the epoch, snapshot and blinding keys to the wrapping key (HPKE), and signs a registration of the output key with its measurement.

**Client, at session start** (`crates/session/src/lib.rs`): the TD sends its quote over TLS 1.3. REPORTDATA binds the TLS certificate, so the client knows the session ends in the TD that quoted.

**Replicas, when comparing commitments** (`crates/devnet/src/td_role.rs`): each TD sends its signed commitments with its KMS registration. Peers accept a commitment only from an output key the KMS registered.

The policy (`deploy/ansible/templates/policy.json.j2`) holds the approved measurement sets, the accepted TCB statuses (`UpToDate`, `SWHardeningNeeded`), `allow_debug: false`, and no mock attestor.

**Checked against a real GCP quote** (`crates/attest/tests/fixtures`, captured Oct 3, 2026): TD attributes have only bit 28 set (`SEPT_VE_DISABLE`). DEBUG is off and the TD is not migratable. This matters, because the most severe finding of the 2025 Google–Intel review, CVE-2025-30513, lets a host flip a *migratable* TD into debug mode [S4]. The TDX module reports major version 1, SVN 15, which the fetched collateral rates `UpToDate`.

### TCB status and recovery

Intel rates each platform against its current TCB information. The statuses, and what we do with them:

| Status | Meaning [I4] | Our policy today | Target |
| --- | --- | --- | --- |
| UpToDate | Latest patches, no known advisories apply | Accept | Accept, subject to a minimum evaluation number |
| SWHardeningNeeded | Patched, but some advisories need mitigation in the TD's own software | Accept | Accept only if every listed advisory is on a reviewed allowlist |
| ConfigurationNeeded, ConfigurationAndSWHardeningNeeded | Platform configuration needed (e.g. hyper-threading) | Refuse | Refuse unless reviewed per advisory |
| OutOfDate, OutOfDateConfigurationNeeded | Not patched to the latest TCB recovery | Refuse | Accept only within a grace window we set, with alerts |
| Revoked | The PCK certificate is revoked | Refuse | Refuse |

Two findings from the research change how much "UpToDate" is worth:

- **The standard collateral track lags by up to a year.** Intel publishes a TCB recovery (TCB-R) about twice a year. The `tcbEvaluationDataNumber` in the collateral counts them. Intel's PCS serves two tracks: `early`, updated on the day of disclosure, and `standard` (the default), updated "commonly 12 months after public disclosure" [I5]. On standard collateral, a platform without the latest fixes still reports `UpToDate`. **Our quote fixture's collateral has evaluation number 20 (the August 2025 recovery), although recoveries 21 (February 2026) and 22 (August 2026) are out.** So our KMS would accept a platform missing the fixes from INTEL-SA-01397, the February 2026 TDX module advisory. Fix: evaluate against `early` collateral and set a minimum evaluation number, raised after each recovery, with an explicit grace window for platforms that are behind.
- **Advisories are recorded but not checked.** `attest::verify` reports the advisory IDs, but the policy only checks the status string. Under `SWHardeningNeeded` Intel cannot know whether our software carries the mitigation; we must decide per advisory [I6].

Other collateral rules:

- Collateral expires: every piece has a `nextUpdate`, currently 30 days after issue [I7]. dcap-qvl refuses expired collateral, so verification fails closed, which is right.
- Today each TD fetches collateral from Intel PCS when it quotes. Intel's terms require production systems to cache collateral (a PCCS or our own cache) rather than fetch it on demand [I7]. The target is a cache refreshed daily and on each TCB-R day, with an alert a week before expiry.
- dcap-qvl's `TcbStatus::is_valid()` accepts everything except `Revoked` [I8]. We compare status strings ourselves and must keep doing so.

**TCB recovery playbook (to write).** When Intel publishes a recovery: fetch the new collateral; list which of our TDs' platforms drop to `OutOfDate`; open a deadline with Google for the patch; decide the grace window; rotate keys if the advisory allowed key extraction.

### Attack classes

**Physical attacks on the memory bus.** In 2025–26, several research groups built memory-bus interposers that break the confidentiality, and in some cases the integrity, of TDX and AMD SEV-SNP:

| Attack | Date | Equipment | Result for TDX |
| --- | --- | --- | --- |
| WireTap [P2] | Oct 2025 | Passive DDR4 interposer, ~$1,000 | SGX on DDR4 only; recovered an SGX quoting key. Not TDX directly |
| Battering RAM [P3] | Sep 2025 | Active DDR4 interposer, ~$50 | Broke Scalable SGX and SEV-SNP; TDX listed as affected but not demonstrated on DDR5 TDX hardware |
| TEE.fail [P1] | Oct 2025 | Passive DDR5 interposer, < $1,000; physical access and host root | **Extracted the attestation key (PCE) of a TDX machine and forged TDX quotes, with arbitrary measurements, that dcap-qvl and Intel's library rated `UpToDate`** |
| DDRop [P4] | Sep 2026 | Active DDR5 interposer, ~$159 | Reported full control of a TD (reading memory, enabling debug, forging measurements). Weaker against TDX's cryptographic-integrity mode. We have read news coverage only, not the paper |

Intel and AMD have said all of these are out of scope, and plan no CVEs or fixes [I1][I2]. We found no evidence that Intel revoked the affected PCK certificates.

What this means for us, in order of importance:

1. **A forged quote need not come from Google.** An attacker who extracts an attestation key from *any* 4th- or 5th-generation Xeon they own can forge quotes claiming our exact measurements, and our policy would accept them. Today the KMS has one defense against this, and it is incidental: it is reachable only inside our VPC. Clients have none: a forged quote passes their check, so a network attacker who can redirect a client's connection could collect its orders. **Fix:** bind attestation to the cloud. Options: pin the platforms' PCK certificate identifiers (FMSPC, or per-host PPID) to GCP's; require GCP-specific evidence alongside the quote (Google Cloud Attestation checks host provenance against Google's Confidential Host Registry [G10]); or a "proof of cloud" scheme [P5]. Threshold key release limits the damage of a single forged quote.
2. **Google remains trusted for physical security.** Someone inside a Google datacenter, or someone who can compel Google, could mount these attacks on our actual hosts. Nothing a tenant can do in software prevents this. Spreading key shares across TEE vendors or clouds (TDX plus SEV-SNP, two providers) raises the bar from one physical compromise to two.
3. **Constant-time code doesn't help.** TEE.fail recovered keys from constant-time cryptography by watching ciphertext on the bus.
4. **Ask Google** which memory-integrity mode C3 uses. We could not confirm it.

**Single-stepping and instruction counting.** TDXdown (CCS 2024) bypassed the TDX module's single-step detection and introduced "StumbleStepping", which counts instructions; it recovered an ECDSA key [S1]. Intel fixed the bypass in TDX module 1.5.06 (INTEL-SA-01099) and pointed to constant-time code for the rest. TDXploit (USENIX Security 2025) defeated that fix, with more than 99.99% single-step accuracy and cache attacks on TD memory [S2]. We found no Intel advisory for TDXploit; treat it as unmitigated.

**Page, cache and timing side channels.** TDX does not hide memory access patterns. The host controls the TD's secure page tables through the TDX module and can block pages to observe faults. TDXRay (IEEE S&P 2026, with Google) produced cache-line-granular traces of unmodified TDs and reconstructed LLM prompts from a single trace [S5].

**Interrupt injection.** Heckler (USENIX Security 2024) injected `int 0x80` into TDX guests to bypass authentication in OpenSSH and sudo [S3]. Linux now rejects injected `int 0x80` in TDX guests; this is a guest-kernel fix, which we get by keeping the kernel current.

**TDX module flaws.** Two joint Google–Intel reviews found real bugs: 10 in TDX 1.0, fixed before release [S6], and 5 CVEs plus 35 weaknesses in TDX module 1.5, published as INTEL-SA-01397 in February 2026 [S4]. The worst, CVE-2025-30513, needs a migratable TD; ours is not. The others leak TDX module memory and are fixed in module versions after 1.5.20. Whether GCP's hosts carry the fix is exactly what a minimum TCB evaluation number would enforce.

**What a malicious host could learn from our workload.** No published attack targets a matching engine. But matching is data-dependent by nature: whether an order rests or crosses, how many levels it sweeps, which price level's structures it touches. Given TDXRay- and TDXploit-class capabilities, we should assume a malicious host can infer, at least statistically:

- the side of each order, and whether it crossed;
- how many fills a block produced, and roughly how many levels an order walked;
- which markets and price regions were active.

This is close to what the market-data feed publishes anyway (L2 deltas and trades every block), so the *marginal* leakage is mostly **timing and per-order attribution**: linking a specific ciphertext to a specific book change before the feed publishes it. Order sizes and limit prices of resting orders, and which account placed an order, are harder to recover but not provably hidden. Mitigations, roughly in order of cost:

- Process each block as a batch; publish nothing until the block's commitment; pad block processing time.
- Keep cryptographic code constant-time (ring and the RustCrypto crates we use aim to be).
- Data-oblivious matching (fixed iteration counts, oblivious data structures) is possible but expensive; we have not designed it.

## Key inventory

| Key | Created by | Held by | Purpose | Rotates | If leaked |
| --- | --- | --- | --- | --- | --- |
| Client account key (Ed25519) | Client | Client (custodial gateway on devnet) | Signs orders | Client's choice | Attacker trades that account |
| Order-channel keys | Client and TD, per `OpenChannel` | Client; TD state; snapshots | Encrypt orders on a channel | Per channel (24 h max proposed) | That channel's orders are readable |
| Epoch key | KMS (`epoch_ikm`) | KMS, every TD | HPKE decryption of envelopes and channel opens | **Never (epoch 1)** | Every recorded envelope, past and future, is readable; with the snapshot key, all channel keys too |
| Snapshot key | KMS | KMS, every TD | XChaCha20-Poly1305 encryption of snapshots | Never | Every snapshot (full book, balances, channel keys) is readable |
| Blinding key | KMS | KMS, every TD | Blinds state-tree leaves | Never | Leaf hashes in proofs and commitments can be tested against guesses |
| Output signing key (Ed25519) | TD, per boot | That TD | Signs `BlockCommitment`s | Every boot | Forged commitments from that TD until it reboots |
| TLS key | TD, per boot | That TD | Client sessions | Every boot | Impersonate that TD to clients for its lifetime |
| Wrapping key (HPKE) | TD, per boot | That TD, briefly | Receive keys from the KMS | Single use | Read one release, if also replaying the KMS exchange |
| KMS signing key | KMS | KMS host disk | Signs output-key registrations and the epoch public key | Never | Register arbitrary output keys; certify a false epoch key |
| Notary keys | Each notary | Notary hosts | Votes and commit certificates | Per notary-set change | Up to that notary's voting power |
| Sequencer key | Sequencer | Sequencer host | Signs batches and receipts | — | Forged receipts; batches still need notary finality |

Today the KMS keeps its secrets in `kms-secrets.bin` (mode 0600) on an ordinary e2 VM, edge-0. Every TD's copy of the three shared keys lives in TD memory only; TDs never write keys to disk.

## Compromise matrix

What each compromise gives an attacker. "Today" is the chunk 9 testnet; "target" is the production design.

| Compromised | Read orders | Forge outputs or move funds | Stop the system |
| --- | --- | --- | --- |
| One TD, by software or side channel | **Today:** all orders, past and future, through the shared epoch key. **Target:** that TD's view while compromised; past epochs stay closed | **Today:** sign false commitments; settlement trusting one TD would accept them. **Target:** needs k of n replicas | That replica only; divergence halts signing |
| Root on a TD VM (operator, or a stolen SSH key) | **Today:** yes, as above | **Today:** yes, as above. **Target:** no root access exists | Yes |
| Physical access to one GCP host | That TD's memory, and possibly the platform's attestation key | Forge quotes and commitments for that platform | Yes |
| An attestation key from any Xeon (TEE.fail) | **Today:** get every shared key from the KMS, if it can reach it; impersonate a TD to clients. **Target:** blocked by cloud-bound attestation | **Today:** register a forged output key with the KMS | — |
| KMS host | **Today:** every key, all history | **Today:** register any output key. **Target:** needs a quorum of attestors | TDs can't boot (running TDs continue) |
| Operator (Ansible, GCP project owner) | **Today:** yes: root everywhere, including the KMS | **Today:** yes | Yes |
| Sequencer | No (ciphertext only; arrival metadata yes) | No | Delay or censor; clients fall back to notaries |
| Up to 1/3 of notary voting power | No | No | No |
| More than 1/3 | No | No | Yes: halt |
| More than 2/3 | No | Can finalize a block that skips or reorders available batches; cannot forge orders | Yes |
| Intel (or Intel's keys) | Yes, through forged quotes | Yes | Yes |
| Google firmware (malicious MRTD build) | **Today:** yes, we approve what we see. **Target:** only with Google's signature on it | Same | Yes |
| Relay | No | No (frames are checked against `market_data_hash`) | Market data only |
| Gateway (devnet only) | Its accounts' orders | Trades on its accounts | Its users |

## Operator trust

Today the operators are trusted completely. Anyone who can run the Ansible playbooks, or who owns the GCP project, can:

- SSH to every VM as a passwordless-sudo user, through IAP, including TD VMs and the KMS;
- read keys from TD memory or the KMS disk;
- change the policy file and restart the KMS with any approved measurement;
- deploy any binary, since deploys build on edge-0 and compute its expected RTMR3 there.

This is acceptable for a testnet whose operators also wrote the code. The production target removes each item:

| Today | Target |
| --- | --- |
| Root SSH to TDs | No sshd in the image; read-only status API |
| Policy is a file written by the deploy | Policy changes are signed by an attestor quorum; the TD and clients check the signature |
| Binaries built on our VM | Reproducible builds from a tagged commit; anyone can rebuild and compare measurements |
| KMS is a process on our VM | Threshold key release: no single operator holds a key |
| One cloud project, one operator | Notaries and attestors run by independent organizations |

Even at the target, the operator controls availability (they can stop VMs) and the release pipeline. Reproducible builds and published measurements make a malicious release detectable, not impossible.

## Status and roadmap

| Area | Today | Next step | Plan reference |
| --- | --- | --- | --- |
| Quote verification | Done: DCAP, measurements, DEBUG, REPORTDATA, nonces; KMS and clients | — | Chunk 9 |
| Guest image | Stock Ubuntu, root SSH | Reproducible UKI with dm-verity root, no SSH | Chunk 9 (remaining) |
| Firmware trust | Learned at deploy | Google launch endorsements; accept any endorsed MRTD | New |
| RTMR0 | Pinned raw value | Replay the event log; check events | New |
| TCB policy | Status only, standard collateral, fetched per quote | Advisory allowlist, minimum evaluation number, early track, cached collateral, recovery playbook | New |
| Cloud binding | None | FMSPC/PPID pinning or GCP host evidence | New |
| KMS | One process on an ordinary VM | KMS in a TD; then threshold release by an attestor quorum | Signet integration |
| Shared keys | One epoch, never rotated | Epoch rotation; forward secrecy for history | Open question |
| Settlement | Not built | k-of-n replica signatures on checkpoints | Settlement chunk |
| Multi-vendor | TDX only | Key shares across TDX and SEV-SNP | Later |
| Side channels | Not addressed | Measure what a block's processing leaks; batch-level padding | Later |

## Open questions

- [ ] Privacy lifetime: how long must an order stay secret? This sets epoch rotation and whether old epoch keys are destroyed or escrowed for auditors.
- [ ] Settlement threshold: how many replica signatures (k of n) must a checkpoint carry, and must they span zones or vendors?
- [ ] Grace window after a TCB recovery: how long do we accept platforms that are one recovery behind?
- [ ] Cloud binding: pin FMSPC/PPID ourselves, or rely on Google Cloud Attestation (which makes Google the verifier)?
- [ ] Guest image: build our own (mkosi, UKI, dm-verity) or start from dstack and accept its GCP compromises?
- [ ] Does Google run C3 TDX in cryptographic-integrity mode, and on which TDX module version?
- [ ] Should auditors replay the log inside a TD, so order contents stay "visible only inside attested TDs"?
- [ ] Multi-vendor: is SEV-SNP (or a second cloud) worth its complexity for key release, given both share the physical-attack class?

## Glossary

- **TD (trust domain):** a TDX-protected VM.
- **TDX module:** Intel-signed software that manages TDs on behalf of the hypervisor. Its version is reported as TEE TCB SVN.
- **MRTD:** measurement of the TD's initial memory, which on GCP is Google's firmware.
- **RTMR0–3:** runtime measurement registers, extended during boot (0–2) and by the guest (3).
- **REPORTDATA:** 64 bytes the TD chooses and the quote signs; we put a hash of the TD's fresh keys and a nonce there.
- **Quote:** the signed attestation report; verified with Intel collateral.
- **Collateral:** Intel's TCB information, quoting-enclave identity and revocation lists, each valid for about 30 days.
- **PCK / PCE:** the per-platform provisioning certification key and the enclave that holds it; the root of a platform's quotes.
- **FMSPC / PPID:** identifiers of a platform's model and of an individual platform, carried in its PCK certificate.
- **TCB-R (TCB recovery):** an Intel update that raises the minimum patched level; counted by `tcbEvaluationDataNumber`.
- **UKI:** unified kernel image: kernel, initrd and command line signed and measured as one file.
- **dm-verity:** a Linux mechanism that checks every block of a read-only filesystem against a root hash.
- **KMS:** our key-management service, which releases keys to attested TDs.

## References

Intel:

- [I1] Intel, *More Information on Encrypted Memory Frameworks* (updated Oct 27, 2025). https://www.intel.com/content/www/us/en/developer/articles/news/more-information-encrypted-memory-frameworks.html
- [I2] Intel Security Announcement 2025-10-28-001 (TEE.fail). https://www.intel.com/content/www/us/en/security-center/announcement/intel-security-announcement-2025-10-28-001.html
- [I3] Intel, *Linux TDX guest hardening: security specification*. https://intel.github.io/ccc-linux-guest-hardening-docs/security-spec.html
- [I4] Intel Trust Authority, *Platform TCB* and *EAT profile*. https://docs.trustauthority.intel.com/main/articles/articles/ita/concept-platform-tcb.html , https://portal.trustauthority.intel.com/eat_profile.html
- [I5] Intel PCS API documentation (`update=early|standard`). https://api.portal.trustedservices.intel.com/content/documentation.html ; Intel, *Trusted Computing Base Recovery*. https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/best-practices/trusted-computing-base-recovery.html
- [I6] Intel, *SGX attestation technical details* (advisories under SW hardening). https://www.intel.com/content/www/us/en/security-center/technical-details/sgx-attestation-technical-details.html
- [I7] Intel TDX Enabling Guide, *Infrastructure setup* (collateral expiry, caching). https://cc-enabling.trustedservices.intel.com/intel-tdx-enabling-guide/02/infrastructure_setup/
- [I8] dcap-qvl issue #125 (`is_valid` semantics). https://github.com/Phala-Network/dcap-qvl/issues/125

Google Cloud:

- [G1] *Verify Confidential VM firmware*. https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/verify-firmware
- [G2] *Attestation overview*. https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/attestation-overview
- [G3] google/gce-tcb-verifier. https://github.com/google/gce-tcb-verifier
- [G4] TDX measured boot and the RTMR–PCR mapping. https://mahaocheng.me/blog/2025/tdx-measure-boot/
- [G5] google/go-eventlog `ccel`. https://pkg.go.dev/github.com/google/go-eventlog/ccel
- [G6] cohere-ai/cloud-api-adaptor PR #97 (MRTD and RTMR0 change with GCP firmware). https://github.com/cohere-ai/cloud-api-adaptor/pull/97
- [G7] *Live migration and Confidential VMs*. https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/troubleshoot-live-migration
- [G8] Dstack-TEE/dstack, and issue #1296. https://github.com/Dstack-TEE/dstack ; Confidential Containers, *Building trust into OS images*. https://confidentialcontainers.org/blog/2024/03/01/building-trust-into-os-images-for-confidential-containers/
- [G9] *Confidential Space overview*. https://docs.cloud.google.com/confidential-computing/confidential-space/docs/confidential-space-overview
- [G10] *Google Cloud Attestation*. https://docs.cloud.google.com/confidential-computing/docs/attestation

Physical attacks:

- [P1] Chuang et al., *TEE.fail* (IEEE S&P 2026). https://tee.fail/
- [P2] *WireTap* (ACM CCS 2025), coverage. https://thehackernews.com/2025/10/new-wiretap-attack-extracts-intel-sgx.html
- [P3] De Meulemeester et al., *Battering RAM* (IEEE S&P 2026). https://batteringram.eu/
- [P4] *DDRop* (ACM CCS 2026), coverage only. https://thehackernews.com/2026/09/new-ddrop-attack-breaks-intel-tdx-and.html
- [P5] Flashbots, *Mind the gap: proof of cloud*. https://writings.flashbots.net/mind-the-gap-tee-poc ; https://arxiv.org/pdf/2510.12469

Side channels and reviews:

- [S1] Wilke, Sieck, Eisenbarth, *TDXdown* (ACM CCS 2024). https://uzl-its.github.io/tdxdown/ ; INTEL-SA-01099. https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-01099.html
- [S2] Rauscher et al., *TDXploit* (USENIX Security 2025). https://www.usenix.org/conference/usenixsecurity25/presentation/rauscher
- [S3] Schlüter et al., *Heckler* (USENIX Security 2024). https://ahoi-attacks.github.io/heckler/
- [S4] Google and Intel, *Intel TDX module 1.5 security review* (Feb 2026); INTEL-SA-01397. https://services.google.com/fh/files/misc/intel_tdx_1.5-full_report.pdf , https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-01397.html
- [S5] Hornetz et al., *TDXRay* (IEEE S&P 2026). https://tdxray.cpusec.org/
- [S6] Google and Intel, *Intel TDX security review* (Apr 2023). https://services.google.com/fh/files/misc/intel_tdx_-_full_report_041423.pdf

Research compiled Oct 4, 2026. Items marked as news coverage only (DDRop, WireTap figures) and the per-zone firmware explanation are not independently confirmed.
