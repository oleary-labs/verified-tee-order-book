# Verified TEE Order Book — Trust Assumptions

Oct 4, 2026 (updated Oct 5, after chunk 9) · Paul O'Leary

This document says what the order book guarantees, who and what each guarantee depends on, and what happens when one of those parties is compromised. It is written for readers outside the team, including partners and auditors. It describes the system as it runs today (the chunk 9 testnet on GCP) and the system we intend to ship, and it marks clearly which is which.

Companion documents: the [design doc](verified-tee-order-book-design.md) (how the system works), the [operations doc](verified-tee-order-book-operations.md) (how it behaves when run), the [implementation plan](verified-tee-order-book-implementation-plan.md), the [key custody proposal](verified-tee-order-book-custody.md) (replacing the KMS) and the [KMS node design](research-kms-node-design.md) (how custodians are built). This doc describes the system as deployed today, with one KMS; the custody design changes several rows below once built.

## Summary

The order book runs its matching engine inside Intel TDX trust domains (TDs) on Google Cloud. Notaries order encrypted input; TDs decrypt it, match, and sign the results; a key-management service (KMS) gives decryption keys only to TDs whose hardware quote shows approved code.

Two kinds of guarantee rest on different foundations:

- **Integrity of ordering and availability** (no one can reorder finalized input or forge a block) rests on signatures and on more than two-thirds of notary voting power being honest. It does not depend on TDX.
- **Privacy of orders, and integrity of outputs** (fills, balances and state commitments are what the approved code computed) rest on TDX: on Intel's hardware and attestation keys, on the TD running exactly the approved software, and on the KMS releasing keys only to such TDs.

The second foundation is the weaker one, and most of this document is about it. The short version:

> **Today (testnet, chunk 9)**
> - Real TDX quotes are verified end to end by the KMS and by clients: Intel DCAP collateral, DEBUG refused, and the report data bound to the TD's keys.
> - TDs run a locked, reproducible image: a unified kernel image booted directly by Google's firmware, with a read-only dm-verity root, and no SSH, getty or shell. Two independent builds are bit-identical.
> - Every register is accounted for:
>     - Firmware (MRTD) is accepted by Google's signed endorsement.
>     - RTMR0 (firmware configuration) and the image (RTMR1–3) are approved only after a TD's event log is checked against the build.
> - TCB rules use Intel's latest TCB evaluation, with reviewed advisories only. GCP hosts not yet patched to Intel's August 2026 recovery are accepted under a dated exception.
> - **Operators can't log into a TD.** But they run the KMS and approve images, so they are still trusted for privacy.
> - One KMS process on an ordinary VM holds every long-lived secret.
> - Every TD shares the same epoch, snapshot and blinding keys, and they never rotate.
> - Host provenance (built; verified live on GCP Oct 16): the KMS and custodians accept a TDX quote only from a host in Google's registry, launched in our project, and clients accept a TD only with a registered output key it proves it holds ([provenance doc](verified-tee-order-book-provenance.md)). A forged quote then needs an attestation key from a Google host, which means physical access inside Google: the trust in Google we already state.
>
> **Target (production)**
> - Measurements published per release, so anyone can rebuild the image and compare.
> - Threshold key release by an attestor quorum, with key epochs that rotate.
> - A TCB recovery playbook, and collateral served by a PCCS or the KMS.
> - k-of-n replica signatures on anything settlement acts on, so one broken TD is not enough.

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
| TD guest OS and image | Isolating the TD's keys and code | A guest vulnerability reachable from the host (device drivers, the data disk's filesystem, metadata) | Locked image with no way in; see [The guest is in the TCB](#the-guest-is-in-the-tcb) |
| Host / cloud (Google) | Availability; physical security of its datacenters; the firmware it loads (MRTD) | Drop or delay I/O, read disk and network, restart or stop TDs, observe side channels, rewrite instance metadata | TLS terminated in the TD, encrypted snapshots, attestation on every restart, firmware accepted only with Google's endorsement |
| Intel | TDX hardware and module; the attestation root of trust; TCB status | Revocations or recoveries invalidate quotes; a flaw in TDX breaks every TD | TCB policy; multi-vendor TEEs (later) |
| KMS / attestors | Code approval and key release | **Today:** a single process holds every secret | Threshold release by a custody set (target; designed in the [KMS node design](research-kms-node-design.md), in progress) |
| Operators | Deploying approved code and policy | **Today:** root on every VM except the TDs, including the KMS; approving images | See [Operator trust](#operator-trust) |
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
  BOOT[Our UKI: kernel, initrd, cmdline with the dm-verity root hash] -->|RTMR1–2| Q
  Q --> V[Verifier: KMS or client<br/>dcap-qvl + Intel collateral + our policy]
  COL[Intel PCS collateral<br/>TCB info, QE identity, CRLs] --> V
```

A verifier accepts a quote when all of these hold:

1. The quote's signature chains to Intel's root, and nothing on the chain is revoked (Intel CRLs).
2. The platform's TCB level, the TDX module's version and the quoting enclave's identity map to an accepted status under current collateral.
3. The firmware is approved (MRTD endorsed by Google, RTMR0 approved), and so is the image (RTMR1–3).
4. The TD attributes are acceptable: DEBUG off (the whole low byte, bits 0–7, which Intel reserves for debug features), not migratable, `SEPT_VE_DISABLE` set.
5. REPORTDATA equals the binding the verifier expects (below).

Items 1 and 2 are Intel's; 3 to 5 are ours. Our verifier is [dcap-qvl](https://docs.rs/crate/dcap-qvl/latest) plus `attest::verify` (`crates/attest/src/lib.rs`).

### Measurements on GCP

| Register | Holds | Who controls it | How we check it |
| --- | --- | --- | --- |
| MRTD | Google's TDVF/OVMF firmware, as loaded | Google | Google's signed launch endorsement lists it |
| RTMR0 | Firmware configuration: TD HOB, ACPI tables, boot and Secure Boot variables | Google (host VMM) | Approved per value, after checking that its events are firmware configuration only. Target: check each event |
| RTMR1 | The boot disk's GPT, and the EFI application the firmware loads: our UKI | Our image | Approved per image after the event log shows exactly the built GPT and the UKI's Authenticode digest |
| RTMR2 | systemd-stub's measurements of each UKI section: kernel, initrd, command line (with the dm-verity root hash), OS release | Our image | Each (name, content) pair must match a section of the built UKI |
| RTMR3 | Free for the guest | Nobody: nothing extends it | Must be zero |

The mapping of RTMR0–2 follows the UEFI confidential-computing mapping of TPM PCRs [G4]. The firmware's event log is at `/sys/firmware/acpi/tables/data/CCEL` and can be replayed to rebuild RTMR0–2 [G1][G5].

**Observed:** the TD in us-central1-c reports a different MRTD (`f21e6b48…`) and RTMR0 from the TDs in zones a and b (`c1ee9c16…`), on the same machine type and image. Both are Google firmware builds with valid endorsements, so a staged per-zone rollout is the likely cause, though Google does not document one. MRTD measures Google's firmware and RTMR0 the configuration its host supplies, so neither says anything about our image. RTMR1 and RTMR2 are identical on all three TDs.

Google publishes a signed launch endorsement for each TDX firmware build, under `gs://gce_tcb_integrity/ovmf_x64_csm/tdx/`, signed by its GCE-cc-tcb-root certificate [G1][G3]. TDs staple the endorsement for their MRTD to their evidence, and `attest` verifies the RSA-PSS chain to the pinned root. That turns "the firmware we happened to see" into "firmware Google signed". It also keeps a TD that host maintenance restarts onto newer firmware from being locked out: TDX VMs on GCP can't be live-migrated, so maintenance stops and restarts them [G7]. RTMR0 still has to be approved for each new firmware build.

**One event log** (td-0, fully explained; 33 events, replaying exactly to the quoted RTMR0–2):

| Register | Events |
| --- | --- |
| RTMR0 | 2 firmware tables, 5 Secure Boot variables, 3 ACPI data, BootOrder and 3 boot entries, separator |
| RTMR1 | "Calling EFI Application from Boot Option", separator, the GPT, one EFI application (our UKI), ExitBootServices ×2 |
| RTMR2 | Six (name, content) pairs from systemd-stub: `.linux .osrel .cmdline .initrd .uname .sbat` |

Nothing else ran or was measured: no shim, no GRUB, no command line from the firmware, no credentials, add-ons or extensions from the ESP. systemd 259 measures each of those into the TDX registers (not only the vTPM) if it loads them, so any of them would show up as an unexplained event and the TD would not be approved.

### The guest is in the TCB

Attestation proves what *booted*. Everything that runs afterwards with enough privilege is trusted too. Until chunk 9 that was the weakest link: TDs ran a stock Ubuntu image with an unmeasured root filesystem and root SSH for operators. They now run a locked image (`deploy/image`):

- **What it is:** Ubuntu 26.04 from a fixed package snapshot, built with mkosi, booted by Google's firmware directly as one 50 MB unified kernel image (UKI).
- **What's measured:** the UKI carries the kernel, the initrd and the command line, and the command line carries the dm-verity root hash of a read-only erofs root that holds our binary. So RTMR1–2 cover every byte that runs. The runtime /var is a tmpfs, and nothing is overlaid on the root (no system or configuration extensions).
- **No way in:** no sshd, getty, debug, emergency or rescue shell; root is locked; logs go to the serial console, which the host can read anyway and which carries nothing secret. As defence in depth, the kernel runs with `lockdown=confidentiality`, which blocks userspace access to kernel memory.
- **Reproducible:** two independent builds produce identical bytes, so anyone can rebuild an image and compare its measurements.

What remains:

| Gap | Effect | Fix |
| --- | --- | --- |
| Untrusted inputs from the host | The TD reads its role, peers and the KMS key from GCE metadata, and mounts a data disk (ext4, made at first boot) for snapshots and its collateral cache. The peers file also sets the committee's size, so a host could point a TD that has the real keys at a committee it controls and replay clients' ciphertexts through a forged log, probing hidden limit prices from the fills. **Closed (Oct 16):** the TD's quote binds a digest of its trust roots (chain, genesis committee and producers, genesis state, key source), and the KMS, custodians and clients each refuse roots other than their own (`Devnet::trust_roots`, `attest::td_report_data`). What remains is availability, and a crafted filesystem, which exercises the kernel's ext4 parser | Drop the filesystem for raw, authenticated snapshot storage |
| Guest kernel hardening is Ubuntu's defaults | Exposure to attacks through untrusted host inputs (MMIO, port I/O, virtio, ACPI) and to Heckler-style injected interrupts [S3] | Track Intel's guest-hardening guidance [I3]; keep the kernel current; minimal drivers |

Several projects ship the same pattern: dstack, Confidential Containers' podvm images, and Google's Confidential Space (a hardened image with dm-verity and SSH disabled in production) [G8][G9]. Unlike dstack on GCP, which checks the vTPM's PCRs, we check the TDX registers, since the vTPM is likely provided by the host.

### Attestation in this system

Two verifiers check quotes, with the same code (`attest::verify`) and the same policy file:

**KMS, at TD boot** (`crates/devnet/src/kms_role.rs`):

1. The TD asks the KMS for a nonce. Nonces are random, single-use and expire after 60 seconds.
2. The TD generates its output signing key, a TLS key and certificate, and a one-time wrapping key. It asks for a quote with `REPORTDATA = binding("vtob/v1/td-boot", output_key, tls_cert, wrap_key, nonce)`, through configfs-tsm. It staples Intel collateral (early track, cached for a day), Google's endorsement of its firmware, and its event log.
3. The KMS verifies the quote and policy, and checks REPORTDATA against the keys presented.
4. On success it seals the epoch, snapshot and blinding keys to the wrapping key (HPKE), and signs a registration of the output key with its measurement.

**Client, at session start** (`crates/session/src/lib.rs`): the TD sends its quote over TLS 1.3. REPORTDATA binds the TLS certificate, so the client knows the session ends in the TD that quoted.

**Replicas, when comparing commitments** (`crates/devnet/src/td_role.rs`): each TD sends its signed commitments with its KMS registration. Peers accept a commitment only from an output key the KMS registered.

The policy (`deploy/ansible/templates/policy.json.j2`) holds:

- firmware: any Google-endorsed MRTD, and the approved RTMR0 values;
- the approved images (RTMR1–3);
- the TCB rules: statuses, reviewed advisories, the minimum TCB evaluation, and the dated OutOfDate exception;
- `allow_debug: false` (migratable TDs, and TDs without `SEPT_VE_DISABLE`, are refused regardless), and no mock attestor.

RTMR0 values and images enter it only through `vtob-devnet approve` (`deploy/ansible/playbooks/approve.yml`). That tool fetches the evidence the KMS kept for each TD and checks it:

1. The quote and the TCB rules.
2. Google's endorsement of the firmware.
3. The event log replays to the quoted registers.
4. RTMR1–2 hold exactly the built image's GPT, UKI and UKI sections, and RTMR3 is zero.
5. RTMR0 holds firmware configuration only.

What passes is recorded, with a note, in `deploy/ansible/approved.json`, which is committed as the record of what was approved and why. A first deploy of a new image therefore has the KMS refusing the TDs ("Image") until the operator runs the approval.

**TD attributes, checked on real GCP quotes** (the test fixture, and all three TDs on the locked image): only bit 28 is set (`SEPT_VE_DISABLE`). DEBUG is off and the TD is not migratable. That matters, because the most severe finding of the 2025 Google–Intel review, CVE-2025-30513, lets a host flip a *migratable* TD into debug mode [S4]. The policy now enforces all three: DEBUG is refused unless a (local-only) policy allows it, a migratable TD is always refused, and `SEPT_VE_DISABLE` is required (`attest::check_attributes`).

The TDX module reports major version 1, SVN 15 on every host, and Intel rates that module UpToDate on both collateral tracks. The OutOfDate rating of two hosts (below) comes from their CPU microcode level, not the TDX module.

### TCB status and recovery

Intel rates each platform against its current TCB information. The statuses, and what we do with them:

| Status | Meaning [I4] | Our policy today | Target |
| --- | --- | --- | --- |
| UpToDate | Latest patches, no known advisories apply | Accept, with collateral from evaluation 22 or later | Same, the minimum raised after each recovery |
| SWHardeningNeeded | Patched, but some advisories need mitigation in the TD's own software | Accept only if every listed advisory is on the reviewed list (empty today) | Same |
| ConfigurationNeeded, ConfigurationAndSWHardeningNeeded | Platform configuration needed (e.g. hyper-threading) | Refuse | Refuse unless reviewed per advisory |
| OutOfDate, OutOfDateConfigurationNeeded | Not patched to the latest TCB recovery | Refuse, except OutOfDate under a dated exception listing its advisories (below) | Same, with alerts |
| Revoked | The PCK certificate is revoked | Refuse | Refuse |

**Why the early track matters.** Intel publishes a TCB recovery (TCB-R) about twice a year, and the `tcbEvaluationDataNumber` in the collateral counts them. Intel's PCS serves two tracks: `early`, updated on the day of disclosure, and `standard` (the default), updated "commonly 12 months after public disclosure" [I5]. On standard collateral, a platform without the latest fixes still reports `UpToDate`. Before chunk 9 we fetched the standard track: evaluation 20 (August 2025), although recoveries 21 (February 2026) and 22 (August 2026) were out. TDs now fetch the early track, and the policy requires evaluation 22 or later.

**What that showed.** Evaluated against recovery 22, two of our three GCP hosts (td-0 and td-1, zones a and b) rate **OutOfDate**. They are missing microcode fixes for INTEL-SA-01439 (CVE-2026-20898, privileged local privilege escalation, CVSS 8.5) and INTEL-SA-01442 (CVE-2026-20713 and CVE-2026-20901, CVSS 4.5 and 4.0). INTEL-DOC-10003 marks a non-security SVN change. The third host (td-2, zone c) rates UpToDate. Both advisories need a privileged attacker on the host, which is the attacker TDX is meant to stop, so they matter. The testnet accepts exactly these three IDs on OutOfDate platforms until **November 9, 2026** (90 days after the recovery), recorded in `deploy/ansible/group_vars/all.yml`. After that date, an unpatched host's TD gets no keys.

**Advisories are checked.** Every advisory ID on an accepted status must be on a reviewed list, either the policy's own or the OutOfDate exception's. Under `SWHardeningNeeded`, Intel can't know whether our software carries the mitigation, so we decide per advisory [I6].

Other collateral rules:

- Collateral expires: every piece has a `nextUpdate`, currently 30 days after issue [I7]. dcap-qvl refuses expired collateral, so verification fails closed, which is right.
- Each TD caches collateral on its data disk for a day: a restart quoted in 46 ms against 1,072 ms when fetching. Intel's terms ask production systems to cache collateral (a PCCS or our own cache) rather than fetch it on demand [I7]. The target is a PCCS, or the KMS supplying collateral, refreshed daily and on each TCB-R day, with an alert a week before expiry.
- dcap-qvl's `TcbStatus::is_valid()` accepts everything except `Revoked` [I8]. We compare status strings ourselves and must keep doing so.

**TCB recovery playbook (to write).** When Intel publishes a recovery:

1. Raise `min_tcb_evaluation`.
2. List which of our TDs' platforms drop to `OutOfDate`, and review their advisories.
3. Decide the grace window and record it as an `out_of_date` exception.
4. Open a deadline with Google for the patch.
5. Rotate keys if an advisory allowed key extraction.

August 2026's recovery was handled this way by hand.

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

1. **A forged quote need not come from Google.** An attacker who extracts an attestation key from *any* 4th- or 5th-generation Xeon they own can forge quotes claiming our exact measurements, and our policy would accept them. Today the KMS has one defense against this, and it is incidental: it is reachable only inside our VPC. Clients have none: a forged quote passes their check, so a network attacker who can redirect a client's connection could collect its orders. **Fix (built; verified live on GCP Oct 16):** accept TDX only from vetted providers, each with a provenance check, without binding the system to one cloud ([provenance doc](verified-tee-order-book-provenance.md)). For GCP, every verifier looks up the PPID from the quote's PCK certificate in Google's host registry, which lists every Google TDX host and no one else's, and checks `MR_OWNER` against our project. A forger's quote carries its own platform's PPID, which Intel signed and nobody can alter, so it fails. Clients inherit the check: they accept a TD only with an output key registered by the KMS or custodians, and only if the TD signs this connection with that key. Other providers are added through policy the same way. Threshold key release limits the damage of a single forged quote, and TD operator tickets mean an approved image alone doesn't get keys.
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
| Code execution inside a TD (a guest exploit) | As one compromised TD above. There is no login: an attacker needs a vulnerability reachable from the host | As above | That replica |
| Physical access to one GCP host | That TD's memory, and possibly the platform's attestation key | Forge quotes and commitments for that platform | Yes |
| An attestation key from any Xeon (TEE.fail) | Blocked: its PPID isn't in Google's host registry, so the KMS and custodians refuse it, and clients refuse a TD without a registered output key it holds (provenance doc; verified live on GCP) | Blocked, likewise | — |
| KMS host | **Today:** every key, all history | **Today:** register any output key. **Target:** needs a quorum of attestors | TDs can't boot (running TDs continue) |
| Operator (Ansible, GCP project owner) | **Today:** yes, through the KMS (its disk holds every key) or by approving a malicious image. Not by logging into a TD | **Today:** yes, the same ways | Yes |
| Sequencer | No (ciphertext only; arrival metadata yes) | No | Delay or censor; clients fall back to notaries |
| Up to 1/3 of notary voting power | No | No | No |
| More than 1/3 | No | No | Yes: halt |
| More than 2/3 | No | Can finalize a block that skips or reorders available batches; cannot forge orders | Yes |
| Intel (or Intel's keys) | Yes, through forged quotes | Yes | Yes |
| Google firmware (malicious MRTD build) | Only a build Google signed an endorsement for | Same | Yes |
| Relay | No | No (frames are checked against `market_data_hash`) | Market data only |
| Gateway (devnet only) | Its accounts' orders | Trades on its accounts | Its users |

## Operator trust

Today the operators are still trusted for privacy, but no longer through the TDs. Anyone who can run the Ansible playbooks, or who owns the GCP project, can:

- SSH to every VM except the TDs, as a passwordless-sudo user through IAP, including the KMS, and read the KMS's secrets from its disk;
- approve an image (`approve.yml`) and restart the KMS with the new policy, which would release keys to any image they built;
- rewrite a TD's metadata or stop it (availability only: a TD configured with other trust roots gets no keys and no clients).

They can't log into a TD, read its memory, or change what it runs without the change showing in its measurements. A malicious image would have to be approved, and an auditor rebuilding the image from the commit would get different measurements from the ones recorded in `approved.json`.

This is acceptable for a testnet whose operators also wrote the code. The production target removes the rest:

| Today | Target |
| --- | --- |
| Policy is a file the operator writes and the KMS reads | Policy changes are signed by an attestor quorum; the TD and clients check the signature |
| Images built on our VMs, measurements in our repo | The same builds, plus published measurements per release that anyone can reproduce |
| KMS is a process on our VM | Threshold key release: no single operator holds a key |
| One cloud project, one operator | Notaries and attestors run by independent organizations |

Even at the target, the operator controls availability (they can stop VMs) and the release pipeline. Reproducible builds and published measurements make a malicious release detectable, not impossible.

## Status and roadmap

| Area | Today | Next step | Plan reference |
| --- | --- | --- | --- |
| Quote verification | Done: DCAP, DEBUG, REPORTDATA, nonces; KMS and clients | — | Chunk 9 |
| Guest image | Done: reproducible UKI, dm-verity root, no way in; approved from the event log | Publish measurements per release; pin the KMS identity | Chunk 9 |
| Firmware trust | Done: Google launch endorsements | — | Chunk 9 |
| RTMR0 | Approved per value after an event-log check | Check each event (Secure Boot state, boot entries) | New |
| TD attributes | Done: DEBUG and migratable TDs refused, `SEPT_VE_DISABLE` required | — | Chunk 9 |
| TCB policy | Done: early track, minimum evaluation, reviewed advisories, dated exception, a day's cache | PCCS or KMS-supplied collateral; recovery playbook | Chunk 9 |
| Cloud binding | Built: Google's host registry by PPID, `MR_OWNER` bound to our project, clients require a registration and possession proof ([provenance doc](verified-tee-order-book-provenance.md)) | Live check on GCP; other providers through policy | Provenance |
| KMS | One process on an ordinary VM | KMS in a TD; then a threshold custody set, separate from the notaries ([custody doc](verified-tee-order-book-custody.md)) | Signet integration |
| Shared keys | One epoch, never rotated | Epoch rotation; forward secrecy for history | Open question |
| Settlement | Not built | k-of-n replica signatures on checkpoints, vault limits, an escape hatch ([settlement doc](verified-tee-order-book-settlement.md)) | Settlement chunk |
| Multi-vendor | TDX only | Key shares across TDX and SEV-SNP | Later |
| Side channels | Not addressed | Measure what a block's processing leaks; batch-level padding | Later |

## Open questions

- [x] Privacy lifetime: epoch keys are retained, as threshold shares held by custodians, for a regulatory retention period, so history can be replayed inside attested TDs; then erased (see the [custody doc](verified-tee-order-book-custody.md)). The retention period itself is open.
- [ ] Settlement threshold: how many replica signatures (k of n) must a checkpoint carry, and must they span zones or vendors?
- [ ] Grace window after a TCB recovery: how long do we accept platforms that are one recovery behind? The testnet uses 90 days.
- [x] Cloud binding: neither. We verify the quote ourselves and look its PPID up in Google's public host registry; pinning PPIDs ourselves would lag Google's fleet, and FMSPC names a model, not a host ([provenance doc](verified-tee-order-book-provenance.md)).
- [x] Guest image: our own (mkosi, UKI, dm-verity), built in chunk 9.
- [ ] Does Google run C3 TDX in cryptographic-integrity mode, and on which TDX module version?
- [ ] Should auditors replay the log inside a TD, so order contents stay "visible only inside attested TDs"?
- [ ] Multi-vendor: is SEV-SNP (or a second cloud) worth its complexity for key release, given both share the physical-attack class?

## Glossary

- **TD (trust domain):** a TDX-protected VM.
- **TDX module:** Intel-signed software that manages TDs on behalf of the hypervisor. Its version is reported as TEE TCB SVN.
- **MRTD:** measurement of the TD's initial memory, which on GCP is Google's firmware.
- **RTMR0–3:** runtime measurement registers, extended by the firmware and boot chain (0–2) and free for the guest (3; unused on our image, so zero).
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
