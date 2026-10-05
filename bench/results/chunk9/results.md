# Chunk 9 results: TDX, attestation and KMS

Oct 5, 2026. Recorded with the commit that adds this file.

**Where:** GCP project `oleary-labs-vtob`, us-central1. TDs on c3-standard-4 Intel TDX confidential VMs (Sapphire Rapids, FMSPC `00806f050000`) in zones a, b and c. Notaries, sequencer, KMS, relay and gateway on e2-standard-2. TDX overhead on two c3-standard-4 VMs, one TDX and one not, in us-central1-a. Rust 1.97.1, release profile.

**What was built.**

- **`attest`:**
  - configfs-tsm quotes, with REPORTDATA binding the TD's output key, TLS certificate, a one-time wrapping key and the KMS's nonce.
  - Evidence that carries everything a verifier needs offline: Intel collateral (early track, cached for a day), Google's launch endorsement of the firmware, and the CC event log.
  - Verification with `dcap-qvl` and our own policy:
    - approved firmware: an MRTD Google endorses or one listed outright, plus an approved RTMR0;
    - an approved image: RTMR1–3;
    - TCB rules: TCB statuses, reviewed advisories, a minimum TCB evaluation number, and a dated exception for platforms one recovery behind;
    - TD attributes: no DEBUG, not migratable, `SEPT_VE_DISABLE` set (added after the GCP runs; the deployed KMS predates it);
    - the expected report data.
  - Google endorsements are verified in Rust: the RSA-PSS chain to the pinned GCE-cc-tcb-root, and the signed list of MRTDs.
  - Helpers to parse and replay the event log, and to compute Authenticode and GPT-event digests.
- **KMS** (`crates/devnet/src/kms_role.rs`):
  - single-use nonces, policy checks, and keys sealed to the TD's wrapping key;
  - signed registrations of output keys;
  - keeps each TD's latest evidence for operators.
- **Clients:** sessions verify the TD's quote, bound to the TLS certificate, under the same policy. The gateway trusts a replica's feed frames only after an attested session to it.
- **The locked TD image** (`deploy/image`):
  - Ubuntu 26.04 from a pinned snapshot, built with mkosi 27.1 and a tools tree pinned to the same snapshot;
  - booted directly by Google's firmware as one 50 MB unified kernel image;
  - a read-only erofs root under dm-verity, whose root hash is in the UKI's command line;
  - no sshd, getty, shell, debug shell, emergency or rescue shell, or system extensions; root is locked;
  - configuration from GCE metadata, snapshots on a separate data disk, logs to the serial console.
- **Deployment** (`deploy/ansible`):
  - `image.yml` builds the image on two VMs and requires identical bytes.
  - `deploy.yml` recreates TD VMs from the image.
  - `approve.yml` approves a firmware configuration or image only after checking a TD's evidence end to end.
  - `bench.yml` measures TDX overhead on throwaway VMs.

## Gates

| Gate | Result | Evidence |
| --- | --- | --- |
| Reproducibility | **Pass** | `image.yml` builds on edge-0 and seq-0, each from scratch (toolchain, tools tree, package downloads). For three commits the two builds were bit-identical: disk, UKI, verity root hash and GPT (table below). The running TDs' event logs show exactly the built UKI's Authenticode digest and GPT in RTMR1, and the UKI's own sections in RTMR2 (below). |
| Negative policy tests | **Pass** | `crates/attest/tests/policy.rs`, on a real GCP quote, and the KMS unit test. Refused: a modified binary or image (RTMR1–3), firmware neither endorsed nor approved, another zone's endorsement, an unapproved RTMR0, a TCB status outside policy, an unreviewed advisory, collateral older than the minimum evaluation, an OutOfDate platform after its exception's deadline, DEBUG, a migratable TD, a TD without `SEPT_VE_DISABLE`, a REPORTDATA mismatch, mock evidence under a real policy, a tampered quote or collateral, expired collateral, a reused or unknown nonce. Live: the KMS refused the TDs on a new image ("Image") until `approve.yml` approved it. |
| Restart in TDX | **Pass** | Reset td-0's VM under load. It booted, attested, restored its snapshot from the data disk at height 600, caught up and served 11.6 s after the kernel started, with the same commitments (agreement digest) as td-1 and td-2. |
| Clients | **Pass** | `crates/session/tests` refuse a TD whose quote fails policy. On GCP, the gateway's sessions verify real TDX quotes under the deployed policy, and it rejected feed frames from replicas it hadn't yet attested (46 at start-up, none after). |

### Reproducibility

| Commit | Image | disk.raw (SHA-256) | UKI (SHA-256) | verity root hash |
| --- | --- | --- | --- | --- |
| fe67b45 | vtob-td-fe67b457df2f | `8700f84c…883b` | `cef206d4…8fa0` | `e260d226…2b2d` |
| 3f5a5ea | vtob-td-3f5a5ead9cda | `68fc3693…6a03` | `f1c2dec8…f535` | `c3773a97…b56d` |

The first was also built a third time by hand, in another directory on edge-0, with the same result.

### What a TD's boot measures

One event log, td-0, image fe67b45 (33 events; it replays exactly to the quoted RTMR0–2):

| Register | Events | Explained by |
| --- | --- | --- |
| MRTD | Google's firmware | Google's signed endorsement (svn 2); two builds seen: `c1ee9c16…` in zones a and b, `f21e6b48…` in zone c |
| RTMR0 | 2 handoff/firmware-blob tables, 5 Secure Boot variables, 3 ACPI data, BootOrder and 3 boot entries, separator | Firmware configuration only; one value per firmware build, approved with a note of its contents |
| RTMR1 | "Calling EFI Application from Boot Option", separator, the boot disk's GPT, **one EFI application**, ExitBootServices (2) | The GPT event equals the built disk's; the application's Authenticode digest equals the built UKI's (`640839f0…`) |
| RTMR2 | 12 events: systemd-stub's (name, content) pairs for `.linux .osrel .cmdline .initrd .uname .sbat` | Each name is UTF-16 in the event and hashed as ASCII plus NUL; each content digest equals that section of the built UKI. `.cmdline` carries the verity root hash, so the whole root filesystem is covered |
| RTMR3 | none | Zero: nothing measured itself at runtime |

RTMR1 and RTMR2 were identical on all three TDs, across both firmware builds: the image's measurements don't depend on the host. Nothing else appears: no shim, no GRUB, no command line from the firmware, no credentials or extensions from the ESP. systemd 259 measures those into the TDX registers as well as the vTPM, so any of them would be unexplained events.

## Measurements

### Boot to serving (td-0, the locked image)

| Phase | First boot (fresh deploy) | Restart (VM reset) |
| --- | --- | --- |
| Kernel, initrd (dm-verity), userspace | 8.7 s | 8.1 s |
| Quote and collateral | 1,072 ms (fetched from Intel) | 46 ms (cached on the data disk) |
| KMS: nonce, verify, release | refused, retried in 10 s (image not yet approved); then 8 ms | 13 ms |
| Restore | 8 ms (genesis) | 11 ms (snapshot at height 600) |
| Catch-up, then serving | 13.5 s after service start | **3.5 s after service start** |

After a fresh deploy, the TDs replayed from genesis to the tip in a few seconds, once approved.

### TDX overhead (c3-standard-4, TDX vs not, same zone)

| Stage | Non-TDX | TDX | Change |
| --- | --- | --- | --- |
| Matching (`book-bench`, mixed, 30 s) | 2.83M ops/s | 2.70M ops/s | −5% |
| State apply / commit (`state-bench`) | 0.38M / 1.07M inputs/s | 0.40M / 1.21M | same |
| Merkle, 100k changes/s | 0.161 core | 0.153 core | same |
| HPKE open / Ed25519 verify | 97.9 / 52.6 µs | 105.6 / 54.3 µs | +3 to 8% |
| Channel-order pre-validation, 4 threads | 190k/s | 190k/s | same |
| Ordering: batch production / verify + store 3,000 tx | 807k tx/s / 1.53 ms | 787k tx/s / 1.55 ms | −2% / same |
| Recovery, 1M live orders (before replay) | 2.11 s | 2.12 s | same |
| Replay per block (20k inputs) | 182.5 ms | 178.5 ms | same |
| Feed fan-out, 100 subscribers (loopback) | 1,074 frames/s | 1,108 frames/s | same |
| Session queries, 8 / 64 clients | 110k / 115k q/s | 112k / 116k q/s | same |
| **Session query, 1 client** | **p50 23–24 µs, 35k q/s** | **p50 46–47 µs, 18k q/s** | **2× latency (both runs)** |
| Disk (pd-balanced), 2 GiB O_DIRECT | 157 MB/s | 157 MB/s | same (the disk's cap) |
| 4 KiB O_DSYNC write | 1.18 ms | 1.05 ms | same |
| TCP throughput to a peer VM, 1 / 4 streams | 20.3 / 21.8 Gbit/s | 20.0 / 21.7 Gbit/s | same |
| **TCP round trip to a peer VM, 64 B** | **p50 41 µs, p99 52 µs** | **p50 65 µs, p99 97 µs** | **+24 µs (+28 µs in another run)** |

Memory encryption and bounce buffering cost almost nothing in throughput. What TDX adds is a fixed cost per wake-up: a single client in ping-pong, or a TCP round trip, pays about 20–25 µs more. That is small against the 200 ms block target, but it adds to every hop in the order path (client, sequencer, notary, TD), which chunk 10 measures end to end.

The c3-standard-4 is slower than the Apple M4 the earlier chunks used: `state-bench` applies 0.38–0.40M inputs/s here, against 0.75–1.4M there, and replay runs 5.5 blocks/s against 17.8. Chunk 10 sizes the TD VMs from these numbers, not the M4's.

## Findings

- **GCP hosts are behind Intel's latest TCB recovery.** Against Intel's early collateral (evaluation 22, August 11, 2026), td-0's and td-1's hosts rate OutOfDate, missing the fixes for INTEL-SA-01439 and INTEL-SA-01442 (plus INTEL-DOC-10003, a non-security SVN change). td-2's host (zone c) rates UpToDate. On Intel's default "standard" collateral, which dcap-qvl fetched before this chunk, all of them looked UpToDate. The testnet accepts the two advisories until November 9, 2026 (90 days after the recovery), and records why in `group_vars/all.yml`.
- **Two Google firmware builds, both endorsed.** The MRTD difference first seen in chunk 9 part 1 (zone c) is a different Google firmware build, and both have valid Google endorsements. The policy now accepts any endorsed MRTD, so a maintenance restart onto newer firmware doesn't lock a TD out. RTMR0 still has to be approved per firmware build.
- **A notary gone for good stalled every TD.** us-central1-f had no e2 capacity to restart notary-3. A TD catching up asked a fixed notary for each missing batch and asked the same one on every retry, so a quarter of its fetches never completed, and all three TDs stopped at heights 2–4. Rotating retries alone wasn't enough: catch-up still fetched one block at a time and replayed slower than blocks were produced. Now a TD asks only notaries it is connected to and fetches 64 blocks ahead. A new chaos test (`tests/notary_gone.rs`: a notary killed for good, a TD wiped and replaying 300+ blocks) fails on the old code and passes now, replaying 316 blocks in 2.4 s. On GCP, after a fresh deploy, the TDs replayed to the tip in seconds.
- **The first UKI was 195 MB.** mkosi's default initrd carried every kernel module. Limiting it to NVMe, dm-verity and erofs brought the UKI to 50 MB and the boot to 8 s.

## What remains (outside chunk 9)

- **Binding attestation to the cloud.** A quote forged with an attestation key extracted from any Xeon (TEE.fail) would still pass. FMSPC pinning, or Google's host evidence, is next (trust doc).
- **The KMS** is still one process on an ordinary VM, holding every long-lived secret; threshold release is the next step there.
- **RTMR0** is approved per value after an event-log check. Checking it event by event (Secure Boot state, boot entries without options) would remove the per-build step.
- **Collateral** is cached per TD for a day. A PCCS, or the KMS supplying collateral, is the production shape.
