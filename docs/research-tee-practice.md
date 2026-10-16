# TEE Practice: How Other Teams Run TDX, and Where We Sit

Research note, Oct 16, 2026. Read alongside the [trust doc](verified-tee-order-book-trust.md) and [host provenance](verified-tee-order-book-provenance.md).

## Summary

We compared our TDX setup with three teams that run production or near-production TDX systems:

- **Google Confidential Space**: Google's own hardened environment for releasing secrets to attested workloads.
- **dstack (Phala)**: an open TDX framework with a TEE-based KMS and on-chain policy. It is our closest analog: it keeps secrets in the TEE, as we do.
- **ethrex (LambdaClass)**: a rollup that uses TDX as one of two provers. Its trust assumptions differ from ours, so it is summarized only.

Findings:

1. **On image lockdown and attestation policy, we are at or ahead of all three.** We already have a locked, reproducible image, no shell or guest agent, Google firmware endorsements, a strict TCB policy and host provenance.
2. **Our main remaining exposure is the same one dstack's audit found: inputs the host controls.** For us that is GCE metadata and the ext4 data disk.
3. **One concrete bug to fix now.** Our debug check tested one bit of the TD attributes; Intel reserves the whole low byte for debug. dstack's audit flagged the same bug in `dcap-qvl`. Fixed Oct 16.
4. **The bigger product decision is how much to rely on Google.** Confidential Space, our setup and dstack sit at three different points on that spectrum (see [The product decision](#the-product-decision-how-much-to-trust-google)). Our other checks (BFT ordering, deterministic replicas, threshold custody) bound how much that decision matters.

## Google Confidential Space

**What it is.** Google's managed environment for running one container that receives secrets only after attestation ([security overview](https://docs.cloud.google.com/docs/security/confidential-space)).

- **Image:** a minimal, single-purpose OS based on Container-Optimized OS. Root and OEM partitions are immutable under dm-verity; the writable partition is encrypted with ephemeral per-boot keys; tmpfs in RAM, swap disabled.
- **No way in:** sshd and OS Login masked; guest agent and OS config agent disabled; no credentials on the serial console; cloud logging off.
- **Workload measurement:** a launcher pulls the container and measures it and its configuration into a PCR. The image repository is assumed public, so containers must not hold secrets.
- **Attestation:** the **vTPM** signs the measurements. Google Cloud Attestation verifies the quote, replays the event log and issues a short-lived OIDC token.
- **Secret release:** Cloud KMS or Storage policies grant access to federated identities derived from those tokens.

**What Google is trusted for.** By Google's own description: the Compute Engine hypervisor, the vTPM, guest UEFI firmware, the attestation service, and the keys that sign vTPM quotes and OIDC tokens. Supply-chain attacks on the firmware, kernel, container runtime and workload dependencies are out of scope.

**What that means.** Confidential Space protects against the *workload operator* (a customer with admin rights on the project), not against Google. Google's hypervisor and vTPM are inside the trust boundary. This is why we verify TDX registers directly rather than vTPM PCRs (trust doc: "the vTPM is likely provided by the host").

**Lessons we already follow:** dm-verity root, no remote access, no guest agents, nothing secret on the serial console, tmpfs for runtime state.

**Lessons to adopt:**
- Encrypt any writable state with an ephemeral per-boot key, so a host-supplied disk carries no plaintext or long-lived ciphertext.
- Read configuration from the metadata server only over authenticated channels, or not at all (we read role, peers and the KMS key from metadata).

## dstack (Phala)

**What it is.** An open framework that runs containers in TDX confidential VMs, with a KMS that is itself a TEE ([chain of trust](https://docs.phala.com/phala-cloud/attestation/chain-of-trust)).

- **Image:** the dstack OS is built with Yocto (`meta-dstack`) and is reproducible from a commit.
- **Measurement:** MRTD and RTMR0–2 cover firmware, kernel and boot parameters. RTMR3 is a hash chain of application events: the full compose file (with every image pinned by digest) as `compose-hash`, and the KMS identity as `key-provider`.
- **Policy on-chain:** contracts list allowed OS images (`allowedOsImages`), allowed compose hashes per app (`allowedComposeHashes`) and allowed KMS measurements.
- **Keys:** disk, TLS and signing keys derive from KMS root keys; the KMS releases them to attested apps. The binding to a specific KMS is measured into RTMR3.
- **Platform:** runs on any TDX host, including bare metal; Phala Cloud is the managed offering.

**Their audit as our checklist.** zkSecurity audited dstack in May–June 2025 ([report](https://reports.zksecurity.xyz/reports/phala-dstack/)). Each finding, against our system:

| Finding | Severity | Our status |
| --- | --- | --- |
| OVMF built with the VMM inside the trust boundary | High | Not applicable on GCP (Google's endorsed firmware). Applies if we build firmware for bare metal |
| Terminal binaries (getty) in the production image | Medium | Done: no getty, no shells |
| qemu-guest-agent in the production image | Medium | Done: no guest agent |
| Host can pass symlinks into a shared folder the guest copies | Medium | Same class as ours: we mount a host-supplied ext4 disk. **Open** |
| Unauthenticated shared config files allow environment injection | Medium | Same class: we read role, peers and KMS key from GCE metadata, and worse than first assessed (see below). **Closed** Oct 16: the quote binds the TD's trust roots |
| Default KMS releases keys without checking the app's measurement | Medium | Done: the KMS checks measurements, firmware, TCB and report data |
| Debug check tests one bit, not the full byte (in `dcap-qvl`) | Medium | Applied to our own check too. **Fixed** Oct 16: `attest::check_attributes` refuses any of bits 0–7 |
| Container images referenced by mutable tag | Medium | Not applicable: our binary is in the dm-verity root |
| Container logs exposed to the host | Low | Our logs go to the serial console, which the host reads. Keep secrets out of logs; consider dropping logs to a minimum in production |
| Some config files not measured | Low | Check that every input affecting behavior is either measured or authenticated |
| No revocation checks in quote verification | Low | Done: `attest` checks CRLs |
| Root of trust and design decisions under-documented | Info | The trust doc covers ours; keep it current |

**Lessons to adopt:**
- **Measure the KMS binding.** dstack measures which KMS an app trusts into RTMR3. Our TDs read the KMS key from metadata. On its own that only makes a TD fail. But the peers file in metadata also set the committee's size, so a host could give a TD the *real* KMS and a committee it controls: the TD gets real keys, follows a forged log, and replays clients' ciphertexts (visible on the network) against crafted orders, so the fills reveal hidden limit prices. That attacks confidentiality, which has no backstop. **Done** (Oct 16), with report data instead of RTMR3 (no dependence on the kernel's RTMR interface): the quote binds a digest of the TD's trust roots (chain, genesis committee and producers, genesis state, key source), and the KMS, custodians and clients recompute it from their own configuration and refuse a mismatch.
- **Policy on-chain.** dstack's allowlists are what our registry contract plans; their contract layout is a useful reference.
- **Commission the same audit.** dstack's audit found real issues in an image already hardened by experienced people. Ours deserves one before production.

## ethrex (LambdaClass), in brief

ethrex L2 uses TDX as one of two provers: TDX gives fast soft finality, and a production rollup also requires an SP1 ZK proof for every batch ([TDX docs](https://github.com/lambdaclass/ethrex/blob/main/docs/l2/architecture/tdx.md); `crates/l2/tee/` in the repo).

- **Image:** a minimal NixOS profile built with Nix: UKI plus dm-verity store, tmpfs root, one service. Nix also builds a patched QEMU and the TDX firmware, so on their bare-metal host they control the firmware measurement themselves.
- **Verification:** on-chain (`TDXVerifier.sol`, using Automata's DCAP contracts). It pins MRTD and RTMR0–2, requires TCB status OK, rejects the low four debug-attribute bits, and registers a signer address from the report data.

**Why their trust assumptions differ.** The TEE holds no secrets and is never the only check. A broken TDX gives an attacker at most a wrong soft confirmation; the ZK proof stops a bad state from finalizing. We keep secrets (order flow) in the TEE, and confidentiality has no such backstop.

**Not worth copying:** `image.nix` imports `<nixpkgs>` unpinned (reproducibility depends on the builder's channel), the service runs with systemd's default root privileges, and a dev-mode flag disables verification.

**Worth copying:** the pattern of a TEE plus an independent check, which our replicas, k-of-n settlement signatures and future ZK proofs already follow for integrity.

## Image practice: Flashbots

Flashbots moved from Yocto to **Debian with mkosi** (the same builder we use) in 2025, citing Yocto's slow builds and limited packages, and Debian's security response ([post](https://collective.flashbots.net/t/beyond-yocto-exploring-mkosi-for-tdx-images/4739)). Their reproducibility checks go further than ours ([post](https://collective.flashbots.net/t/building-trust-through-reproducibility/5111)):

1. A manifest of every package in each image.
2. Each package checked against Debian's reproducible-builds results (seconds), or rebuilt from source with debrebuild (hours).
3. Anyone can rebuild the image and compare.

We prove two builds of our image match (bit-identical). That shows the image matches its inputs, not that each upstream package matches its source. Debian's reproducible-builds coverage is stronger than Ubuntu's, which is one argument for moving to Debian when the image pipeline is reworked (chunk 11).

## Where we sit

| | Confidential Space | Our setup | dstack | ethrex |
| --- | --- | --- | --- | --- |
| Holds secrets in the TEE | Yes | Yes | Yes | No |
| Image | COS, dm-verity | Ubuntu, mkosi, UKI, dm-verity | Yocto | NixOS, UKI, dm-verity |
| Firmware | Google's, trusted | Google's, checked by signed endorsement | Own build (OVMF) | Own build (OVMF) |
| Attestation root | vTPM (Google) | TDX registers (Intel) | TDX registers (Intel) | TDX registers (Intel) |
| Verifier | Google Cloud Attestation | Our KMS and clients (`dcap-qvl`) | dstack KMS, users | On-chain contract |
| Key release | Cloud KMS by IAM policy | Our KMS; threshold custodians planned | TEE KMS | No secrets |
| Policy | IAM | `approved.json`; registry contract planned | On-chain allowlists | On-chain pinned registers |
| Host provenance | Implicit (Google's fleet) | Google host registry + project binding | Platform-dependent | Own hardware |
| Hypervisor in TCB | Yes | No | No (after the audit fix) | No |
| Integrity backstop | None | Replicas, k-of-n settlement, ZK later | None built in | ZK proof per batch |

## The product decision: how much to trust Google

The three secret-holding designs sit at three points on a spectrum:

1. **Trust Google fully (Confidential Space).** Google's hypervisor, vTPM, attestation service and KMS are all trusted. Least to build and operate. But Google is in a position to read secrets through software, not only through physical access, and the design depends on one provider.
2. **Trust Google's hardware and fleet, verify the rest (our setup).** We verify raw TDX quotes ourselves. Google is trusted for its firmware endorsements, its host registry and the physical security of its data centers, but not its hypervisor. This matches the accountable-provider model in the deck.
3. **Provider-independent (dstack-style, bare metal).** We build the firmware too and run on vetted bare-metal hosts. Google drops out. But we need our own host provenance (Intel's Platform Ownership Endorsement, or TPM-backed schemes like DCEA), and physical-security trust moves to colocation operators, who are typically less accountable than Google. Operations get harder.

**How our other checks bound the decision.** The provider choice affects only the attested guarantees: order privacy and execution integrity. It does not affect:

- **Ordering, finality and availability:** BFT notaries, independent of TDX.
- **Integrity of outputs:** deterministic replicas compare commitments and halt on divergence; settlement will require k-of-n replica signatures; ZK proofs of the log are possible later. A broken TD that signs wrong results is caught.

What it does affect is **confidentiality**, which has no backstop: a compromised TD that keeps computing correctly while leaking orders is silent.

**A middle path.** Threshold custody makes a mixed deployment possible without picking one point:
- Custodians spread across providers and TEE vendors (GCP TDX, bare-metal TDX, AMD SEV-SNP). Key release then needs t of them, so one provider's compromise isn't enough to release keys.
- TD replicas can also run on more than one platform once each platform has a provenance check.

This raises the bar on custody from "one provider" to "several". It does not protect a running TD from its own host, so the TD's provider remains trusted for the orders that TD sees.

**Recommendation.** Stay at position 2 for launch: it matches the target trust model, it is the least operational risk, and Google's provenance tooling now makes it verifiable. Design custody so it can mix providers from the start (the policy already lists accepted providers). Revisit position 3 when there is a concrete demand: a regulator, a large customer, or a counterparty who won't accept Google.

## Action items

- [x] Fix the debug-attribute check: refuse any TD with `attrs & 0xFF != 0` (Oct 16).
- [x] Bind the trust roots a TD takes from metadata (committee, key source) into its quote, checked by the KMS, custodians and clients (Oct 16).
- [ ] Replace the ext4 data disk with raw, authenticated (and per-boot-encrypted) snapshot storage.
- [ ] Drop root in the TD: obtain the quote through a small privileged step at boot, then run the service unprivileged under systemd sandboxing (`NoNewPrivileges`, empty capabilities, a syscall filter, kernel protections). This stops a compromised process from minting quotes for keys it chooses.
- [ ] Shrink the guest kernel: a minimal config following Intel's TDX guest-hardening guidance, with only the drivers C3 needs.
- [ ] Make patching routine: a kernel CVE means a new image, measurement and approval; chunk 11 should make that fast.
- [ ] Per-package reproducibility checks, Flashbots-style, and published measurements per release. Evaluate Debian as the base when the image pipeline is reworked.
- [ ] Commission an external audit of the image, `attest` and the KMS before production, scoped like dstack's.
- [ ] Update the trust doc and the deck: the residual trust is Intel's silicon, Google's physical security, **and the image we ship**.

## Sources

- [Google Cloud: Confidential Space security overview](https://docs.cloud.google.com/docs/security/confidential-space)
- [Phala: dstack chain of trust](https://docs.phala.com/phala-cloud/attestation/chain-of-trust)
- [zkSecurity: Audit of dstack](https://reports.zksecurity.xyz/reports/phala-dstack/)
- [ethrex: TDX execution module](https://github.com/lambdaclass/ethrex/blob/main/docs/l2/architecture/tdx.md)
- [Flashbots: Beyond Yocto — Exploring Mkosi for TDX Images](https://collective.flashbots.net/t/beyond-yocto-exploring-mkosi-for-tdx-images/4739)
- [Flashbots: Building Trust Through Reproducibility](https://collective.flashbots.net/t/building-trust-through-reproducibility/5111)
- [Flashbots: Mind the gap — proof of cloud](https://writings.flashbots.net/mind-the-gap-tee-poc)
