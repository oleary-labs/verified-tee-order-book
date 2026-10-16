# Verified TEE Order Book — Host Provenance (Closing the Forged-Quote Gap)

Proposal, Oct 16, 2026. **Status: built and verified live on GCP** (Oct 16).

## Summary

Today every verifier accepts any genuine-looking TDX quote with our measurements. Since TEE.fail (Oct 2025), anyone who extracts an attestation key from a 4th- or 5th-generation Xeon they physically control can forge such a quote, and `dcap-qvl` rates it `UpToDate` ([trust doc, Attack classes](verified-tee-order-book-trust.md#attack-classes)). The KMS's only defense is incidental (it is reachable only inside our VPC); clients have none.

Google now publishes the evidence that closes this: a public **host registry** of its TDX hosts, keyed by each platform's PPID, plus an **instance binding** in every GCP TD quote's `MR_OWNER`. A forged quote must carry the forger's own PCK certificate, which Intel signed and nobody can alter, so it carries the forger's PPID, which is not in Google's registry.

With this check in place, the remaining forgery path requires extracting a key from a Google host, which means physical access inside Google's data centers. That is the assumption we already state and accept: Google is trusted for physical security. The design no longer needs the "any recent Xeon" qualifier.

The change is small: PPID extraction and a registry lookup in `attest`, a provider entry in `Policy`, the instance identity in `Evidence`, and a possession proof plus registration check in `session`.

## The mechanism

Google documents it in [Verify an Intel TDX VM instance runs on Google Cloud](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/tdx-provenance), with a reference tool, `gceprovenance`, in [google/go-tdx-guest](https://github.com/google/go-tdx-guest) (`tools/gceprovenance`, `gce/provenance.go`, `gce/pzid.go`; added recently, latest commit Oct 14, 2026).

1. **Quote authenticity.** Verify the quote and PCK chain against Intel's root. We already do this, with full collateral and TCB evaluation, which `gceprovenance` does not.
2. **Host provenance.** Read the PPID from the PCK certificate's SGX extension (OID `1.2.840.113741.1.13.1.1`, 16 bytes) and fetch `https://storage.googleapis.com/confidential-host-registry/<ppid-hex>`. A JSON document means the host is Google's; anything else means it isn't.
3. **Instance binding.** Google's host sets `MR_OWNER` to `SHA-384` of the canonical payload `{"instanceId":<u64>,"numericalProjectId":<u64>,"zone":"<zone>"}`. Checking it against an expected project ties the quote to an instance in our project.

**Checked against our own evidence.** From `crates/attest/tests/fixtures/gcp-td-quote.bin`:

| Field | Value |
| --- | --- |
| Quote version | 4 |
| FMSPC | `00806f050000` |
| PPID | `72349346cd9aa89f4fc15bc0b7ee0ce5` |
| Registry entry | `{"timestamp": "2026-10-14T19:21:01Z", "zone": "us-central1-a"}` |
| A made-up PPID | No entry |
| `MR_OWNER` | `7d9a96c8…230e711c` (non-zero; `MRCONFIGID` and `MROWNERCONFIG` are zero) |

**Why each piece matters.**

- **The PPID check is the anti-forgery check.** The PPID comes from an Intel-signed certificate inside a signature-verified quote. A forger can't choose it.
- **`MR_OWNER` alone proves nothing about forgery.** It is set by the host, so a forger sets it to anything, including our instance's digest. It is useful only after the host is proven genuine: then it shows which project and instance launched the TD, so a genuine Google host running our image in someone else's project is refused. This complements TD operator tickets ([KMS node design](research-kms-node-design.md)).
- **FMSPC pinning is not a substitute.** FMSPC identifies a platform type shared by every machine of that model worldwide.
- **Pinning PPIDs ourselves is brittle.** VMs move between hosts, and our list would lag Google's fleet. Use Google's registry.

## Design

### `attest`

- **PPID.** Extract it alongside FMSPC from the PCK certificate. Add `ppid: String` to `Attested`.
- **Instance identity in evidence.** Add to `Evidence::Tdx`:

  ```rust
  /// The GCE instance the TD says it is (from the metadata server).
  /// Unsigned: checked against MR_OWNER, like everything else here.
  gce_instance: Option<GceInstance>,

  struct GceInstance { project_number: u64, zone: String, instance_id: u64 }
  ```

  This keeps the crate's invariant: everything but the quote is signed by someone else or checked against the quote. The TD reads it from `metadata.google.internal` at boot. If the host lies, `MR_OWNER` won't match.

- **Providers in policy.** Add to `Policy`:

  ```rust
  /// Platforms we accept quotes from, each with its own provenance check.
  /// Empty means no provenance check (mock devnets only; refused on a
  /// production chain ID, like mock_attestor).
  #[serde(default)]
  pub providers: Vec<Provider>,

  enum Provider {
      Gcp {
          /// Require the PCK's PPID in Google's host registry.
          host_registry: bool,
          /// Accept only TDs launched in these projects (MR_OWNER check).
          /// Empty: any project.
          project_numbers: Vec<u64>,
          /// Zones accepted, optionally (e.g. to match the registry entry).
          #[serde(default)]
          zones: Vec<String>,
      },
      // Later: other clouds or vetted bare metal (for example Intel
      // Platform Ownership Endorsement), each with its own check.
  }
  ```

- **Keep `verify` pure.** The registry document is unsigned, so it can't travel in `Evidence` through untrusted hands: the verifier must fetch it itself. Pass the lookup in rather than doing I/O inside `verify`:

  ```rust
  pub trait HostRegistry {
      /// Ok(Some(entry)) if Google lists the PPID; Ok(None) if it doesn't;
      /// Err if the registry couldn't be reached (callers fail closed).
      fn lookup(&self, ppid: &str) -> Result<Option<RegistryEntry>, String>;
  }

  pub fn verify(e, policy, report_data, now_secs, registry: &dyn HostRegistry)
      -> Result<Attested, Refused>;
  ```

  New refusals: `Refused::Provider(String)` (no accepted provider matched), `Refused::HostNotRegistered`, `Refused::Registry(String)` (lookup failed), `Refused::Instance` (`MR_OWNER` mismatch or project not allowed).

- **The production registry client.**
  - HTTPS to `storage.googleapis.com`, with TLS terminated in the verifying process. Pin Google Trust Services roots rather than trusting the host's store.
  - Cache positive results with a TTL (proposed: one hour), keyed by PPID. Don't cache negatives beyond a short window, so a newly added host isn't refused for long.
  - A mock implementation for tests and devnets.

### Where it is enforced

| Verifier | Today | Change |
| --- | --- | --- |
| Single KMS, at release (`devnet/src/kms_role.rs`) | Quote, collateral, TCB, measurements | Add provenance. This is the primary check |
| Custodians, at release (`kms-node/src/node.rs`) | Same | Each custodian looks up independently from its own network vantage; a release needs t. A poisoned view at one custodian can't grant |
| Custodians, checking peers (`kms-node/src/chain.rs`, `node.rs`) | Peer attestations | Same check for custodian TEEs on GCP, with the custodian image's policy |
| Clients, opening sessions (`session/src/lib.rs`) | Quote verification only. **Forgeable** | See below |
| Replicas and settlement | Accept outputs only from registered keys | Unchanged: they inherit the KMS or custodians' check through registration |

**Clients.** Two changes, both needed:

1. **Require a registration.** The `Hello` carries the TD's `Registration` (or the custodians' `TdRegistration`), and the client accepts only a registered `output_key`. The client then inherits the provenance check without contacting Google.
2. **Require proof of possession.** Registration alone is not enough. A forger can produce a quote whose report data names a *registered* output key next to the forger's own TLS certificate, since report data is whatever the quote's signer chooses. So the TD must also sign the TLS exporter value with its output key in the `Hello`, and the client checks that signature. A forger without the output key's private half can't produce it.

A direct registry lookup by the client can be an optional extra check. Clients can reach the public bucket.

### What stays out of consensus

Provenance is checked at key release, at registration and at session setup, never inside `apply`. Registry contents, lookups and timestamps must not affect state transitions or `state_root`.

## Failure handling

- **Registry unreachable.** Fail closed: no release, no session. This affects only TD boot, epoch boundaries and new sessions, not trading on running replicas. Alert on it.
- **Host removed from the registry while a TD runs.** The TD keeps its keys until the epoch ends. At the next release it is refused. Whether Google removes entries on decommission is an open question (below).
- **TD moved to a new host.** Our TDs are not migratable (the policy already refuses `MIGRATABLE`), so a new host means a new boot, a new quote and a fresh check.
- **New Google hosts.** No action needed: they appear in the registry.

## What this does not cover

- **Physical or insider attacks at Google**, or Google being compelled. Accepted under our trust model. Mixing TEE vendors or clouds for custodians later raises the bar from one physical compromise to two.
- **Side channels and host inference** (TDXploit, TDXRay class). Separate mitigations; see the trust doc.
- **Other providers.** Each needs its own provenance check before its quotes are accepted.
- **Registry integrity beyond Google.** The registry document is unsigned. Integrity rests on Google controlling the bucket and on TLS terminated in our process. Under a trust-Google model this is acceptable; record it.

## As built

- **`attest`** (`provenance.rs`): PPID and `MR_OWNER` in `Attested`; `GceInstance` in `Evidence::Tdx`, read from the metadata server by `TsmQuoter`; `providers` in `Policy`, with `check_production()` refusing a policy without one or with a mock attestor; `verify(…, registry)`; the `HostRegistry` trait with `GcpRegistry` (HTTPS with Google Trust Services roots R1–R4 pinned instead of the host's store, positive results cached an hour, negatives a minute), `MockRegistry` and `NoRegistry`; and `verify_offline` for verifiers that must not do I/O. The `MR_OWNER` payload matches google/go-tdx-guest's `PZIDPayload`, including its test vector and its refusal of empty or unusual zones.
- **KMS and custodians:** the registry is passed into release and peer checks (`devnet::config::registry_for`: Google's if the policy names a GCP provider, none otherwise). On GCP the KMS refuses to start with a policy that has no provider. The deploy's policy template now names the GCP provider with our project number.
- **Sessions:** the hello carries the output key's registration and a per-connection possession signature over the TLS exporter; clients check the quote offline, then the possession proof, then the registration through the deployment's check (the gateway accepts the KMS's registration or t custodians', against the announcement chain).
- **One documented exception:** a custodian's credential inside an announcement link is checked offline, because links are verified in pre-validation, which must stay deterministic and do no I/O. A link still needs t custodians' signatures, and custodians check each other's keys with provenance.
- **A side effect to know:** custodians check peers' key provenance when they snapshot membership, so a custodian that can't reach the registry leaves peers out and builds a different announcement. That costs liveness (it isn't counted), not safety.

## Tests

- [x] The fixture quote with its real PPID passes, against a mock registry listing it, and against Google's live registry (`attest` test `live_registry`, run with `--ignored`).
- [x] A quote whose PCK certificate isn't listed is refused with `HostNotRegistered` (mock-registry negative; the live registry returns no entry for an unlisted PPID).
- [x] An `MR_OWNER` mismatch (wrong project, zone or instance ID) is refused with `Instance`.
- [x] A project not in `project_numbers` is refused (a quote without an instance identity, or one whose identity doesn't hash to `MR_OWNER`).
- [x] Registry errors fail closed (an unreachable mock, and no registry at all).
- [x] A policy with no providers (or with a mock attestor) fails `check_production`, which the KMS enforces on GCP.
- [x] A client refuses a TD whose `output_key` isn't registered.
- [x] A client refuses a valid registration paired with a wrong possession signature over the TLS exporter (a server naming a registered key it doesn't hold).
- [x] `MR_OWNER` matches Google's format on a real quote: the fixture's `MR_OWNER` is the digest of the instance that produced it (td-0 as created on Oct 4, instance `1209155514440360608`, from the project's audit log), project `907622910728`, us-central1-a (`attest` test `fixture_mr_owner_is_our_instance`).
- [x] On GCP: a live TD passes end to end against the real registry, with the instance identity read from its metadata server (Oct 16: the KMS released keys to td-0 under the provider policy for project 907622910728, and the gateway's session to td-0 passed the possession and registration checks).

## Rollout

1. **Done.** `attest`: PPID, `GceInstance` evidence, providers in policy, the `HostRegistry` trait and the HTTPS client.
2. **Done.** KMS and custodians: pass the registry into release and peer checks; `providers` in the deploy's policy template (`group_vars` gives the project number). Later: the registry contract's TD policy.
3. **Done.** `session`: registration and possession proof in `Hello`; client checks.
4. **Done** (Oct 16). Image `vtob-td-c653bd8d5560` deployed to td-0. The KMS, with policy providers `[gcp, host_registry, project 907622910728]`, looked td-0's PPID up in Google's live registry, matched `MR_OWNER` to the metadata server's identity, and released keys (`released keys to td-0 (output key da396e52…, TDX)`). The gateway then opened an attested session to td-0, verifying the TLS-exporter possession signature and the KMS registration of its output key. The negatives are covered by the `attest` tests against the fixture quote. The TD platform reported TCB `UpToDate` at evaluation 22.
5. **Done.** Update the [trust doc](verified-tee-order-book-trust.md): the Attack classes fix, the compromise matrix, "Cloud binding" in Status and roadmap, and the open question about FMSPC/PPID pinning versus Google Cloud Attestation (resolved: Google's host registry, verified by us).

## Open questions

- [ ] **For Google:** when are registry entries removed (decommission, repair, resale)? What does `timestamp` mean (registration, last check-in)? Is the bucket and document format a stable interface? Is it covered by an SLA?
- [ ] Should we also require the registry entry's `zone` to match the `MR_OWNER` zone?
- [ ] Cache TTL for positive lookups, and whether custodians should share a cache (no: independence argues against it).
- [ ] Should the KMS's own TEE (once it runs in one) and the sequencer TD go through the same check? Proposed: yes, with their own image policies.
- [ ] For bare metal and other clouds: evaluate Intel's Platform Ownership Endorsement tools (in recent DCAP releases) and Flashbots' proof-of-cloud work as the equivalent check.

## Sources

- [Google Cloud: Verify an Intel TDX VM instance runs on Google Cloud](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/tdx-provenance)
- [google/go-tdx-guest](https://github.com/google/go-tdx-guest) (`tools/gceprovenance`, `gce/provenance.go`, `gce/pzid.go`)
- [Google Cloud Attestation](https://docs.cloud.google.com/confidential-computing/docs/attestation)
- [Flashbots: Mind the gap — proof of cloud](https://writings.flashbots.net/mind-the-gap-tee-poc)
- [Proof of Cloud: Data Center Execution Assurance for Confidential VMs](https://arxiv.org/html/2510.12469v1)
- [Intel DCAP releases (Platform Ownership Endorsement tools)](https://github.com/intel/SGXDataCenterAttestationPrimitives/releases)
