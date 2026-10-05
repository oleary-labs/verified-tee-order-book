# Deploying vtob to GCP

The devnet's roles (crates/devnet) on separate VMs across three zones of
us-central1, with TD replicas on Intel TDX confidential VMs.

| VM | Machine | Zone | Runs |
| --- | --- | --- | --- |
| td-0, td-1, td-2 | c3-standard-4, TDX | a, b, c | one TD replica each, on the locked image |
| notary-0..3 | e2-standard-2 | a, b, c, f | one notary each: losing a zone loses one notary |
| seq-0 | e2-standard-2 | a | sequencer |
| edge-0 | e2-standard-2 | b | KMS, feed relay, gateway, bots, UI |

No VM has a public IP. SSH and the UI go through IAP; outbound traffic goes
through Cloud NAT. Every role runs as a systemd unit (`vtob-<role>`), so a
killed role restarts within a second.

## Prerequisites

- `gcloud`, logged in, with access to the project (`group_vars/all.yml`).
- `gh`, logged in, only for `-e source=ci` deploys.
- Ansible 2.16+.

## Use

Run from this directory.

```sh
ansible-playbook playbooks/provision.yml          # network, firewall, NAT, bucket, non-TD VMs, TD data disks
ansible-playbook playbooks/image.yml              # build the TD image twice (edge-0, seq-0), compare, upload
ansible-playbook playbooks/deploy.yml -e fresh=true   # binary and units on the other VMs; TD VMs from the image
ansible-playbook playbooks/approve.yml            # check new TDs' evidence; approve; push the policy
./ui-tunnel.sh                                    # then open http://localhost:27050

ansible-playbook playbooks/ops.yml -e action=status
ansible-playbook playbooks/ops.yml -e action=logs -e role=notary-2

ansible-playbook playbooks/bench.yml              # TDX vs non-TDX overhead, on temporary VMs
ansible-playbook playbooks/vms.yml -e action=stop     # stop paying for compute
ansible-playbook playbooks/vms.yml -e action=start
ansible-playbook playbooks/destroy.yml -e confirm=destroy
```

`image.yml` and `deploy.yml` take `-e commit=<ref>` (default `HEAD`). The
deploy needs the image built for the same commit.

## TDs: the locked image

TD VMs run `deploy/image`: Ubuntu 26.04 from a pinned snapshot, booted as
one unified kernel image with a read-only root under dm-verity. There is no
SSH, no getty and no shell; root is locked. So the TD VMs are not in the
Ansible play for SSH (`tds` group), and:

- `deploy.yml` creates them with `gcloud`, from `vtob-td-<commit>`, at fixed
  internal addresses, with a data disk (`td-N-data`, snapshots and the
  collateral cache) that survives recreation. Their role, the hosts file and
  the KMS's public key go in instance metadata, which the TD reads at boot.
- Logs: `gcloud compute instances get-serial-port-output td-0 --zone ...`.
  The serial console is read-only; nothing secret is logged.
- To kill a TD, reset its VM: `gcloud compute instances reset td-0 --zone ...`.

The attestation policy (`templates/policy.json.j2`) accepts:

- firmware (MRTD) that Google signs a launch endorsement for;
- RTMR0 values and images (RTMR1-3) listed in `approved.json`, which
  `approve.yml` adds to only after checking a TD's evidence: the quote and
  TCB rules, Google's endorsement, the event log replaying to the quoted
  registers, every RTMR1-2 event explained by the image built for the
  commit (the UKI's Authenticode digest, its sections, the boot disk's GPT),
  RTMR3 zero, and RTMR0 holding firmware configuration only. Commit
  `approved.json`: it's the record of what was approved, and why;
- TCB statuses, reviewed advisories, a minimum TCB evaluation number, and a
  dated exception for hosts behind on Intel's latest TCB recovery
  (`group_vars/all.yml`).

A first deploy of a new image (or a TD restarted onto a host whose firmware
configuration is new) leaves the TD retrying the KMS until `approve.yml`
runs.

## Notes

- Devnet consensus is not BFT-safe; Malachite replaces it.
- The UI's kill/restart buttons are off here; use `ops.yml`.
