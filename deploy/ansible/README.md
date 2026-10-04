# Deploying vtob to GCP

The devnet's roles (crates/devnet) on separate VMs across three zones of
us-central1, with TD replicas on Intel TDX confidential VMs.

| VM | Machine | Zone | Runs |
| --- | --- | --- | --- |
| td-0, td-1, td-2 | c3-standard-4, TDX | a, b, c | one TD replica each |
| notary-0..3 | e2-standard-2 | a, b, c, f | one notary each: losing a zone loses one notary |
| seq-0 | e2-standard-2 | a | sequencer |
| edge-0 | e2-standard-2 | b | feed relay, gateway, bots, UI |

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
ansible-playbook playbooks/provision.yml          # network, firewall, NAT, VMs; writes inventory/hosts.yml
ansible-playbook playbooks/deploy.yml -e fresh=true   # binary for origin/main, hosts file, systemd units
./ui-tunnel.sh                                    # then open http://localhost:27050

ansible-playbook playbooks/ops.yml -e action=status
ansible-playbook playbooks/ops.yml -e action=kill -e role=td-0
ansible-playbook playbooks/ops.yml -e action=logs -e role=notary-2

ansible-playbook playbooks/vms.yml -e action=stop     # stop paying for compute
ansible-playbook playbooks/vms.yml -e action=start
ansible-playbook playbooks/destroy.yml -e confirm=destroy
```

By default a deploy builds the `HEAD` of this checkout (usually `develop`,
which has no CI) on `edge-0`, keeping the cargo target directory there so
rebuilds are incremental; the first build installs Rust and takes several
minutes. `-e commit=<ref>` builds another commit; `-e source=ci` deploys
CI's static build of the newest successful `main` commit instead.

## Notes

- TDs attest with real TDX quotes: each TD VM is rebooted per deploy so
  RTMR3 measures the new binary once, the policy is built from the TD VMs'
  own MRTD and RTMR0-2 (trust on first measure: the stock image isn't
  reproducible yet) plus the binary's RTMR3, and the KMS on edge-0 releases
  keys only to evidence matching it.
- Devnet consensus is not BFT-safe; Malachite replaces it.
- The UI's kill/restart buttons are off here; use `ops.yml`.
