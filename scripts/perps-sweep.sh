#!/usr/bin/env bash
# Perps plan, P6: the scaling sweeps. One thing varies at a time around
# 1M accounts, 3M positions, 8 perps, 3 sources and 20,000 arrivals/s.
# Writes one file per section to the directory given.
#
#   scripts/perps-sweep.sh <out-dir> [section...]
#
# BIN is the vtob binary, if already built; RUNS the replays per point.
set -euo pipefail
out=${1:?usage: perps-sweep.sh <out-dir> [section...]}
shift
mkdir -p "$out"
bin=${BIN:-target/release/vtob}
[[ -n ${BIN:-} ]] || cargo build -q --release -p harness
runs=${RUNS:-3}

# Maker depth grows with accounts, so the books stay a few percent of open
# interest at every size.
bench() {
  local accounts=$1
  shift
  "$bin" perps-bench --accounts "$accounts" --runs "$runs" --duration-ms 3000 --set "maker_lots=$((accounts * 20))" "$@"
  echo
}

profiles() {
  for p in realistic price-shock correlated-shock mark-storm funding-tick many-positions trigger-cluster twap-heavy perfect-storm; do
    bench 1000000 --profile "$p" --blocks
  done
}
accounts() { for n in 10000 100000 300000 1000000; do bench "$n" --restore 8; done; }
perps() { for n in 8 50 200; do bench 1000000 --perps "$n"; done; }
sources() { for n in 3 5 9; do bench 1000000 --set "sources=$n"; done; }
rates() { for n in 20000 100000 300000 600000; do bench 1000000 --rate "$n"; done; }
# An order's margin check against its own account's positions.
held() { for n in 1 10 50 200; do bench 20000 --perps 200 --rate 100000 --set "positions_min=$n" --set "positions_max=$n"; done; }
positions() { for n in 1 3 10; do bench 1000000 --perps 16 --set "positions_min=$n" --set "positions_max=$n"; done; }

sections=("$@")
[[ ${#sections[@]} -gt 0 ]] || sections=(profiles accounts perps sources rates held positions)
for s in "${sections[@]}"; do
  echo "$(date +%H:%M:%S) $s"
  "$s" >"$out/$s.txt"
done
