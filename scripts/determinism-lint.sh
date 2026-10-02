#!/usr/bin/env bash
# Fails if consensus-critical crates use anything that can make replicas
# diverge: hash-order iteration, floats, clocks or randomness. A line that
# needs one for a reason unrelated to state (timing for reports, say) is
# exempted with a `det-allow: <reason>` comment.
set -euo pipefail
cd "$(dirname "$0")/.."
crates=(crates/types/src crates/book/src crates/merkle/src crates/state/src crates/sequencer/src crates/notary/src crates/lightclient/src crates/td-node/src)
pattern='\bHash(Map|Set)\b|RandomState|\bf(32|64)\b|SystemTime|\bInstant\b|thread_rng|\brand::'
hits=$(grep -rnE "$pattern" "${crates[@]}" | grep -v 'det-allow:' || true)
if [ -n "$hits" ]; then
  echo "determinism lint: forbidden constructs in consensus crates:"
  echo "$hits"
  exit 1
fi
echo "determinism lint: ok (${crates[*]})"
