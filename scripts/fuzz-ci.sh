#!/usr/bin/env bash
# Commit-SHA-seeded deterministic fuzzing.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SEED_HEX=$(git -C "$ROOT" rev-parse HEAD)
export FOUNDRY_FUZZ_SEED
FOUNDRY_FUZZ_SEED=$(cast keccak "$SEED_HEX")
echo "fuzz seed from commit $SEED_HEX: $FOUNDRY_FUZZ_SEED"
(cd "$ROOT/protocol" && forge test)
