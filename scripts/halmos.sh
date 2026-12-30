#!/usr/bin/env bash
# Symbolic checks (Halmos). Dynamic test linking is turned off for this build because Halmos does
# not support the deployCode cheat code that it inserts for `new` in test contracts.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/protocol"
FOUNDRY_DYNAMIC_TEST_LINKING=false halmos --contract AuthorizationProperties "$@"
