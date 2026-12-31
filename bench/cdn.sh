#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/.."
node=$PWD
cd "${SDK_HTTP:-../kitsunebi-core/http}"
cargo build --offline --locked --release --example cdn
client=$(cd "${CARGO_TARGET_DIR:-target}/release/examples" && pwd)/cdn
set_args() {
  test_bin=$(cargo test --release --offline --locked --features swarm-tcp --test http --no-run --message-format=json | python3 -c 'import json,sys
[exe]=[v["executable"] for v in map(json.loads,sys.stdin) if v.get("target",{}).get("name")=="http" and v.get("executable")]
print(exe)')
}
case "${1:-}" in
  --burst|--chunks|--stream) ;;
  --swarm) set_args; set -- "$test_bin";;
  "") set -- ;;
  *) exit 2;;
esac
cd "$node"
for key in $(env | sed -n 's/^\(KITSUNEBI_[A-Z0-9_]*\)=.*/\1/p'); do unset "$key"; done
export MIX_ENV=test NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
mix run --no-start bench/cdn.exs "$client" "$@"
