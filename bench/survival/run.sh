#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../.."
sdk=${1:-../kitsunebi-core/http}
lib=$(cd "${KN_SURVIVAL_LIB:-$sdk/target/release}" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"${CXX:-c++}" -std=c++17 -DKN_RECOVERY -DKN_LAN_PAIR -DKN_HTTP2 -O2 -Wall -Wextra -Werror -pedantic -I"$sdk/ffi/include" \
    bench/survival/client.cpp -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi -o "$work/client"
python3 bench/survival/run.py "$work/client"
