#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
umask 077
[ "$#" = 2 ] || { echo "usage: sh tools/lan-init.sh DIR HOST.local" >&2; exit 2; }
export LC_ALL=C
case "$2" in *[!a-z0-9.-]*) exit 2;; esac
printf '%s\n' "$2" | grep -Eq '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.local$' || exit 2
mkdir -- "$1"
cd -- "$1"
cat > identity.cnf <<CONFIG
[req]
prompt=no
distinguished_name=name
x509_extensions=ext
[name]
CN=$2
[ext]
subjectAltName=DNS:$2
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
CONFIG
openssl req -config identity.cnf -x509 -sha256 -newkey ec \
  -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 730 -keyout key.pem -out cert.pem
openssl x509 -in cert.pem -outform DER -out card.der
openssl dgst -sha256 -binary -out fingerprint.bin card.der
od -An -tx1 -v fingerprint.bin | tr -d ' \n'
echo
