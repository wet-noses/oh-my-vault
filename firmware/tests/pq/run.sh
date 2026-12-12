#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
base=pico-keys-sdk/third-party
for test in fixture command; do
${CC:-cc} -O2 -g -std=c11 -Wall -Wextra -Werror ${CFLAGS:-} \
    -I"$base/mbedtls/include" -I"$base/mlkem/mlkem" -Isrc/openpgp -Ioh-my-vault \
    "tests/pq/$test.c" src/openpgp/omv_mlkem.c src/openpgp/omv_pq.c \
    "${MBEDCRYPTO:?path to matching libmbedcrypto.a}" -o "$work/$test"
done
"$work/command"
cd "${OMV_PQ_DIR:-../omv-pq}"
OMV_FIXTURE="$work/fixture" go test -count=1 -v .
