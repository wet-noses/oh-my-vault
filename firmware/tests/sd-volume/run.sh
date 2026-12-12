#!/bin/sh
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
src=../../oh-my-vault
cc=${CC:-cc}
# The production KDF is tested first. Speed up only the fault injection loop.
python3 make_gpt.py "$tmp"
python3 -B make_exfat.py "$tmp"
"$cc" -std=c11 -O1 -Wall -Wextra -Werror ${CFLAGS:-} -I. -I"$src" \
    -I../../pico-keys-sdk/third-party/mbedtls/include xts.c "$src/sd_crypto.c" \
    "$src/sd_xts_batch.c" "${MBEDCRYPTO:?path to host libmbedcrypto.a}" -o "$tmp/xts"
"$tmp/xts"
for test in real faults; do
    if [ "$test" = real ]; then
        cp "$src/sd_crypto.c" "$tmp/crypto.c"
    else
        sed 's/KDF_ITERATIONS = 600000/KDF_ITERATIONS = 10/' "$src/sd_crypto.c" > "$tmp/crypto.c"
    fi
    "$cc" -std=c11 -O1 -Wall -Wextra -Werror ${CFLAGS:-} -I. -I"$src" \
        -I../../pico-keys-sdk/third-party/mbedtls/include -DOMV_TEST_FULL test.c "$tmp/crypto.c" \
        "$src/sd_convert.c" "$src/sd_xts_batch.c" "$src/sd_exfat.c" "${MBEDCRYPTO:?path to host libmbedcrypto.a}" -o "$tmp/test"
    "$tmp/test" "$test" "$tmp/ok.img" "$tmp/no-gap.img"
    "$cc" -std=c11 -O1 -Wall -Wextra -Werror ${CFLAGS:-} -I. -I"$src" \
        -I../../pico-keys-sdk/third-party/mbedtls/include -DOMV_TEST_V3 fast.c "$tmp/crypto.c" \
        "$src/sd_convert.c" "$src/sd_xts_batch.c" "$src/sd_exfat.c" "$MBEDCRYPTO" -o "$tmp/fast"
    "$tmp/fast" "$test" "$tmp/ex-mbr.img" "$tmp/ex-gpt.img"
done
"$cc" -std=c11 -O1 -Wall -Wextra -Werror ${CFLAGS:-} -I. -I"$src" \
    -I../../pico-keys-sdk/third-party/mbedtls/include -DOMV_TEST_V3 large.c "$tmp/crypto.c" \
    "$src/sd_convert.c" "$src/sd_xts_batch.c" "$src/sd_exfat.c" "$MBEDCRYPTO" -o "$tmp/large"
"$tmp/large"
# Exercise the firmware callbacks against a RAM-backed mock of the SDMMC driver.
sed -n '/^enum sd_stage /,/^sd_msc_status_t oh_my_vault_sd_status(/{ /^sd_msc_status_t oh_my_vault_sd_status(/!p; }' "$src/sd_msc.c" > "$tmp/trace.inc"
sed -n '/^bool tud_msc_is_writable_cb(/,/^}/p' "$src/sd_msc.c" > "$tmp/writable.inc"
sed -n '/^void oh_my_vault_sd_init(void)/,/^}/p' "$src/sd_msc.c" > "$tmp/startup.inc"
sed -n '/^static const char \*io_op;/,/^static atomic_bool paused;/{ /^static atomic_bool paused;/!p; }' "$src/sd_msc.c" > "$tmp/local.inc"
sed -n '/^static int32_t transfer(/,/^int32_t tud_msc_scsi_cb(/{ /^int32_t tud_msc_scsi_cb(/!p; }' "$src/sd_msc.c" > "$tmp/callbacks.inc"
"$cc" -std=c11 -O1 -Wall -Wextra -Werror ${CFLAGS:-} -I"$tmp" msc.c -o "$tmp/msc"
"$tmp/msc"

# v4 uses the actual KEM and a synthetic chip identity. No physical SD access.
for v in 2 3; do
    if [ "$v" = 2 ]; then legacy=OMV_TEST_FULL; else legacy=OMV_TEST_V3; fi
    "$cc" -std=c11 -O2 -Wall -Wextra -Werror ${CFLAGS:-} -I. -I"$src" \
        -I../../pico-keys-sdk/third-party/mbedtls/include "-D$legacy" \
        "-Domv_convert=legacy${v}_convert" "-Domv_undo=legacy${v}_undo" \
        "-Domv_probe=legacy${v}_probe" "-Domv_probe_format=legacy${v}_probe_format" \
        -c "$src/sd_convert.c" -o "$tmp/legacy$v.o"
done
"$cc" -std=c11 -O2 -Wall -Wextra -Werror ${CFLAGS:-} -I. -I"$src" \
    -I../../pico-keys-sdk/third-party/mbedtls/include -I../../src/openpgp \
    -I../../pico-keys-sdk/third-party/mlkem/mlkem -DTEST_PQ \
    fast.c "$tmp/legacy2.o" "$tmp/legacy3.o" "$src/sd_crypto.c" "$src/sd_convert.c" "$src/sd_xts_batch.c" "$src/sd_exfat.c" \
    ../../src/openpgp/omv_mlkem.c ../../src/openpgp/omv_pq.c "$MBEDCRYPTO" -o "$tmp/pq"
"$tmp/pq" faults "$tmp/ex-mbr.img" "$tmp/ex-gpt.img"
