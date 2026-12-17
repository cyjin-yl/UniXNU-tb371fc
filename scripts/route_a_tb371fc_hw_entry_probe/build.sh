#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
# usage: build.sh <linux Image (uncompressed)> <output>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
image=$1; out=$2
CROSS=${CROSS:-aarch64-linux-gnu-}
tmp=$(mktemp -d)
[ "$(dd if="$image" bs=1 skip=56 count=4 2>/dev/null)" = "$(printf 'ARM\144')" ] || { echo "not an arm64 Image" >&2; exit 1; }
size=$(od -An -tu8 -j16 -N8 "$image" | tr -d ' ')
${CROSS}gcc -c -DCHAIN_IMAGE_SIZE="$size" -o "$tmp/head.o" "$here/head.S"
${CROSS}gcc -c -O2 -ffreestanding -fno-builtin -fno-stack-protector -fpie -mgeneral-regs-only -fno-jump-tables -mstrict-align -o "$tmp/probe.o" "$here/probe.c"
${CROSS}ld -T "$here/link.ld" -o "$tmp/probe.elf" "$tmp/head.o" "$tmp/probe.o"
[ -z "$(${CROSS}readelf -r "$tmp/probe.elf" | grep R_AARCH64 || true)" ] || { echo "unexpected relocations" >&2; exit 1; }
${CROSS}objcopy -O binary "$tmp/probe.elf" "$tmp/probe.bin"
[ "$(stat -c %s "$tmp/probe.bin")" -lt 1048576 ]
{ cat "$tmp/probe.bin"; dd if=/dev/zero bs=1 count=$((2097152 - $(stat -c %s "$tmp/probe.bin"))) 2>/dev/null; cat "$image"; } > "$out"
sha256sum "$out"
