#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Put the relay's script and program into the own tree OUT, on Linux:  build.sh SDK CLANG OUT   (SDK, CLANG, LD: as for build_metal_bundle.sh)
set -eu
here=$(cd "$(dirname "$0")" && pwd); sdk=$1; clang=$2; out=$3/usr/local/libexec
mkdir -p "$out"; work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
"$clang" -target arm64-apple-macos27.0 -mcpu=apple-a11 -isysroot "$sdk" -resource-dir "$(ls -d "$(dirname "$clang")"/../lib/clang/* | head -1)" \
	-std=gnu17 -O2 -Wall -Wextra -Werror -c "$here/wifi-join.c" -o "$work/join.o"
"${LD:-ld64.lld}" -arch arm64 -platform_version macos 27.0 27.3 -syslibroot "$sdk" -undefined error -dead_strip -adhoc_codesign \
	-o "$out/tablet-wifi-join" "$work/join.o" -lSystem
install -m 755 "$here/tablet-relay.sh" "$out/tablet-relay"
