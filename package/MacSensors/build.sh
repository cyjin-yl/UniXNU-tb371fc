#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Build the sensors' programs on Linux:  build.sh SDK CLANG HEXAGONRPC OUT   (SDK, CLANG, LD: as for build_metal_bundle.sh)
# HEXAGONRPC is the source of hexagonrpc 0.5.0 (GPL-3.0-or-later) with tb371fc-mainline's patches/hexagonrpc. It builds unchanged: only the
# names of three times in struct stat are macOS's, and misc/fastrpc.h is our Fastrpc.h.
# OUT is a tree for make_launchd_root.py's --own-tree, with
#   --own-job 'sensor-files=/usr/local/libexec/tablet-sensor-files' --own-job 'sensors=/usr/local/bin/tablet-sensors'
set -eu
here=$(cd "$(dirname "$0")" && pwd); sdk=$1; clang=$2; rpc=$3; out=$4/usr/local
mkdir -p "$out/bin" "$out/libexec"
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
build() {               # PROGRAM FLAGS -- SOURCES
	program=$1; shift
	flags=
	while [ "$1" != -- ]; do flags="$flags $1"; shift; done
	shift
	mkdir "$work/$program"; n=0
	for source; do
		# shellcheck disable=SC2086
		"$clang" -target arm64-apple-macos27.0 -mcpu=apple-a11 -isysroot "$sdk" \
			-resource-dir "$(ls -d "$(dirname "$clang")"/../lib/clang/* | head -1)" -std=gnu17 -O2 $flags \
			-c "$source" -o "$work/$program/$n.o"         # two files have the same name
		n=$((n + 1))
	done
	"${LD:-ld64.lld}" -arch arm64 -platform_version macos 27.0 27.3 -syslibroot "$sdk" -undefined error -dead_strip \
		-o "$out/bin/$program" "$work/$program"/*.o -lSystem
}
build tablet-sensors -Wall -Wextra -Werror -- "$here/main.c" "$here/Hub.c"
mkdir -p "$work/include/misc"
printf '#include "%s"\ntypedef uint32_t __u32; typedef int32_t __s32; typedef uint64_t __u64;\n' \
	"$here/../QcomDsp/Fastrpc.h" > "$work/include/misc/fastrpc.h"
build hexagonrpcd -w -D_DARWIN_C_SOURCE -Dst_atim=st_atimespec -Dst_mtim=st_mtimespec -Dst_ctim=st_ctimespec \
	"-I$rpc/include" "-I$work/include" -- "$rpc"/hexagonrpcd/*.c "$rpc"/libhexagonrpc/*.c
install -m 755 "$here/serve.sh" "$out/libexec/tablet-sensor-files"
