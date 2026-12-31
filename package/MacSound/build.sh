#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Build the sound server's plug-in on Linux:  build.sh SDK CLANG OUT   (SDK, CLANG, LD: as for build_metal_bundle.sh; no CoreAudio needed)
# OUT is a tree for make_launchd_root.py's --own-tree, which signs it ad hoc.
set -eu
here=$(cd "$(dirname "$0")" && pwd); sdk=$1; clang=$2
bundle=$3/System/Library/Audio/Plug-Ins/HAL/TabletSound.driver/Contents
mkdir -p "$bundle/MacOS"
object=$(mktemp)
trap 'rm -f "$object"' EXIT
"$clang" -target arm64-apple-macos27.0 -mcpu=apple-a11 -isysroot "$sdk" -resource-dir "$(ls -d "$(dirname "$clang")"/../lib/clang/* | head -1)" \
  -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-four-char-constants -Wno-multichar -fvisibility=hidden -c "$here/TabletSound.c" -o "$object"
"${LD:-ld64.lld}" -arch arm64 -platform_version macos 27.0 27.3 -syslibroot "$sdk" -bundle -undefined error -dead_strip \
  -o "$bundle/MacOS/TabletSound" "$object" -framework CoreFoundation -lSystem
cp "$here/Info.plist" "$bundle/Info.plist"
