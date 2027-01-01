#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Build "Pen Pad.app" on Linux:  build.sh SDK CLANG OUT   (SDK, CLANG, LD: as for build_metal_bundle.sh). OUT is the own tree.
set -eu
here=$(cd "$(dirname "$0")" && pwd); sdk=$1; clang=$2; app="$3/Applications/Pen Pad.app/Contents"
mkdir -p "$app/MacOS"; work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
set --
if [ ! -d "$sdk/System/Library/Frameworks/AppKit.framework" ]; then     # only the names that are linked
	mkdir -p "$work/AppKit.framework"
	cat > "$work/AppKit.framework/AppKit.tbd" <<-'END'
		--- !tapi-tbd
		tbd-version:     4
		targets:         [ arm64-macos ]
		install-name:    '/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit'
		exports:
		  - targets:         [ arm64-macos ]
		    symbols:         [ _NSRectFill ]
		    objc-classes:    [ NSApplication, NSBezierPath, NSColor, NSEvent, NSMenu, NSView, NSWindow ]
		...
	END
	set -- -F "$work"
fi
"$clang" -target arm64-apple-macos27.0 -mcpu=apple-a11 -isysroot "$sdk" -resource-dir "$(ls -d "$(dirname "$clang")"/../lib/clang/* | head -1)" \
	-fobjc-arc -O2 -Wall -Wextra -Wno-unused-parameter -Werror -c "$here/PenPad.m" -o "$work/PenPad.o"
"${LD:-ld64.lld}" -arch arm64 -platform_version macos 27.0 27.3 -syslibroot "$sdk" -undefined error -dead_strip -adhoc_codesign \
	-o "$app/MacOS/PenPad" "$work/PenPad.o" "$@" -lSystem -lobjc -framework AppKit -framework Foundation -framework CoreFoundation
cp "$here/Info.plist" "$app/Info.plist"
