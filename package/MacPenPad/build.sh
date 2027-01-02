#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Build on Linux with the SDK, CLANG and LD used by build_metal_bundle.sh.
# Seal the resulting app on macOS before including it in the own tree.
set -eu
seal_pen_pad() {
	bundle="$1/Applications/Pen Pad.app"
	test "$(uname -s)" = Darwin || { echo 'Pen Pad signing requires macOS' >&2; exit 1; }
	test -x "$bundle/Contents/MacOS/PenPad"
	test "$(plutil -extract CFBundleIdentifier raw -o - "$bundle/Contents/Info.plist")" = org.tb371fc.penpad
	test "$(plutil -extract CFBundleExecutable raw -o - "$bundle/Contents/Info.plist")" = PenPad
	/usr/bin/codesign --force --sign - --pagesize 4096 --timestamp=none "$bundle"
	test -s "$bundle/Contents/_CodeSignature/CodeResources"
	/usr/bin/codesign --verify --strict "$bundle"
	details=$(/usr/bin/codesign --display --verbose=4 "$bundle" 2>&1)
	printf '%s\n' "$details" | grep -qx 'Page size=4096'
}

if [ "$#" = 2 ] && [ "$1" = --sign ]; then
	seal_pen_pad "$2"
	exit 0
fi
if [ "$#" != 3 ]; then
	echo "usage: $0 SDK CLANG OUT | $0 --sign OUT" >&2
	exit 2
fi

here=$(cd "$(dirname "$0")" && pwd)
sdk=$1
clang=$2
out=$3
app="$out/Applications/Pen Pad.app/Contents"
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
if [ "$(uname -s)" = Darwin ]; then
	seal_pen_pad "$out"
else
	rm -f "$app/_CodeSignature/CodeResources"
	echo 'Seal the completed Pen Pad bundle on macOS with build.sh --sign OUT' >&2
fi
