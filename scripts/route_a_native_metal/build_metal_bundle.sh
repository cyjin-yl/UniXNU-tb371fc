#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Build NativeMetal's Metal bundle for the A650 and macOS 27 on Linux.
#
#   build_metal_bundle.sh NATIVEMETAL SDK CLANG OUT
#
# NATIVEMETAL  a checkout of cyjin-yl/NativeMetal at NATIVEMETAL_REVISION with nativemetal-a650-macos.patch applied
# SDK          a macOS 27.3 SDK (private); stubs that name an architecture this lld does not know must have it removed
# CLANG        the project's clang (its lib/clang holds the compiler headers)
# OUT          a new directory; OUT/tree is what make_launchd_root.py takes as --own-tree
# MESA         optional environment: a Mesa source with a build in ../build (build_mesa_ir3.sh); without it the
#              bundle has no shader compiler and refuses to make pipelines
# AIR_CACHE_DIR optional private directory of precompiled A650 .nmir3 files, requires MESA
#
# The code is plain arm64 for the Armv8.2 cores of the SM8250: no pointer authentication, no instruction newer than
# the CPU. make_launchd_root.py signs it ad hoc.
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../.." && pwd)
nm=$(cd "$1" && pwd); sdk=$(cd "$2" && pwd); clang=$3; mkdir -p "$4"; out=$(cd "$4" && pwd)
# A failed incremental build must not leave the old publication marker set.
publish=$out/tree/System/Library/Extensions/NativeAdrenoMetal.publish
rm -f "$publish"
if [ -n "${AIR_CACHE_DIR:-}" ] && [ -z "${MESA:-}" ]; then
  echo "AIR_CACHE_DIR requires MESA for the bundle's AIR reader and cold misses" >&2
  exit 1
fi
resources=$(ls -d "$(dirname "$clang")"/../lib/clang/* | head -1)
cc() { "$clang" -target arm64-apple-macos27.0 -mcpu=apple-a11 -isysroot "$sdk" -resource-dir "$resources" "$@"; }
p=$nm/cpp/pm4-a740
air=${MESA:+$nm/cpp/air-to-nir}
[ -n "${MESA:-}" ] && flags= || flags=-DNM_V2_NO_AIR_COMPILER=1
if [ ! "$out/front.o" -nt "$nm/objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm" ] || [ "$(cat "$out/front.flags" 2>/dev/null)" != "$flags" ]; then
  cc -std=c++20 -stdlib=libc++ -fobjc-arc -fblocks -O2 -w $flags -I"$nm/schema/include" -I"$p/include" -I"$nm/cpp/air-to-nir/include" \
    -I"$nm/cpp/compiler-shim/include" -c "$nm/objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm" -o "$out/front.o"
  echo "$flags" > "$out/front.flags"
fi
objects=$out/front.o
for f in ib_writer emitter sysmem_3d gmem_a740 ubwc_a740 descriptors_a740; do
  [ "$out/$f.o" -nt "$p/src/$f.cpp" ] || cc -std=c++20 -stdlib=libc++ -O2 -w -I"$p/include" -I"$nm/schema/include" \
    -I"$p/third_party/mesa-registers/generated" -c "$p/src/$f.cpp" -o "$out/$f.o"
  objects="$objects $out/$f.o"
done
# the emitter once more for the registers and packets of the A650
for f in ib_writer emitter sysmem_3d gmem_a740; do
  [ "$out/a650_$f.o" -nt "$p/src/$f.cpp" ] || cc -std=c++20 -stdlib=libc++ -O2 -w -DNM_PM4_A6XX -I"$p/include" \
    -I"$nm/schema/include" -I"$p/third_party/mesa-registers/generated" -include pm4_a740/nm_pm4_a650_names.h \
    -c "$p/src/$f.cpp" -o "$out/a650_$f.o"
  objects="$objects $out/a650_$f.o"
done
libraries=
if [ -n "${MESA:-}" ]; then
  . "$here/mesa_ir3.env"
fi
CARGO_TARGET_DIR=$out/cargo cargo build --quiet --release --manifest-path "$nm/Cargo.toml" -p native-metal-v2-ffi --target aarch64-apple-darwin
bundle=$out/tree/System/Library/Extensions/NativeAdrenoMetal.bundle/Contents
mkdir -p "$bundle/MacOS"
${LD:-ld64.lld} -arch arm64 -platform_version macos 27.0 27.3 -syslibroot "$sdk" -bundle -undefined error -dead_strip \
  -o "$bundle/MacOS/NativeAdrenoMetal" $objects "$out/cargo/aarch64-apple-darwin/release/libnative_metal_v2_ffi.a" $libraries \
  -F"$sdk/System/Library/PrivateFrameworks" -framework Foundation -framework CoreFoundation -framework Metal \
  -framework IOSurface -framework IOKit -framework IOGPU -lobjc -lc++ -lSystem
cp "$here/Info.plist" "$bundle/Info.plist"
# the step by step check of the whole path, run by hand in the guest
mkdir -p "$out/tree/usr/local/bin"
for check in metal_check metal_fence_check; do
  cc -std=c++20 -stdlib=libc++ -fobjc-arc -fblocks -O1 -w -I"$root/drivers" -c "$here/$check.mm" -o "$out/$check.o"
  ${LD:-ld64.lld} -arch arm64 -platform_version macos 27.0 27.3 -syslibroot "$sdk" -dead_strip -o "$out/tree/usr/local/bin/$check" \
    "$out/$check.o" -framework Foundation -framework Metal -framework IOKit -lobjc -lc++ -lSystem
done
# a window on WindowServer's screen
cc -std=c17 -O1 -w -c "$here/window_check.c" -o "$out/window_check.o"
${LD:-ld64.lld} -arch arm64 -platform_version macos 27.0 27.3 -syslibroot "$sdk" -dead_strip -o "$out/tree/usr/local/bin/window_check" \
  "$out/window_check.o" -F"$sdk/System/Library/PrivateFrameworks" -framework CoreGraphics -framework CoreFoundation -framework SkyLight -lSystem
# the system symbols, asked from CoreUI and from AppKit
cc -fobjc-arc -fblocks -O1 -w -c "$here/symbol_check.m" -o "$out/symbol_check.o"
${LD:-ld64.lld} -arch arm64 -platform_version macos 27.0 27.3 -syslibroot "$sdk" -dead_strip -o "$out/tree/usr/local/bin/symbol_check" \
  "$out/symbol_check.o" -framework Foundation -framework CoreGraphics -framework CoreFoundation -lobjc -lSystem
# Screen limits and display-link timing in a logged-in GUI session
cc -fobjc-arc -fblocks -O2 -c "$here/display_refresh_check.m" -o "$out/display_refresh_check.o"
${LD:-ld64.lld} -arch arm64 -platform_version macos 27.0 27.3 -syslibroot "$sdk" -dead_strip -o "$out/tree/usr/local/bin/display_refresh_check" \
  "$out/display_refresh_check.o" -framework Foundation -framework CoreGraphics -framework CoreFoundation -framework IOKit -lobjc -lSystem
# the shaders of metal_check: metal_check /usr/local/share/a650_compute.metallib /usr/local/share/a650_draw.metallib
mkdir -p "$out/tree/usr/local/share"
${LLVM_AS:-llvm-as} "$here/a650_draw.ll" -o "$out/a650_draw.bc"
python3 "$here/make_metallib.py" "$out/tree/usr/local/share/a650_draw.metallib" "$out/a650_draw.bc" a650_vertex:vertex a650_fragment:fragment
python3 "$here/make_metallib.py" "$out/tree/usr/local/share/a650_compute.metallib" "$nm/cpp/air-to-nir/tests/a650_compute.bc" \
  a650_compute:kernel a650_half_fma:kernel a650_subgroup:kernel
python3 "$here/install_air_cache.py" "$nm/cpp/air-to-nir/tools/pack_air_cache.py" "$out" \
  "$bundle/Resources/air-cache.nmpack" "${AIR_CACHE_DIR:-}"
# the bundle publishes its device only beside this file
echo publish > "$publish"
