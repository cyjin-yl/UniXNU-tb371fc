cd $LAB/unixnu; MESA=$PWD/../mesa/src LD=/usr/bin/ld64.lld-18 sh scripts/route_a_native_metal/build_metal_bundle.sh ../nm ../sdk/S $HWWORK/toolchain/llvm/bin/clang ../work/mb 2>&1 | grep -A6 "error\|undefined" | head -40
ls -la ../work/mb/tree/usr/local/bin ../work/mb/tree/System/Library/Extensions/NativeAdrenoMetal.bundle/Contents/MacOS | grep "^-"
