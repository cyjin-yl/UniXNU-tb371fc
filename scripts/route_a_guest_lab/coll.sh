#!/bin/sh
# coll.sh OUT [extra kext roots]
W=$HWWORK; M=$LAB; export PYTHONPATH=$M/pydeps PYTHONDONTWRITEBYTECODE=1
o=$1; shift; roots=""; for r in com.apple.security.AppleImage4 com.apple.security.Image4 com.apple.iokit.IOCryptoAcceleratorFamily com.apple.driver.AppleMobileFileIntegrity com.apple.kec.pthread com.apple.iokit.IOStorageFamily com.apple.filesystems.apfs com.apple.AppleFSCompression.AppleFSCompressionTypeZlib com.apple.AppleFSCompression.AppleFSCompressionTypeDataless com.apple.kec.Libm com.apple.security.sandbox com.apple.security.quarantine com.apple.AppleSystemPolicy "$@"; do roots="$roots --root $r"; done
rm -rf $M/work/$o
exec nice taskset -c 2,3 python3 $M/unixnu/scripts/build_route_a_macos_fileset.py --native-report ${NATIVE:-$W/chain2/native-launchd}/report.json --kernelcache $W/chain2/kernelcache.release.mac17j.raw --build-manifest $W/chain2/BuildManifest.plist --xnuprelink $W/chain2/XnuPrelink --loader-sources $W/chain/loader-src $roots ${CONTRACT:+--native-provider-contract $CONTRACT} --early-amfi --output $M/work/$o > $M/work/$o.log 2>&1
