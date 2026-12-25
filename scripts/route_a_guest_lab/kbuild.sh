#!/bin/sh
# kbuild.sh : startup increment + fileset relink into $LAB/work/k
set -e
R=$LAB/unixnu/scripts; export PYTHONPATH=$HWWORK/chain2/pydeps PYTHONDONTWRITEBYTECODE=1
rm -rf $LAB/work/k; mkdir $LAB/work/k
nice python3 $R/build_route_a_macos_startup.py --build-root $HWWORK/kernel-build --build-report $HWWORK/chain/corecrypto/report.json --loader-sources $HWWORK/chain/loader-src --nm /usr/bin/llvm-nm --with-amfi-stack --with-vm-hint --with-native-pan --with-launchd --with-native-adreno --adreno-sqe $LAB/work/a650_sqe.fw --adreno-encoder $LAB/work/liba650_pm4_ffi.a --display-kernelcache $HWWORK/chain2/kernelcache.release.mac17j.raw --owner-ram-root-key $LAB/key/owner.vrkey --verified-root $LAB/vr --output $LAB/work/k/startup
nice python3 $R/relink_route_a_fileset.py --build-report $LAB/work/k/startup/report.json --output $LAB/work/k/native > $LAB/work/k/relink.log 2>&1 || { tail -30 $LAB/work/k/relink.log; exit 1; }
echo RELINKED
