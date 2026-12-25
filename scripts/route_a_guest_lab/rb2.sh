#!/bin/sh
# kernel + display, relink, collection coll6
M=$LAB; cd $M/work
$M/work/incontainer.sh $M/work/kbuild.sh 2>&1 | tail -4
[ -f k/native/report.json ] || { echo FAILED; exit 1; }
rm -rf coll6; CONTRACT=$M/work/k/startup/native-display/contract.json NATIVE=$M/work/k/native $M/work/coll.sh coll6 com.apple.filesystems.tmpfs com.apple.iokit.IOSurface com.apple.iokit.IOMobileGraphicsFamily com.apple.iokit.IOHIDFamily || { tail -5 coll6.log; echo FAILED; exit 1; }
echo COLLECTED
