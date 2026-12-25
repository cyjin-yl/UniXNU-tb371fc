#!/bin/bash
# ramboot.sh ROOT SECONDS DIALOGUE.json [extra qemu_check arguments]  (env KDIR N CPU ARGS)
W=$HWWORK; M=$LAB; L=$M/unixnu/scripts/route_a_tb371fc_hw_loader; r=$1 s=$2 d=$3; shift 3
K=${KDIR:-$M/work/coll3}/kernelcache.macos.plain.macho
U=$($W/root/apfs-build/apfs-tool $M/work/$r/root.raw volumes | awk 'NR==2{print $2}')
set -e; rm -rf $M/work/$r$N-run; rm -f $M/work/$r$N.img $M/work/$r$N.pack.json
[ -f $M/work/$r/root.vroot ] || python3 $L/../route_a_owner_ram_root/sign_root.py sign --private $M/key/owner.pem --image $M/work/$r/root.raw --volume-uuid $U --output $M/work/$r/root.vroot
python3 $L/pack.py --kernel $K --seed-file $W/root/seed.bin --ramdisk $M/work/$r/root.raw --owner-manifest ${MANIFEST:-$M/work/$r/root.vroot} --trust-cache $M/work/$r/TrustCache.bin --placeholder-boot-policy --boot-uuid $U --qemu-serial --command-line "-v debug=0x14e -noprogress ${RD:-rootdev=md0} launchdsuffix=release ignition_level=0 ignition_force_dylib_root=rootfs $ARGS" --output $M/work/$r$N.img --report $M/work/$r$N.pack.json > /dev/null
rm -rf $M/work/$r$N-run
nice taskset -c ${CPU:-2,3} python3 $L/qemu_check.py --qemu $W/root/qemu-tb371fc --image $M/work/$r$N.img --kernel $K --output $M/work/$r$N-run --clock-mode instruction-1ns --panel-history 5 --dialogue $d --until RA_END --seconds $s "$@" > $M/work/$r$N-run.log 2>&1
rm -f $M/work/$r$N.img $M/work/$r$N.pack.json
