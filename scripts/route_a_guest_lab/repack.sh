cd $LAB/work; export KDIR=$PWD/${COLL:-coll5} ARGS="$XARGS tb371fc-gpu=12 tb371fc-gpu-model=1 tb371fc-gpu-pool=16 "
#!/bin/bash
# ramboot.sh ROOT SECONDS DIALOGUE.json [extra qemu_check arguments]  (env KDIR N CPU ARGS)
W=$HWWORK; M=$LAB; L=$M/unixnu/scripts/route_a_tb371fc_hw_loader; r=$1 s=$2 d=$3; shift 3
K=${KDIR:-$M/work/coll3}/kernelcache.macos.plain.macho
U=$($W/root/apfs-build/apfs-tool $M/work/$r/root.raw volumes | awk 'NR==2{print $2}')
set -e; rm -rf $M/work/$r$N-run; rm -f /dev/shm/$r$N.img $M/work/$r$N.pack.json
[ -f $M/work/$r/root.vroot ] || python3 $L/../route_a_owner_ram_root/sign_root.py sign --private $M/key/owner.pem --image $M/work/$r/root.raw --volume-uuid $U --output $M/work/$r/root.vroot
python3 $M/work/packq.py ${RAMSZ:+--ram-size $RAMSZ} --kernel $K --seed-file $W/root/seed.bin --ramdisk $M/work/$r/root.raw --owner-manifest ${MANIFEST:-$M/work/$r/root.vroot} --trust-cache $M/work/$r/TrustCache.bin --placeholder-boot-policy --boot-uuid $U --qemu-serial --command-line "-v debug=0x14e -noprogress ${RD:-rootdev=md0} launchdsuffix=release ignition_level=0 ignition_force_dylib_root=rootfs $ARGS" --output /dev/shm/$r$N.img --report $M/work/$r$N.pack.json > /dev/null
rm -rf $M/work/$r$N-run
exit 0
