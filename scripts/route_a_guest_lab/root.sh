#!/bin/sh
# root.sh OUT MIB SCRIPT [extra make_launchd_root arguments]
W=$HWWORK; M=$LAB; o=$1 m=$2 s=$3; shift 3; cd $W
P=$(python3 -c "import json;print(json.load(open('root/launchd1/report.json'))['pacga_kernel_sha256'])")
exec nice taskset -c 2 python3 $M/unixnu/scripts/route_a_tb371fc_hw_loader/make_launchd_root.py --image apple-in/RestoreRamDisk/141-22079-021.dmg --image-sha256 c1a9ff0be65d2ed6f272ee5a285b97be0a6d5413906a997a6a784fab29f8b897 --apfs-tool root/apfs-build/apfs-tool --sosetta sosetta-target/release/sosetta --pacga-kernel chain2/startup-pan/kernel.macos27.corecrypto.macho --script $s --mib $m --output $M/work/$o "$@" > $M/work/$o.log 2>&1
