#!/bin/sh
# root.sh [--cached] OUT MIB SCRIPT [extra make_launchd_root arguments]
set -eu
driver=$LAB/unixnu/scripts/route_a_tb371fc_hw_loader/make_launchd_root.py
if [ "${1-}" = --cached ]; then
    driver=$LAB/work/mlr.py
    shift
fi
out=$LAB/work/$1 mib=$2 script=$3
shift 3

# Prefer the same translator as dsc/{cut,tr,seal}.sh. Older labs may only
# have a build under HWWORK. Never substitute it for an explicit selection.
tool=${SOSETTA_BIN:-$LAB/work/st/release/sosetta}
if [ -z "${SOSETTA_BIN:-}" ] && [ ! -e "$tool" ]; then
    tool=$HWWORK/sosetta-target/release/sosetta
fi
case "$tool" in
    /*) ;;
    *) echo "Use an absolute SOSETTA_BIN: $tool" >&2; exit 1 ;;
esac
if [ ! -f "$tool" ] || [ ! -x "$tool" ]; then
    echo "Sosetta CLI missing or not executable: $tool" >&2
    exit 1
fi
cd "$HWWORK"
set -- "$driver" \
    --image apple-in/RestoreRamDisk/141-22079-021.dmg \
    --image-sha256 c1a9ff0be65d2ed6f272ee5a285b97be0a6d5413906a997a6a784fab29f8b897 \
    --apfs-tool root/apfs-build/apfs-tool --sosetta "$tool" \
    --pacga-kernel chain2/startup-pan/kernel.macos27.corecrypto.macho \
    --script "$script" --mib "$mib" --output "$out" "$@"
if [ "${ROUTE_A_DESKTOP:-0}" = 1 ]; then
    set -- "$LAB/work/desktop.py" root "$@"
fi
exec nice taskset -c 2 python3 "$@" > "$out.log" 2>&1
