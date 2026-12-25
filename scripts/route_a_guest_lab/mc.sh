# mc.sh COMMAND [SECONDS] [UNTIL]
cd $LAB/work; export A650_RAW=/dev/shm/snap2/raw A650_LOOK=/dev/shm/look
timeout ${LIM:-420} python3 -u snap.py /dev/shm/snap2 ../qbuild/qemu-system-aarch64 ${2:-60} "$1" ${3:-NEVER} 2>&1 | grep -av 'Launch Constraint\|launchd|\|Subsystem: launchd\|^$' | tail -45 | cut -c1-260
