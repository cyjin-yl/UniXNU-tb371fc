#!/bin/bash
# Stands in for Apple's apfs_boot_util on a RAM root; mount(8) runs it with the
# boot phase (1 or 2) as its argument, and launchd stops if it fails.
#
# Apple's program mounts the Data, Preboot and VM volumes of the boot volume
# group, which it finds in the I/O Registry. A RAM root is a single read-only
# volume with no registry entry and no group. The kernel has already mounted
# memory on /private/var, /private/tmp and /Library (route_a_owner_ram_root/ram_root.c);
# this step checks that and lays out the first and the last, except for what System Integrity
# Protection keeps to itself (empty, db/timezone).
[ "$1" = 1 ] || exit 0
exec > /dev/console 2>&1
for volume in /private/var /private/tmp /Library; do
    /sbin/mount | /usr/bin/grep " on $volume (tmpfs" || { echo "Route A: no memory volume on $volume"; exit 1; }
done
/bin/mkdir -p /Library/Preferences /Library/Caches /Library/Keychains '/Library/Application Support' || exit 1
cd /private/var || exit 1
/bin/mkdir -p run tmp boot log/asl db/diagnostics db/uuidtext db/launchd.db db/mds/system db/mds/messages folders \
    root/Library/Preferences ma vm install spool || exit 1
/bin/chmod 1777 tmp
