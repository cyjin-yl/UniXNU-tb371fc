#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Stands in for Apple's apfs_boot_util on an owner-verified read-only block root.
# The single read-only APFS volume carries the system tree (including dyld_shared_cache
# and System/Library/Templates/Data). What is written goes to the Data volume, which the kernel has mounted with its firmlinks
# (ram_root.c, data_seed.py). Without it there are memory volumes at /private/var, /private/tmp, /Library and /Users, filled here.
[ "$1" = 1 ] || exit 0
exec > /dev/console 2>&1
/sbin/mount | /usr/bin/grep " on /System/Volumes/Data (apfs" && exit 0
for volume in /private/var /private/tmp /Library /Users; do
    /sbin/mount | /usr/bin/grep " on $volume (tmpfs" || { echo "Route A: no memory volume on $volume"; exit 1; }
done
/bin/mkdir -p /Library/Preferences /Library/Caches /Library/Keychains '/Library/Application Support' \
    /Library/Caches/ColorSync /Library/ColorSync/Profiles || exit 1 # colorsyncd refuses every display when its cache directory is not there
/bin/chmod 1777 /Library/Caches # as on macOS: services with an account of their own keep their cache here (_iconservices)
cd /private/var || exit 1
/bin/mkdir -p run tmp boot log/asl db/diagnostics db/uuidtext db/launchd.db db/mds/system db/mds/messages db/CoreDuet/Knowledge protected folders \
    root/Library/Preferences ma vm install spool || exit 1
/bin/chmod 1777 tmp
# Services stop when their account's home directory is not there (biomed, audiomxd). The list is made from the account records. System
# Integrity Protection keeps some of them for one program (appinstalld): those stay away, and the boot goes on.
list=/usr/libexec/route-a/home.list
if [ -f $list ]; then
    homes=()
    while read -r user group home; do [ -d "$home" ] || homes+=("$home"); done < $list
    /bin/mkdir -p "${homes[@]}"
    /bin/chmod 700 "${homes[@]}"
    while read -r user group home; do [ -d "$home" ] && /usr/sbin/chown "$user:$group" "$home"; done < $list
fi
# A home that came with Templates/Data belongs to the first account.
for home in /Users/*/; do
    [ -d "$home" ] || continue
    /bin/mkdir -p "${home}Library/Preferences" "${home}Library/Caches" "${home}Library/Application Support" "${home}Desktop" || exit 1
    /usr/sbin/chown -R 501:20 "$home" && /bin/chmod 700 "$home" || exit 1
done
/bin/mkdir -m 1777 /Users/Shared
exit 0
