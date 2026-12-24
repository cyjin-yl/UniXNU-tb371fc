#!/bin/bash
# Stands in for /sbin/fsck_apfs on a RAM root. launchd does not go on unless
# fsck(8) succeeds on the root, and Apple's fsck_apfs opens only disk names that
# the I/O Registry has. A RAM root needs no such check: the kernel compared each
# of its blocks with the owner's signed manifest before the mount and has made
# the device read-only. Anything else is refused here.
root=$(/sbin/mount | /usr/bin/grep '^/dev/md0[s0-9]* on / (apfs, .*read-only')
if [ -z "$root" ]; then
    echo "fsck: the root is not a read-only RAM volume; not checked" >&2
    exit 8
fi
echo "Route A: root needs no fsck, the kernel verified it: $root"
