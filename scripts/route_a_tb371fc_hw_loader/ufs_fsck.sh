#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Stands in for /sbin/fsck_apfs on an owner-verified read-only block root.
# launchd refuses to continue unless fsck(8) succeeds on /, and the kernel
# verifies each 4 KiB block on demand against OwnerRootManifest
# (UniXNU VerifiedRoot RSA-3072 + SHA-256 table) on read-only IOBlockStorageDevice.
# Anything other than a read-only APFS volume on /dev/diskNsM is refused here.
root=$(/sbin/mount | /usr/bin/grep -E '^/dev/disk[0-9]+s[0-9]+ on / \(apfs, .*read-only')
if [ -z "$root" ]; then
    echo "fsck: expected a read-only APFS volume" >&2
    exit 8
fi
echo "Route A: kernel verifies the read-only root on demand: $root"
