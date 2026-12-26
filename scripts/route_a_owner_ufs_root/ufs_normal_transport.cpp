/* SPDX-License-Identifier: BSD-2-Clause-Patent
 * Staging translation unit that compiles the frozen Stage 6A TB371FC UFS
 * transport (scripts/route_a_tb371fc_ufs/source/route_a_tb371fc_ufs_transport.cpp)
 * unchanged while adapting only its selectedBoard() PE_parse_boot_argn("rd", ...)
 * query to accept normal UFS boot (native-ufs-apfs-root=1 rootdev=ufs0, no rd=).
 *
 * Compiled in place of route_a_tb371fc_ufs_transport.cpp by route_a_owner_ufs_root
 * so every extern "C" transport symbol and diagnostic global has exactly one
 * definition in the linked kernel.
 */
#if !defined(XNU_NATIVE_TB371FC_UFS) || !XNU_NATIVE_TB371FC_UFS || \
    !defined(XNU_OWNER_UFS_NORMAL_BOOT) || !XNU_OWNER_UFS_NORMAL_BOOT
#error ufs_normal_transport.cpp requires XNU_NATIVE_TB371FC_UFS=1 and XNU_OWNER_UFS_NORMAL_BOOT=1
#endif

/* Pre-include every header pulled in by route_a_tb371fc_ufs_transport.cpp so all
 * header guards are active and the real PE_parse_boot_argn declaration is visible
 * before redirecting PE_parse_boot_argn inside this translation unit only. */
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <libkern/c++/OSSharedPtr.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <pexpert/device_tree.h>
#include <sys/errno.h>
#include <vm/vm_kern.h>
#include "route_a_tb371fc_ufs.h"
#include "ufs_transport_bootarg.h"

#define PE_parse_boot_argn route_a_ufs_transport_parse_boot_argn
#include "route_a_tb371fc_ufs_transport.cpp"
#undef PE_parse_boot_argn
