/* SPDX-License-Identifier: MIT
 * Boot-arg selector shim for compiling the frozen Stage 6A TB371FC UFS
 * transport (scripts/route_a_tb371fc_ufs/source/route_a_tb371fc_ufs_transport.cpp)
 * into the macOS 27 normal-boot bridge (rootdev=ufs0 without rd=).
 *
 * Keeps Stage 6A frozen sources byte-for-byte untouched while allowing
 * selectedBoard() to accept native-ufs-apfs-root=1 with EITHER rd=ufs0 OR
 * (when rd= is absent) rootdev=ufs0, preserving the SecureDT /compatible check
 * and failing closed on every other combination.
 */
#ifndef ROUTE_A_OWNER_UFS_TRANSPORT_BOOTARG_H
#define ROUTE_A_OWNER_UFS_TRANSPORT_BOOTARG_H

#ifdef KERNEL
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#else
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#endif

static inline boolean_t
route_a_ufs_transport_parse_boot_argn(const char *arg_string, void *arg_ptr, int max_arg)
{
    if (PE_parse_boot_argn(arg_string, arg_ptr, max_arg)) {
        return TRUE;
    }
    /* Only when rd= is absent, synthesize "ufs0" for the transport board check if
     * native-ufs-apfs-root=1 and rootdev=ufs0 are explicitly set. Any explicit
     * rd= (e.g. rd=md0) returned TRUE above and is never overridden here. */
    if (arg_string != NULL && strcmp(arg_string, "rd") == 0) {
        uint32_t selected = 0;
        char rootdev[16] = {0};
        if (PE_parse_boot_argn("native-ufs-apfs-root", &selected, (int)sizeof(selected)) &&
            selected == 1U &&
            PE_parse_boot_argn("rootdev", rootdev, (int)sizeof(rootdev)) &&
            memcmp(rootdev, "ufs0\0", 5) == 0) {
            if (arg_ptr == NULL || max_arg < 5) {
                return FALSE;
            }
            memcpy(arg_ptr, "ufs0\0", 5);
            return TRUE;
        }
    }
    return FALSE;
}

#endif /* ROUTE_A_OWNER_UFS_TRANSPORT_BOOTARG_H */
