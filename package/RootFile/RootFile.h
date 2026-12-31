/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef ROOT_FILE_H
#define ROOT_FILE_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Firmware is the user's and stays out of the kernel: the root volume has it, below this directory, under the names that Linux uses. */
#define ROOT_FILE_FIRMWARE "/usr/local/share/firmware/"
/* A whole file. Not before rootvnode is there. The caller gives it back with root_file_free(). */
int root_file_read(const char *path, size_t limit, void **data, size_t *size);
void root_file_free(void *data, size_t size);
#ifdef __cplusplus
}
#endif
#endif
