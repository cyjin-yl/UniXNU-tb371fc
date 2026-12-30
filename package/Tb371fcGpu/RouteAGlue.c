// SPDX-License-Identifier: BSD-2-Clause-Patent
// What the Route A macOS kernel lacks around the GPU driver. There the driver is linked into the kernel, without the display
// hand-off, the IOGPU accelerator, the UFS log and the GMU and zap images of the iPadOS-based port. Each stand-in reports that
// absence; none of them does the missing part's work.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <kern/startup.h>
#include <IOKit/IOReturn.h>

void native_gpu_probe(void);
// It returns at once without the tb371fc-gpu boot-arg and otherwise starts its own thread.
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, native_gpu_probe);

void native_gop_handoff_close(const bool *closed);
void native_gop_handoff_close(const bool *closed) {(void)closed;}
IOReturn native_gop_handoff_call(const bool *closed, uint32_t op, void *task, const void *in, size_t in_size, void *out, size_t out_size);
IOReturn native_gop_handoff_call(const bool *closed, uint32_t op, void *task, const void *in, size_t in_size, void *out, size_t out_size) {
    (void)closed; (void)op; (void)task; (void)in; (void)in_size; (void)out; (void)out_size;
    return kIOReturnUnsupported;
}
void *native_gop_handoff_memory(void);
void *native_gop_handoff_memory(void) {return NULL;}

int boot_log_export_put(uint32_t generation, uint32_t total, uint32_t offset, const void *data, uint32_t size);
int boot_log_export_put(uint32_t generation, uint32_t total, uint32_t offset, const void *data, uint32_t size) {
    (void)generation; (void)total; (void)offset; (void)data; (void)size;
    return -1;
}

// Mode 12 stops before these: the IOGPUFamily parent class does not exist here.
void native_adreno_accelerator_static_init(void) __asm__("__GLOBAL__sub_I_NativeAdrenoAccelerator.cpp");
void native_adreno_accelerator_static_init(void) {}
void *native_adreno_accelerator_allocate(void);
void *native_adreno_accelerator_allocate(void) {return NULL;}
unsigned native_adreno_accelerator_instance_size(void);
unsigned native_adreno_accelerator_instance_size(void) {return 0;}

// Empty: modes 7 and 10 then say that no image is linked. route_a_native_adreno.py --adreno-board-firmware links the real ones.
#ifndef TB371FC_BOARD_GPU_FIRMWARE
const uint8_t native_gpu_gmu_firmware[4] = {0}, native_gpu_zap_firmware[4] = {0};
const uint32_t native_gpu_gmu_firmware_size = 0, native_gpu_zap_firmware_size = 0;
#endif
