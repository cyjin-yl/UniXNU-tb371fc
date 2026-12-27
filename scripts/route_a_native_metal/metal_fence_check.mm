// SPDX-License-Identifier: BSD-2-Clause-Patent
// QEMU macOS guest only. Run without Metal validation wrappers or concurrent work on this device.
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <Metal/Metal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "Adreno650/NativeAdrenoABI.h"
#include "metal_fence_check.h"

using namespace MetalFenceCheck;

@protocol NativeMetalCounters
- (NSDictionary<NSString *, NSNumber *> *)nmTelemetrySnapshot;
@end

// The pinned NativeAdreno clients share one timeline. A second connection can poll a
// retired fence even after NativeMetal has released its job (Submit::wait -> observeFence).
struct Observer {
    io_connect_t connection = 0;
    uint32_t selector = 0;
    static constexpr uint32_t magic = 0x4e544e4c;
    ~Observer() { if (connection) IOServiceClose(connection); }

    bool open() {
        io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOAccelerator"));
        if (!service) return false;
        kern_return_t result = IOServiceOpen(service, mach_task_self(), 0x4147, &connection);
        IOObjectRelease(service);
        if (result) return false;
        const uint32_t probe[] = {magic, UINT32_MAX};
        for (; selector < 256; ++selector) {
            if (!IOConnectCallStructMethod(connection, selector, probe, sizeof probe, nullptr, nullptr)) {
                const uint32_t query[] = {magic, NativeAdrenoMethodGetDeviceInfo};
                NativeAdrenoAbiDeviceInfo info{};
                size_t size = sizeof info;
                return !IOConnectCallStructMethod(connection, selector, query, sizeof query, &info, &size)
                    && size == sizeof info && info.chip_id == 0x06050002
                    && poll(0) == kIOReturnBadArgument;
            }
        }
        return false;
    }

    int32_t poll(uint64_t value) const {
        const struct { uint32_t tag, method; NativeAdrenoAbiWaitFence wait; } request =
            {magic, NativeAdrenoMethodWaitFence, {value, 0}};
        return IOConnectCallStructMethod(connection, selector, &request, sizeof request, nullptr, nullptr);
    }
};

static bool run(id<MTLDevice, NativeMetalCounters> device, id<MTLCommandQueue> queue,
                const Observer *observer, const Copy &copy, uint64_t &previous) {
    // The callback drain may release the encoder's references before the final CPU read.
    __attribute__((objc_precise_lifetime)) id<MTLBuffer> source = [device newBufferWithLength:bytes options:MTLResourceStorageModeShared];
    __attribute__((objc_precise_lifetime)) id<MTLBuffer> target = [device newBufferWithLength:bytes options:MTLResourceStorageModeShared];
    auto *s = static_cast<uint8_t *>(source.contents);
    auto *t = static_cast<uint8_t *>(target.contents);
    id<MTLCommandBuffer> cb = [queue commandBuffer];
    id<MTLBlitCommandEncoder> encoder = [cb blitCommandEncoder];
    if (!s || !t || !encoder) { puts("FAIL buffer/encoder"); return false; }
    for (size_t i = 0; i < bytes; ++i) s[i] = copy.input(i);
    memset(t, poison, bytes);
    NSDictionary *before = [device nmTelemetrySnapshot];
    [encoder copyFromBuffer:source sourceOffset:copy.src toBuffer:target destinationOffset:copy.dst size:copy.length];
    [encoder endEncoding];

    // Pinned NMV2CommandBuffer fields. Capture the segment before commit clears it.
    // kNMV2SegCpuBlit == 2. Unknown fields throw and fail the probe.
    NSArray *segments = [(NSObject *)cb valueForKey:@"segments"];
    bool cpu = segments.count == 1 && [[segments.firstObject valueForKey:@"kind"] unsignedIntValue] == 2;
    if (segments.count && !cpu) { puts("FAIL unexpected segments"); return false; }
    __block Report report{};
    report.gpuCommands = [[(NSObject *)cb valueForKey:@"hasGpuCommands"] boolValue];
    report.deferredCpuCopy = cpu;
    report.earlyWrites = copy.mismatches(s, t, false);
    report.poll = kIOReturnNotReady;
    [cb addScheduledHandler:^(id<MTLCommandBuffer> command) {
        report.onScheduled(!command.error);
    }];
    [cb addCompletedHandler:^(id<MTLCommandBuffer> command) {
        report.onCompleted(command.status == MTLCommandBufferStatusCompleted && !command.error);
        report.fence = [[(NSObject *)command valueForKey:@"fenceValue"] unsignedLongLongValue];
        if (report.fence && report.fence <= UINT32_MAX) report.poll = observer->poll(report.fence);
    }];
    [cb commit];
    [cb waitUntilCompleted]; // NativeMetal drains both ordered handler queues before returning here.
    report.statusOK &= cb.status == MTLCommandBufferStatusCompleted && !cb.error;
    NSDictionary *after = [device nmTelemetrySnapshot];
    for (NSString *key in @[@"submit_count", @"completed_count"]) {
        if (!before[key] || !after[key]) { puts("FAIL missing telemetry"); return false; }
    }
    report.submissions = [after[@"submit_count"] unsignedLongLongValue] - [before[@"submit_count"] unsignedLongLongValue];
    report.completions = [after[@"completed_count"] unsignedLongLongValue] - [before[@"completed_count"] unsignedLongLongValue];
    if (report.statusOK) report.wrong = copy.mismatches(s, t, true);
    const char *error = report.failure(copy, previous);
    printf("%s expected=%s gpu=%d cpu=%d submit=%llu retire=%llu fence=%llu poll=%x scheduled=%u completed=%u "
           "ordered=%d statusOK=%d early=%zu wrong=%zu %s\n", error ? "FAIL" : "ok", copy.cpu ? "cpu" : "gpu",
           report.gpuCommands, report.deferredCpuCopy, report.submissions, report.completions, report.fence,
           unsigned(report.poll), report.scheduled, report.completed, report.inOrder, report.statusOK,
           report.earlyWrites, report.wrong, error ?: "");
    if (report.fence) previous = report.fence;
    return !error;
}

int main() {
    @autoreleasepool {
        setvbuf(stdout, nullptr, _IONBF, 0);
        alarm(60);
        for (id<MTLDevice> device in MTLCopyAllDevices()) {
            if (![device.name isEqualToString:@"Qualcomm Adreno 650 (NativeMetal V2)"] ||
                ![device respondsToSelector:@selector(nmTelemetrySnapshot)]) continue;
            id<MTLCommandQueue> queue = [device newCommandQueue];
            Observer observer;
            if (!queue || !observer.open()) { puts("FAIL queue/A650 observer"); return 1; }
            uint64_t previous = 0;
            for (const Copy &copy : cases) {
                if (!run((id<MTLDevice, NativeMetalCounters>)device, queue, &observer, copy, previous)) return 1;
            }
            puts("PASS metal_fence_check: two GPU copies and one deferred CPU control");
            return 0;
        }
        puts("FAIL NativeMetal A650 device/telemetry");
        return 1;
    }
}
