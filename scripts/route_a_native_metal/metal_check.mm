// SPDX-License-Identifier: BSD-2-Clause-Patent
// Runs in the guest: every step from the user client of the accelerator to pixels that the GPU drew, with the first
// failing step by name. build_metal_bundle.sh puts it at /usr/local/bin/metal_check.
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <Metal/Metal.h>
#include "Adreno650/NativeAdrenoABI.h"

static int failures;
static void step(const char *name, BOOL ok, NSString *detail) {
    printf("%s %s %s\n", ok ? "ok  " : "FAIL", name, detail ? detail.UTF8String : "");
    fflush(stdout);
    failures += !ok;
}

static void userClient(void) {
    io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOAccelerator"));
    step("service", service != 0, nil);
    io_connect_t connection = 0;
    kern_return_t kr = IOServiceOpen(service, mach_task_self(), 0x4147, &connection);
    step("open", kr == 0, [NSString stringWithFormat:@"%x", kr]);
    if (kr) return;
    const uint32_t probe[2] = {0x4E544E4C, 0xFFFFFFFF};
    uint32_t selector = 0;
    for (; selector < 256; ++selector)
        if (!(kr = IOConnectCallStructMethod(connection, selector, probe, sizeof probe, NULL, NULL))) break;
    step("selector", kr == 0, [NSString stringWithFormat:@"%u %x", selector, kr]);
    const struct { const char *name; uint32_t method, in, out; } calls[] = {
        {"query", 1, 0, sizeof(struct NativeAdrenoAbiParams)},
        {"device info", 15, 0, sizeof(struct NativeAdrenoAbiDeviceInfo)},
        {"queue", 11, 8, 8},
        {"status", 8, 0, 16},
    };
    for (size_t i = 0; i < sizeof calls / sizeof *calls; ++i) {
        uint32_t in[4] = {0x4E544E4C, calls[i].method}, out[32] = {0};
        size_t size = calls[i].out;
        kr = IOConnectCallStructMethod(connection, selector, in, 8 + calls[i].in, out, &size);
        step(calls[i].name, kr == 0, [NSString stringWithFormat:@"%x: %x %x %x %x %x %x %x %x", kr, out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]]);
    }
    IOServiceClose(connection);
}

static BOOL finish(id<MTLCommandBuffer> commands, const char *name) {
    [commands commit];
    [commands waitUntilCompleted];
    const BOOL ok = commands.status == MTLCommandBufferStatusCompleted;
    step(name, ok, commands.error.description);
    return ok;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        userClient();
        NSArray<id<MTLDevice>> *devices = MTLCopyAllDevices();
        id<MTLDevice> device = devices.firstObject;
        step("device", device != nil, device.name);
        if (!device) return 1;
        id<MTLCommandQueue> queue = [device newCommandQueue];

        id<MTLBuffer> source = [device newBufferWithLength:65536 options:MTLResourceStorageModeShared];
        id<MTLBuffer> target = [device newBufferWithLength:65536 options:MTLResourceStorageModeShared];
        step("buffers", queue && source && target, nil);
        auto *s = static_cast<uint32_t *>(source.contents), *t = static_cast<uint32_t *>(target.contents);
        for (uint32_t i = 0; i < 16384; ++i) s[i] = i * 2654435761u;
        id<MTLCommandBuffer> commands = [queue commandBuffer];
        id<MTLBlitCommandEncoder> blit = [commands blitCommandEncoder];
        [blit copyFromBuffer:source sourceOffset:0 toBuffer:target destinationOffset:0 size:65536];
        [blit endEncoding];
        if (finish(commands, "copy")) step("copy result", !memcmp(s, t, 65536), nil);

        MTLTextureDescriptor *descriptor = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                                                              width:64 height:32 mipmapped:NO];
        descriptor.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
        descriptor.storageMode = MTLStorageModeShared;
        id<MTLTexture> texture = [device newTextureWithDescriptor:descriptor];
        step("texture", texture != nil, nil);
        MTLRenderPassDescriptor *pass = [MTLRenderPassDescriptor renderPassDescriptor];
        pass.colorAttachments[0].texture = texture;
        pass.colorAttachments[0].loadAction = MTLLoadActionClear;
        pass.colorAttachments[0].storeAction = MTLStoreActionStore;
        pass.colorAttachments[0].clearColor = MTLClearColorMake(1, 0.5, 0.25, 1);
        commands = [queue commandBuffer];
        [[commands renderCommandEncoderWithDescriptor:pass] endEncoding];
        uint32_t pixels[64 * 32] = {0};
        if (finish(commands, "clear")) {
            [texture getBytes:pixels bytesPerRow:256 fromRegion:MTLRegionMake2D(0, 0, 64, 32) mipmapLevel:0];
            step("clear result", pixels[0] == 0xffff8040 && pixels[64 * 32 - 1] == 0xffff8040, [NSString stringWithFormat:@"%08x %08x", pixels[0], pixels[64 * 32 - 1]]);
        }

        for (int i = 1; i < argc; ++i) { // metal libraries whose functions must compile for the A650
            NSError *error = nil;
            id<MTLLibrary> library = [device newLibraryWithURL:[NSURL fileURLWithPath:@(argv[i])] error:&error];
            step("library", library != nil, error ? error.description : @(argv[i]));
            for (NSString *name in library.functionNames) {
                id<MTLFunction> function = [library newFunctionWithName:name];
                if (function.functionType == MTLFunctionTypeKernel) {
                    id<MTLComputePipelineState> pipeline = [device newComputePipelineStateWithFunction:function error:&error];
                    step("kernel", pipeline != nil, pipeline ? name : [name stringByAppendingFormat:@" %@", error]);
                } else {
                    step("function", function != nil, name);
                }
            }
        }
        return failures != 0;
    }
}
