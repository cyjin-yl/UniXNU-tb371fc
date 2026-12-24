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

// The three kernels of NativeMetal's a650_compute.ll. Each says 64x1x1 threads for a group; two groups run.
static void dispatch(id<MTLDevice> device, id<MTLCommandQueue> queue, id<MTLComputePipelineState> pipeline, NSString *name) {
    enum { kThreads = 128 };
    const BOOL half = [name isEqualToString:@"a650_half_fma"], group = [name isEqualToString:@"a650_subgroup"];
    if (!half && !group && ![name isEqualToString:@"a650_compute"]) return;
    id<MTLBuffer> output = [device newBufferWithLength:4096 options:MTLResourceStorageModeShared];
    id<MTLBuffer> input = [device newBufferWithLength:4096 options:MTLResourceStorageModeShared];
    memset(output.contents, 0xA5, 4096);
    for (int i = 0; i < kThreads; ++i) static_cast<__fp16 *>(input.contents)[i] = i;
    id<MTLCommandBuffer> commands = [queue commandBuffer];
    id<MTLComputeCommandEncoder> encoder = [commands computeCommandEncoder];
    [encoder setComputePipelineState:pipeline];
    [encoder setBuffer:output offset:0 atIndex:0];
    [encoder setBuffer:input offset:0 atIndex:1];
    [encoder dispatchThreadgroups:MTLSizeMake(kThreads / 64, 1, 1) threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
    [encoder endEncoding];
    if (!finish(commands, "dispatch")) return;
    int wrong = 0, first = -1;
    const uint32_t width = uint32_t(pipeline.threadExecutionWidth), *words = static_cast<uint32_t *>(output.contents);
    for (int i = 0; i < kThreads; ++i) {
        const BOOL good = half ? static_cast<__fp16 *>(output.contents)[i] == i * 2 + 1
                               : words[i] == (group ? (i ^ 1) + width : i * 3u + 7);
        if (!good && !wrong++) first = i;
    }
    for (int i = half ? kThreads / 2 : kThreads; i < 1024; ++i) wrong += words[i] != 0xA5A5A5A5; // nothing beyond the threads
    step("dispatch result", !wrong, [NSString stringWithFormat:@"%@: %d wrong, first %d, words %08x %08x, width %u",
                                     name, wrong, first, words[0], words[1], width]);
}

// a650_draw.ll: a triangle over the lower left half, red, green and blue at the corners.
static void draw(id<MTLDevice> device, id<MTLCommandQueue> queue, id<MTLLibrary> library, MTLRenderPassDescriptor *pass) {
    NSError *error = nil;
    MTLRenderPipelineDescriptor *descriptor = [MTLRenderPipelineDescriptor new];
    descriptor.vertexFunction = [library newFunctionWithName:@"a650_vertex"];
    descriptor.fragmentFunction = [library newFunctionWithName:@"a650_fragment"];
    descriptor.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
    id<MTLRenderPipelineState> pipeline = [device newRenderPipelineStateWithDescriptor:descriptor error:&error];
    step("render pipeline", pipeline != nil, error.description);
    if (!pipeline) return;
    id<MTLCommandBuffer> commands = [queue commandBuffer];
    id<MTLRenderCommandEncoder> encoder = [commands renderCommandEncoderWithDescriptor:pass];
    [encoder setRenderPipelineState:pipeline];
    [encoder drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
    [encoder endEncoding];
    if (!finish(commands, "draw")) return;
    static uint32_t pixels[32][64];
    [pass.colorAttachments[0].texture getBytes:pixels bytesPerRow:256 fromRegion:MTLRegionMake2D(0, 0, 64, 32) mipmapLevel:0];
    int covered = 0, wrong = 0;
    for (int y = 0; y < 32; ++y) {
        for (int x = 0; x < 64; ++x) {
            // weights of the corners at the pixel center; those of the upper right half stay the clear color
            const float g = (x + 0.5f) / 64, b = 1 - (y + 0.5f) / 32, r = 1 - g - b;
            const uint32_t p = pixels[y][x];
            covered += p != 0xffff8040;
            if (fabsf(r) < 0.001f) continue; // on the edge
            if (r < 0) { wrong += p != 0xffff8040; continue; }
            const float want[3] = {b, g, r};
            BOOL good = p >> 24 == 255;
            for (int c = 0; c < 3; ++c) good &= fabsf((p >> (8 * c) & 255) - want[c] * 255) <= 1.5f;
            wrong += !good;
        }
    }
    step("draw result", !wrong, [NSString stringWithFormat:@"%d pixels wrong, %d covered, corners %08x %08x %08x %08x",
                                 wrong, covered, pixels[0][0], pixels[0][63], pixels[31][0], pixels[31][63]]);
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
                    if (pipeline) dispatch(device, queue, pipeline, name);
                } else {
                    step("function", function != nil, name);
                }
            }
            if ([library.functionNames containsObject:@"a650_vertex"]) draw(device, queue, library, pass);
        }
        return failures != 0;
    }
}
