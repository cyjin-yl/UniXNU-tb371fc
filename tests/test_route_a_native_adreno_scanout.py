"""The 2D engine's stream for the frame copy: the header is compiled for the host and its words are read back."""
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROGRAM = r"""
#include "NativeAdrenoScanout.h"
#include <stdio.h>
int main(void)
{
    uint32_t w[NativeAdrenoScanoutWords];
    NativeAdrenoScanoutBlit b = {0x12000000, 0x10000000, 0x1f001000, 23552, 11776, 2944, 1840, 0, 0, 0, 0, 2944, 1840, 1};
    size_t n = NativeAdrenoScanoutStream(&b, w);
    for (size_t i = 0; i < n; ++i) printf("%08x ", w[i]);
    b.width = 2945; printf("\n%zu", NativeAdrenoScanoutStream(&b, w));
    b.width = 2944; b.source_stride = 23550; printf(" %zu", NativeAdrenoScanoutStream(&b, w));
    b.source_stride = 23552; b.target_x = 1; printf(" %zu\n", NativeAdrenoScanoutStream(&b, w));
    return 0;
}
"""


def batch_program():
    """Compile the driver paths with host substitutes for IOKit, mappings and the ring."""
    gpu = (ROOT / "drivers/Adreno650/NativeAdrenoPublish.cpp").read_text()
    display = (ROOT / "package/Tb371fcDisplay/MobileFramebuffer.cpp").read_text()
    begin = gpu.index("namespace {", gpu.index("/* Scanout copies:"))
    engine = display.index("    IOReturn engineCopy(")
    frame = display.index("    struct Frame {")
    stats = display.index("    struct CopyCost {")
    # Run present() including its flip gate. Check map lifetimes at the ARM barrier.
    body = display[engine:display.index("\npublic:", engine)].replace(
        '__asm__ volatile("dsb sy" ::: "memory");', 'assert(!maps);')
    return r"""
#include "MobileFramebufferDpuFlip.h"
#include "NativeAdrenoScanout.h"
#include <cassert>
#include <cstring>

using IOReturn = int;
enum { kIOReturnSuccess, kIOReturnTimeout, kIOReturnNotReady, kIOReturnBadArgument, kIOReturnUnsupported };
static unsigned publishes, submits, waits, maps;
static unsigned mapCalls, prepares, segments, completes;
using IOByteCount = uint64_t;
using addr64_t = uint64_t;
constexpr int kIOMemoryMapperNone = 0;
static size_t publishedBytes;
static bool late, refusePublish;
enum { kIOMapAnywhere=1, kIOMapReadOnly=2, kLayers=4, kPatchPixels=256*256 };
struct IOMemoryMap {
    void *pixels;
    size_t size;
    uintptr_t getVirtualAddress() {return uintptr_t(pixels);}
    size_t getLength() {return size;}
    void release() {assert(maps); --maps;}
};
struct IOMemoryDescriptor {
    size_t size;
    IOMemoryMap *mapping=nullptr;
    size_t getLength() {return size;}
    int prepare() {++prepares; return kIOReturnSuccess;}
    void complete() {++completes;}
    void retain() {assert(false);}
    addr64_t getPhysicalSegment(IOByteCount offset, IOByteCount *length, int) {
        ++segments;
        assert(offset < size);
        *length = size - offset - 1; // Fragmented final byte must still reject the flip.
        return 0xd0000000;
    }
    IOMemoryMap *map(unsigned flags) {
        ++mapCalls;
        assert(!late && flags==(kIOMapAnywhere|kIOMapReadOnly));
        if (mapping) ++maps;
        return mapping;
    }
};
#define OSSafeReleaseNULL(p) do {if (p) (p)->release(); (p)=nullptr;} while (0)
struct IOSurface {
    IOMemoryDescriptor *memory;
    uint32_t width, height, stride, format, seed;
    size_t allocation=0, offset=0;
};
static IOMemoryDescriptor *surface_memory(IOSurface *s) {return s->memory;}
static size_t surface_size(IOSurface *s) {return s->allocation ? s->allocation : s->memory->size;}
static size_t surface_offset(IOSurface *s) {return s->offset;}
static uint32_t surface_stride(IOSurface *s) {return s->stride;}
static uint32_t surface_width(IOSurface *s) {return s->width;}
static uint32_t surface_height(IOSurface *s) {return s->height;}
static uint32_t surface_format(IOSurface *s) {return s->format;}
static uint32_t surface_lock_seed(IOSurface *s) {return s->seed;}
static uint32_t surface_unlock_seed(IOSurface *s) {return s->seed;}
static uint64_t native_gpu_work_count() {return 1;}
static void *IOMallocData(size_t) {assert(false); return nullptr;}
static uint64_t copyTicks=1000;
static uint64_t mach_absolute_time() {static uint64_t now; return now+=copyTicks;}
static void absolutetime_to_nanoseconds(uint64_t t, uint64_t *ns) {*ns=t;}
#define IOLog(...) ((void)0)
static uint32_t page[1024];
struct NativeAdrenoMemory {
    size_t size=0;
    IOReturn allocate(size_t n,unsigned,bool,size_t) {size=n; return 0;}
    IOReturn importDescriptor(IOMemoryDescriptor *d,unsigned,size_t) {size=d->size; return 0;}
    IOReturn release() {return 0;}
    IOReturn publishForDevice(size_t offset,size_t bytes,bool writes,bool includeWC) {
        assert(offset==0 && bytes==size && !writes && includeWC);
        ++publishes;
        publishedBytes+=bytes;
        return refusePublish?kIOReturnNotReady:kIOReturnSuccess;
    }
    size_t bytes() const {return size;}
    void *mapping() {return page;}
};
struct Vm {
    IOReturn unmap(uint64_t) {return 0;}
    IOReturn map(NativeAdrenoMemory *,int,uint64_t addr,unsigned,int,int,uint64_t *h) {*h=addr; return 0;}
} vm;
struct Clock {
    int cookie;
    int (*idle)(int)=nullptr;
    uint64_t step=10000001;
    uint64_t now_us(int) {static uint64_t t; return t+=step;}
};
static bool locked, stopWait;
static unsigned pauses, delays, retirements;
static void IOLockLock(int) {assert(!locked); locked=true;}
static void IOLockUnlock(int) {assert(locked); locked=false;}
static void delay_for_interval(int n,int unit) {
    assert(!locked && n==200 && unit==1000);
    ++delays;
    late=false;
}
static int waitForInterrupt(int cookie) {
    assert(!locked && cookie==42);
    ++pauses;
    if (pauses==2) late=false;  // first wake belongs to another job
    return stopWait;
}
struct NativeAdrenoSubmitBuffer {uint64_t handle,iova; size_t bytes;};
struct Ring {
    NativeAdrenoSubmitBuffer ibs[4];
    size_t n;
    IOReturn submit(const NativeAdrenoSubmitBuffer *b,size_t count,uint32_t,uint32_t *fence) {
        assert(count && count<=4);
        n=count;
        memcpy(ibs,b,n*sizeof(*b));
        *fence=++submits;
        return 0;
    }
    IOReturn observeFence(uint32_t fence,Clock *,int) {
        ++waits;
        assert(locked && fence==submits);
        return late?kIOReturnTimeout:kIOReturnSuccess;
    }
    void retireCompleted() {assert(locked && !late); ++retirements;}
} ring;
struct {bool published; int lock; unsigned output_bits; Vm *vm; Ring *submit; Clock clock;} g={true,0,40,&vm,&ring,{}};
""" + gpu[begin:gpu.index("/* The GPU stopped for good", begin)] + r"""
struct Display {
    Tb371fcDpuState dpu{};
    IOMemoryDescriptor *dpuActiveMem=nullptr;
    static const Tb371fcDpuOps &dpuOps() {static const Tb371fcDpuOps ops{}; return ops;}
    void retirePreviousDpuSurface() {}
    bool hasPendingRetiredDpuSurface() {return false;}
    void queueRetiredDpuSurface(IOMemoryDescriptor *) {assert(false);}
    uint32_t rateLimit=120;
    uint64_t interval=1000;
    IOMemoryDescriptor *panelMemory;
    uint32_t width=64,height=32,panelStride=256;
    IOMemoryMap *panel=nullptr;
    uint32_t engineCopies=0, late=0, presents=0, unchanged=0, reported=8;
    uint64_t copyTime=0, statsAt=0;
    enum { kDisplayedSurfaces=0, kDisplayedSourceRects=32, kDisplayedTargetRects=96 };
    IOSurface *surfaces[kLayers]={};
    Tb371fcRect sources[kLayers]={}, targets[kLayers]={};
    template<typename T> T load(Display *, unsigned offset) {
        T value;
        if (offset<32) memcpy(&value, &surfaces[offset/8], sizeof value);
        else if (offset<96) memcpy(&value, &sources[(offset-32)/16], sizeof value);
        else memcpy(&value, &targets[(offset-96)/16], sizeof value);
        return value;
    }
""" + display[stats:display.index("    void resetWindow(", stats)] + display[
        frame:display.index("    static bool dpuRead32(", frame)] + body + r"""
};

static void test_patch_fallback() {
    constexpr uint32_t bgra=0x42475241;
    static uint32_t background[64*32], pixels[64*32], pointer[8*8], scratch[kPatchPixels];
    for (unsigned i=0;i<64*32;++i) background[i]=0xff000000u+i;
    for (auto &p:pointer) p=0xff123456;
    IOMemoryMap screen{pixels,sizeof pixels}, baseMap{background,sizeof background}, overlayMap{pointer,sizeof pointer};
    IOMemoryDescriptor panel{sizeof pixels}, base{sizeof background,&baseMap}, overlay{sizeof pointer,&overlayMap};
    IOSurface surface{&base,64,32,256,bgra,1}, cursor{&overlay,8,8,32,bgra,1};
    Display d{};
    d.panelMemory=&panel;
    d.panel=&screen;
    d.patch=scratch;
    d.surfaces[0]=&surface;
    d.sources[0]={0,0,60,32};
    d.targets[0]={4,0,60,32};
    // Warm the scanout slot so that writes require an explicit publication.
    assert(d.present(1)==1 && ring.n==1);
    d.surfaces[1]=&cursor;
    d.sources[1]={0,0,8,8};
    d.targets[1]={2,5,8,8}; // both layers valid, cursor extends left of the base
    ++surface.seed;
    const unsigned before=submits, cleaned=publishes, waited=waits;
    const size_t bytes=publishedBytes;
    assert(d.present(3)==3);
    assert(submits==before+1 && waits==waited+1 && ring.n==1);
    assert(publishes==cleaned+1 && publishedBytes==bytes+sizeof background);
    assert(d.engineCopies==2 && d.patched==0 && d.patchGeometryFallbacks==1 && !maps);
    // The mock ring records the full background stream. Only the CPU touches pixels here.
    const NativeAdrenoScanoutBlit full={ScanoutSurfaceIova,ScanoutPanelIova,ScanoutStreamIova+2048,
        256,256,64,32,0,0,4,0,60,32,0};
    uint32_t expected[NativeAdrenoScanoutWords];
    const size_t length=NativeAdrenoScanoutStream(&full,expected)*sizeof(uint32_t);
    assert(length && ring.ibs[0].bytes==length && !memcmp(page,expected,length));
    for (unsigned y=0;y<32;++y) for (unsigned x=0;x<64;++x)
        assert(pixels[y*64+x]==((x>=2 && x<10 && y>=5 && y<13)?0x123456u:0u));

    // A covered pointer still uses the four-rectangle batch and waits before mapping.
    d.targets[1]={10,5,8,8};
    ++surface.seed;
    assert(d.present(3)==3 && ring.n==4 && d.patched==1 && !maps);
    assert(submits==before+2 && waits==waited+2 && publishes==cleaned+2);
    ++surface.seed;
    late=true;
    copyTicks=1500;
    assert(d.present(3)==1 && d.late==1 && !d.lastShown && !maps);
    copyTicks=1000;
    assert(submits==before+3 && waits==waited+3 && publishes==cleaned+3);
    late=false;
    assert(d.present(3)==3 && d.patched==2 && !maps);
    assert(submits==before+4 && waits==waited+5 && publishes==cleaned+4);
    assert(d.engineCopies==4 && d.patchGeometryFallbacks==1);

    // A scaled overlay fails the compositor and the ordinary layer copy.
    ++surface.seed;
    d.targets[1].width=7;
    assert(d.present(3)==1 && d.patchGeometryFallbacks==2 && !maps);
    assert(submits==before+5 && waits==waited+6 && publishes==cleaned+5 && ring.n==1);

    // Refusing a required clean must go through the CPU fallback without submitting.
    ++surface.seed;
    d.targets[1]={2,5,8,8};
    refusePublish=true;
    memset(pixels,0,sizeof pixels);
    assert(d.present(3)==3 && d.engineCopies==5 && !maps);
    assert(submits==before+5 && waits==waited+6 && publishes==cleaned+6);
    for (unsigned y=0;y<32;++y) for (unsigned x=0;x<64;++x) {
        const bool over=x>=2 && x<10 && y>=5 && y<13;
        const uint32_t under=x<4?0:background[y*64+x-4];
        assert(pixels[y*64+x]==(over?0x123456u:under));
    }
    refusePublish=false;
    // CPU presentation advanced the frame seed, but the clean failed. The next
    // GPU read of this same seed must retry it, even if only the cursor changed.
    d.targets[1].x=10;
    assert(d.present(3)==3 && !maps);
    assert(submits==before+6 && waits==waited+7 && publishes==cleaned+7);

    // The patch covers the entire layer. There is no GPU work to count.
    ++surface.seed;
    d.sources[0]=d.sources[1];
    d.targets[0]=d.targets[1];
    assert(d.present(3)==3 && d.patched==4 && !maps);
    assert(submits==before+6 && waits==waited+7 && publishes==cleaned+7);
    assert(d.engineCopies==6 && d.patchGeometryFallbacks==3);
    d.sources[0]={0,0,60,32};
    d.targets[0]={4,0,60,32};
    assert(d.present(3)==3 && publishes==cleaned+8 && d.engineCopies==7 && !maps);
    d.targets[1].x=12;
    assert(d.present(3)==3 && publishes==cleaned+8 && d.engineCopies==8 && !maps);

    // The visible part of the cursor fits the background. Clip before testing coverage.
    d.targets[1].x=60;
    assert(d.present(3)==3 && ring.n==3 && d.engineCopies==9 && !maps);
    assert(d.patchGeometryFallbacks==3 && publishes==cleaned+8);
    assert(pixels[5*64+63]==0x123456u);
    const unsigned batches=submits, fences=waits;
    d.targets[1].x=52;
    assert(d.present(2)==3 && !maps); // pointer-only update
    assert(pixels[5*64+63]==background[5*64+59]);
    assert(d.present(2)==3 && d.unchanged==1 && !maps);
    assert(submits==batches && waits==fences && publishes==cleaned+8);
    const auto &s=d.windowLayers;
    assert(s.single==1 && s.multi==d.presents-1 && s.pointer==s.multi && s.bgra==d.presents);
    assert(!s.full && !s.candidates && s.otherCopy.attempts==1);
    assert(s.pointerCopy.attempts==s.multi-1 && s.pointerCopy.over==1);
    assert(s.pointerCopy.ticks==1000*s.pointerCopy.attempts+500);
    d.surfaces[1]=nullptr;
    d.surfaces[2]=&cursor;
    d.sources[2]=d.sources[1];
    d.targets[2]=d.targets[1];
    assert(d.present(4)==5 && s.multi==s.pointer+1 && s.multiCopy.attempts==1);
    d.surfaces[0]=d.surfaces[2]=nullptr;
    assert(!d.present(0) && s.otherCopy.attempts==1);
    assert(!prepares && !segments);
}

static void test_flip_bounds_and_stats() {
    constexpr unsigned bytes=256*32, offset=64;
    IOMemoryDescriptor panel{bytes}, base{bytes+offset};
    IOSurface surface{&base,64,32,256,0x42475241,1,bytes+offset,offset};
    Display d{};
    d.panelMemory=&panel;
    d.surfaces[0]=&surface;
    d.sources[0]=d.targets[0]={0,0,64,32};
    const unsigned before=mapCalls;
    const auto &s=d.windowLayers;
    assert(d.present(1)==1 && d.present(1)==1);
    assert(s.single==2 && s.full==2 && s.offset==2 && s.candidates==2);
    assert(s.candidateCopy.attempts==1 && s.candidateCopy.us()==1 && !s.candidateCopy.over);
    assert(!prepares && !segments && mapCalls==before);

    d.dpu.active=true;
    d.dpu.panel_width=64;
    d.dpu.panel_height=32;
    // Identical seeds take the unchanged path after classification and flip preflight.
    --surface.allocation;
    assert(d.present(1)==1 && s.badLength==1);
    ++surface.allocation;
    --base.size;
    assert(d.present(1)==1 && s.badLength==2);
    ++base.size;
    surface.offset=UINT64_MAX-3;
    assert(d.present(1)==1 && s.badOffset==1);
    surface.offset=1;
    assert(d.present(1)==1 && s.badOffset==2);
    surface.offset=offset;
    surface.height=0x1000020; // stride * height wraps to 8192 in 32 bits.
    assert(d.present(1)==1 && s.badLength==3 && s.candidates==2);
    d.rateLimit=0;
    assert(d.present(1)==1 && !prepares && !segments && s.badLength==3);
    surface.height=32;
    assert(d.present(1)==1 && prepares==1 && segments==1 && completes==1 && mapCalls==before);
    assert(!d.dpu.flips_committed && s.candidates==2);

    d.rateLimit=120;
    IOMemoryDescriptor halfBuffer{2*bytes+offset};
    IOSurface half{&halfBuffer,64,32,512,0x52476841,1,halfBuffer.size,offset};
    d.surfaces[0]=&half;
    copyTicks=2000;
    late=true;
    assert(d.present(1)==1 && d.late==1 && !d.lastShown);
    assert(s.rgha==1 && s.halfCopy.attempts==1 && s.halfCopy.over==1 && s.halfCopy.us()==2);
    assert(prepares==1 && segments==1 && mapCalls==before);
}

int main() {
    IOMemoryDescriptor panel{256*32}, layer{512*32+64};
    Display display{};
    display.panelMemory=&panel;
    const Tb371fcRect src={6,2,40,24}, dst={9,5,40,24}, cursor={12,11,6,8};
    for (uint32_t half=0;half<2;++half) {
        const uint32_t format=half?0x52476841:0x42475241;
        const unsigned before=submits;
        assert(!display.engineCopy(&layer,layer.size,64,512,64,32,format,src,dst,true,&cursor));
        assert(submits==before+1 && waits==submits && ring.n==4);
        // Every IB must match its former standalone operation, including waits and cache events.
        const Tb371fcRect expected[4]={{9,5,40,6},{9,11,3,8},{18,11,31,8},{9,19,40,10}};
        uint64_t end=ScanoutStreamIova;
        for (unsigned i=0;i<4;++i) {
            auto p=expected[i];
            NativeAdrenoScanoutBlit b={ScanoutSurfaceIova+64,ScanoutPanelIova,ScanoutStreamIova+2048,
                512,256,64,32,p.x-3,p.y-3,p.x,p.y,p.width,p.height,half};
            uint32_t w[NativeAdrenoScanoutWords];
            auto n=NativeAdrenoScanoutStream(&b,w);
            auto ib=ring.ibs[i];
            assert(n && ib.handle==gScanout.stream_handle && ib.iova>=end && ib.bytes==4*n);
            end=ib.iova+ib.bytes;
            assert(end<=b.scratch && !memcmp(w,(uint8_t *)page+(ib.iova-ScanoutStreamIova),ib.bytes));
        }
    }
    assert(publishes==1); // one new map and one reused, CPU-written layer
    assert(!display.engineCopy(&layer,layer.size,64,512,64,32,0x42475241,src,dst,false,&dst));
    assert(submits==2); // empty complement
    assert(!display.engineCopy(&layer,layer.size,64,512,64,32,0x42475241,src,dst,false));
    assert(submits==3 && waits==3 && ring.n==1);
    // Only the final rectangle is beyond the mapped panel. Do not submit the preceding three.
    gScanout.panel.memory.size=28*256;
    assert(display.engineCopy(&layer,layer.size,64,512,64,32,0x42475241,src,dst,false,&cursor)==kIOReturnUnsupported);
    gScanout.panel.memory.size=panel.size;
    NativeAdrenoScanoutBlit b{};
    assert(native_gpu_scanout_batch(&panel,&layer,0,false,&b,0)==kIOReturnBadArgument);
    assert(native_gpu_scanout_batch(&panel,&layer,0,false,&b,5)==kIOReturnBadArgument);
    assert(submits==3 && waits==3);
    late=true;
    assert(display.engineCopy(&layer,layer.size,64,512,64,32,0x42475241,src,dst,false,&cursor)==kIOReturnTimeout);
    assert(submits==4 && waits==4 && gScanout.late==4);
    assert(display.engineCopy(&layer,layer.size,64,512,64,32,0x42475241,src,dst,false)==kIOReturnTimeout);
    assert(submits==4 && waits==5 && gScanout.late==4);
    late=false;
    assert(!display.engineCopy(&layer,layer.size,64,512,64,32,0x42475241,src,dst,false));
    assert(submits==5 && waits==7 && !gScanout.late);
    assert(!delays && !pauses);
    const unsigned retired=retirements;
    g.clock={42,waitForInterrupt,100};
    late=true;
    assert(!scanoutWait(submits,g.clock.now_us(42)));
    assert(pauses==2 && waits==10 && retirements==retired+1 && !delays);
    late=true;
    stopWait=true;
    assert(display.engineCopy(&layer,layer.size,64,512,64,32,0x42475241,src,dst,false)==kIOReturnTimeout);
    assert(gScanout.late==6 && pauses==3 && retirements==retired+1);
    g.clock.idle=nullptr;
    assert(!display.engineCopy(&layer,layer.size,64,512,64,32,0x42475241,src,dst,false));
    assert(!gScanout.late && delays==1 && submits==7 && retirements==retired+3);
    g.clock={};
    gScanout={};
    test_patch_fallback();
    gScanout={};
    test_flip_bounds_and_stats();
    return 0;
}
"""


class Scanout(unittest.TestCase):
    def test_cursor_batch(self):
        with tempfile.TemporaryDirectory() as folder:
            source = pathlib.Path(folder, "batch.cpp")
            source.write_text(batch_program())
            program, pm4 = pathlib.Path(folder, "batch"), pathlib.Path(folder, "pm4.o")
            subprocess.run(["cc", "-std=c11", "-c", ROOT / "drivers/AdrenoPM4/AdrenoPM4.c", "-o", pm4], check=True)
            subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-O2",
                            f"-I{ROOT}/drivers/Adreno650", f"-I{ROOT}/package/Tb371fcDisplay",
                            source, pm4, "-o", program], check=True)
            subprocess.run([program], check=True)

    def test_full_panel(self):
        compiler = shutil.which("clang") or shutil.which("cc")
        self.assertTrue(compiler)
        with tempfile.TemporaryDirectory() as folder:
            source = pathlib.Path(folder, "t.c")
            source.write_text(PROGRAM)
            program = pathlib.Path(folder, "t")
            sources = [str(p) for p in (ROOT / "drivers/AdrenoPM4").glob("*.c")]
            subprocess.run([compiler, "-std=c11", "-Wall", "-Werror", f"-I{ROOT}/drivers/Adreno650", str(source), *sources,
                            "-o", str(program)], check=True)
            stream, refused = subprocess.run([str(program)], check=True, capture_output=True, text=True).stdout.splitlines()
        words = [int(w, 16) for w in stream.split()]
        registers, events = {}, []
        at = 0
        while at < len(words):
            head = words[at]
            if head >> 28 == 4:
                count = head & 0x7F
                for i in range(count):
                    registers[(head >> 8 & 0x3FFFF) + i] = words[at + 1 + i]
            else:
                self.assertEqual(head >> 28, 7)
                count = head & 0x3FFF
                events.append((head >> 16 & 0x7F, words[at + 1] if count else None))
            at += 1 + count
        self.assertEqual(at, len(words))
        self.assertEqual([registers[0x8C17 + i] for i in range(4)], [0x30 | 1 << 10, 0x10000000, 0, 11776 // 64])
        self.assertEqual([registers[0xB4C1 + i] for i in range(4)], [1840 << 15 | 2944, 0x12000000, 0, 23552 // 64 << 9])
        self.assertEqual(registers[0xB4C0] & 0xFF, 0x62)
        self.assertEqual([registers[0x8401 + i] for i in range(6)], [0, 2943 << 8, 0, 1839 << 8, 0, 1839 << 16 | 2943])
        self.assertEqual(events, [(0x65, 12), (0x26, None), (0x46, 0x3F), (0x2C, 3), (0x46, 0x1D), (0x26, None)])
        self.assertEqual(refused.split(), ["0", "0", "0"])


if __name__ == "__main__":
    unittest.main()
