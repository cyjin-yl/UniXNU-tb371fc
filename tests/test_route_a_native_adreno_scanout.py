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
    return r"""
#include "MobileFramebufferCopy.h"
#include "NativeAdrenoScanout.h"
#include <cassert>
#include <cstring>

using IOReturn = int;
enum { kIOReturnSuccess, kIOReturnTimeout, kIOReturnNotReady, kIOReturnBadArgument, kIOReturnUnsupported };
struct IOMemoryDescriptor {size_t size;};
static unsigned publishes, submits, waits;
static bool late;
static uint32_t page[1024];
struct NativeAdrenoMemory {
    size_t size=0;
    IOReturn allocate(size_t n,unsigned,bool,size_t) {size=n; return 0;}
    IOReturn importDescriptor(IOMemoryDescriptor *d,unsigned,size_t) {size=d->size; return 0;}
    IOReturn release() {return 0;}
    IOReturn publishForDevice(size_t,size_t,bool,bool) {++publishes; return 0;}
    size_t bytes() const {return size;}
    void *mapping() {return page;}
};
struct Vm {
    IOReturn unmap(uint64_t) {return 0;}
    IOReturn map(NativeAdrenoMemory *,int,uint64_t addr,unsigned,int,int,uint64_t *h) {*h=addr; return 0;}
} vm;
struct Clock {
    int cookie;
    uint64_t now_us(int) {static uint64_t t; return t+=10000001;}
};
static void IOLockLock(int) {}
static void IOLockUnlock(int) {}
static void delay_for_interval(int,int) {assert(false);}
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
        assert(fence==submits);
        return late?kIOReturnTimeout:kIOReturnSuccess;
    }
    void retireCompleted() {}
} ring;
struct {bool published; int lock; unsigned output_bits; Vm *vm; Ring *submit; Clock clock;} g={true,0,40,&vm,&ring,{}};
""" + gpu[begin:gpu.index("/* The GPU stopped for good", begin)] + r"""
struct Display {
    IOMemoryDescriptor *panelMemory;
    uint32_t width=64,height=32,panelStride=256;
""" + display[engine:display.index("    bool describe(", engine)] + r"""
};

int main() {
    IOMemoryDescriptor panel{256*32}, layer{512*32+64};
    Display display{&panel};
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
