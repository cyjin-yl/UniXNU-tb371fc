// SPDX-License-Identifier: MIT
// Host policy checks; the separate QTest run supplies actual model MMIO proof.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <utility>
#include <vector>
#include "reference/sm8250_smmu.h"
static unsigned checks, groups;
static const char *current;
static void check(bool value, const char *message) {
    ++checks;
    if (!value) { std::fprintf(stderr, "FAIL [%s] %s\n", current, message); std::exit(1); }
}
static void group(const char *name) { current = name; ++groups; }
struct Mock {
    std::vector<uint32_t> regs = std::vector<uint32_t>(0x100000 / 4);
    std::vector<std::pair<unsigned, uint32_t>> writes;
    unsigned waits = 0, highest = 0;
    bool timeout = false, dropCr0 = false, driftAtSync = false;
    Mock() {
        regs[0] = 0x101; regs[0x20/4] = 0x4a015e80;
        regs[0x24/4] = 0x60000060; regs[0x28/4] = 0x1f55;
        regs[0x48/4] = 0x80000002; // Fault state must survive activation.
    }
    uint32_t read(unsigned off) {
        if ((off & 3) || off >= 0x100000) check(false, "register outside aperture");
        if (off > highest) highest = off;
        return regs[off/4];
    }
    void write(unsigned off, uint32_t value) {
        (void)read(off); writes.emplace_back(off, value);
        if (!(dropCr0 && off == 0)) regs[off/4] = value;
    }
    bool wait(unsigned off, uint32_t mask, uint32_t expected) {
        ++waits;
        check(off == 0x74 && mask == 1 && expected == 0, "wrong TLB sync contract");
        if (driftAtSync) regs[0] ^= 4;
        return !timeout && (read(off) & mask) == expected;
    }
    auto reader() { return [this](unsigned off) { return read(off); }; }
    auto writer() { return [this](unsigned off, uint32_t value) { write(off, value); }; }
    auto waiter() { return [this](unsigned off, uint32_t mask, uint32_t value) { return wait(off, mask, value); }; }
};
static UfsSmmuPlan install(Mock &m, uint16_t sid) {
    auto p = planUfsSmmu(sid, 0x80010000, 139264, m.reader());
    check(!p.error, "stream planning failed");
    UfsSmmuConfigDiagnostic d;
    check(!configureUfsSmmu(p, sid, m.reader(), m.writer(), &d), "configuration failed");
    auto reuse = reuseUfsSmmuStream(sid, m.reader());
    check(!reuse.error && reuse.references == 1 && reuse.bank == p.bank && reuse.slot == p.slot, "not exclusive");
    auto s = captureUfsSmmuSnapshot(p, m.reader());
    check(s.smr == (0x80000000U | sid) && s.s2cr == p.bank && s.cbar == 0x10000 && s.cba2r == 1 && s.sctlr == 0, "readback mismatch");
    return p;
}
static void installBoth(Mock &m) {
    auto a = install(m, 0xe0), b = install(m, 0x4e0);
    check(a.bank != b.bank && a.slot != b.slot, "shared bank/slot");
    check(a.bank == 95 && b.bank == 94 && a.pages == 128 && b.pages == 128, "wrong real geometry");
    check(m.highest < 0xe0000, "real geometry exceeded 128+96 pages");
    m.writes.clear();
}
static const char *activate(Mock &m, const UfsSmmuActivation &p) {
    return activateUfsSmmu(p, m.reader(), m.writer(), m.waiter());
}
int main() {
    group("architectural-width-decoders");
    const unsigned widths[] = {32,36,40,42,44,48};
    for (unsigned i=0; i<6; ++i) {
        check(ufsSmmuAddressBits(i) == widths[i], "IAS/OAS decoder");
        check(ufsSmmuUpstreamAddressBits(i) == (i == 5 ? 49 : widths[i]), "UBS decoder");
    }
    check(ufsSmmuUpstreamAddressBits(15) == 64, "UBS 15 is not 64 bits");
    for (unsigned i=6; i<16; ++i) check(!ufsSmmuAddressBits(i), "reserved IAS/OAS accepted");
    for (unsigned i=6; i<15; ++i) check(!ufsSmmuUpstreamAddressBits(i), "reserved UBS accepted");
    group("dma-bounds-no-shift64");
    check(ufsSmmuDmaAddressable(0x1f55,0x80010000,139264), "actual DMA rejected");
    check(ufsSmmuDmaAddressable(0x1f55,(1ULL<<48)-1,1), "last48 byte rejected");
    check(!ufsSmmuDmaAddressable(0x1f55,(1ULL<<48)-1,2), "end48 overflow");
    check(!ufsSmmuDmaAddressable(0x1f55,1ULL<<48,1), "base48 overflow");
    check(!ufsSmmuDmaAddressable(0x1f55,0,0), "zero length");
    check(!ufsSmmuDmaAddressable(0x1f55,~uint64_t(0)-7,9), "uint64 wrap");
    check(!ufsSmmuDmaAddressable(0x1f55,~uint64_t(0),1), "physical width bypass");
    check(ufsSmmuDmaAddressable(0x1055,(1ULL<<32)-1,1), "UBS32 last byte");
    check(!ufsSmmuDmaAddressable(0x1055,1ULL<<32,1), "UBS32 overflow");
    for (unsigned i=6; i<15; ++i) check(!ufsSmmuDmaAddressable(0x1055|(i<<8),0x80010000,4096), "reserved UBS range");
    for (unsigned i=6; i<16; ++i) {
        check(!ufsSmmuDmaAddressable(0x1f50|i,0x80010000,4096), "reserved IAS range");
        check(!ufsSmmuDmaAddressable(0x1f05|(i<<4),0x80010000,4096), "reserved OAS range");
    }
    group("geometry-aperture");
    check(ufsSmmuGeometrySupported(0x4a015e80,0x60000060), "actual geometry");
    check(ufsSmmuGeometrySupported(0x4a015e80,0x60000080), "exact1MiB maximum");
    check(!ufsSmmuGeometrySupported(0x4a015e00,0x60000060), "zero SMR");
    check(!ufsSmmuGeometrySupported(0x4a015e81,0x60000060), "129 SMRs");
    check(!ufsSmmuGeometrySupported(0x4a015e80,0x60000001), "one context");
    check(!ufsSmmuGeometrySupported(0x4a015e80,0x60000081), "129 contexts");
    check(!ufsSmmuGeometrySupported(0x4a015e80,0x70000060), "256 global pages");
    check(!ufsSmmuGeometrySupported(0x4a015e80,0xe0000060), "page-size bit");
    group("cold-plan-no-writes");
    { Mock m; auto p=planUfsSmmuActivation(m.reader());
      check(!p.error && p.cold && p.scr0==0x101 && m.writes.empty(), "cold planning");
      m.regs[0x800/4]=0x80000001; p=planUfsSmmuActivation(m.reader());
      check(p.error && m.writes.empty(), "dormant unknown stream");
      m.regs[0]&=~1U; p=planUfsSmmuActivation(m.reader());
      check(!p.error && !p.cold && m.writes.empty(), "warm unrelated stream"); }
    group("unsupported-global-format");
    for (unsigned i=0; i<4; ++i) {
        Mock m;
        if(i==0)m.regs[0]|=8;
        if(i==1)m.regs[8/4]|=1U<<31;
        if(i==2)m.regs[8/4]|=1U<<29;
        if(i==3)m.regs[0x20/4]&=~(1U<<27);
        auto p=planUfsSmmuActivation(m.reader());
        check(p.error && m.writes.empty(), "unsupported global mode");
        check(activate(m,p)==p.error && m.writes.empty(), "failed plan activated");
    }
    group("cold-order-policy-fault-preserved");
    { Mock m; m.regs[0]=0x105; auto p=planUfsSmmuActivation(m.reader());
      installBoth(m); auto before=m.regs;
      check(!activate(m,p), "cold activation failed");
      const std::vector<std::pair<unsigned,uint32_t>> expected={{0x68,0},{0x6c,0},{0x70,0},{0,0x104}};
      check(m.writes==expected && m.waits==1, "activation writes/order");
      before[0]=0x104;
      check(before==m.regs, "unowned policy/context/fault registers changed"); }
    group("warm-no-global-writes");
    { Mock m; installBoth(m); m.regs[0]&=~1U;
      m.regs[0x800/4]=0x80000001; m.regs[0xc00/4]=0x10000;
      auto p=planUfsSmmuActivation(m.reader()); auto before=m.regs;
      check(!p.error && !p.cold, "warm plan failed");
      check(!activate(m,p) && m.writes.empty() && m.waits==0 && before==m.regs, "warm global modification"); }
    group("invalid-stream-set");
    for(unsigned i=0; i<5; ++i) {
      Mock m; auto p=planUfsSmmuActivation(m.reader()); installBoth(m);
      auto a=reuseUfsSmmuStream(0xe0,m.reader()), b=reuseUfsSmmuStream(0x4e0,m.reader());
      if(i==0)m.regs[(0x800+4*b.slot)/4]=0;
      if(i==1){m.regs[0x800/4]=0x80000001;m.regs[0xc00/4]=0x10000;}
      if(i==2)m.regs[(0xc00+4*b.slot)/4]=a.bank;
      if(i==3)m.regs[(0x800+4*a.slot)/4]|=1U<<16;
      if(i==4)m.regs[(0x1800+4*a.bank)/4]=0;
      check(activate(m,p) && m.writes.empty() && (m.regs[0]&1), "invalid streams activated");
    }
    group("global-drift");
    for(unsigned i=0; i<2; ++i) {
      Mock m; auto p=planUfsSmmuActivation(m.reader()); installBoth(m);
      if(i==0)m.regs[0]^=4;else m.driftAtSync=true;
      check(activate(m,p) && (m.regs[0]&1), "drifting CR0 activated");
      check(m.writes.size()==(i==0?0:3), "write after CR0 drift");
    }
    group("sync-timeout-no-enable");
    { Mock m; auto p=planUfsSmmuActivation(m.reader()); installBoth(m); m.timeout=true;
      check(activate(m,p) && m.regs[0]==0x101 && m.writes.size()==3 && m.waits==1, "sync timeout enabled");
      check(m.regs[0x48/4]==0x80000002, "fault status cleared"); }
    group("cr0-write-readback");
    { Mock m; auto p=planUfsSmmuActivation(m.reader()); installBoth(m); m.dropCr0=true;
      check(activate(m,p) && m.regs[0]==0x101 && m.writes.size()==4, "failed CR0 write accepted"); }
    std::printf("PASS %u groups; %u predicates\n",groups,checks);
    return 0;
}
