// SPDX-License-Identifier: MIT
// Prints tests/mesa_compute.txt: whole compute streams and descriptors, one "name dword..." line
// each, built only from Mesa's packet-header functions and the C macros Mesa generates from its
// register XML, in the order of fd6_compute.cc, fd6_program.cc and fd6_image.cc. Built against the
// Mesa revision named in src/tables.rs:
//   R=$MESA/src/freedreno/registers; mkdir gen
//   for f in adreno_common a6xx_enums a7xx_enums a8xx_enums adreno_pm4 a6xx_descriptors a6xx; do
//     python3 $R/gen_header.py --rnn $R --xml $R/adreno/$f.xml c-defines > gen/$f.xml.h; done
//   c++ -Igen -I$MESA/src/freedreno/common mesa_compute.cpp && ./a.out > mesa_compute.txt
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <vector>
#define __FD_DEPRECATED
static inline uint32_t fui(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }
static inline uint16_t _mesa_float_to_half(float) { return 0; }  // not used by these registers
#include "adreno_common.xml.h"
#include "a6xx_enums.xml.h"
#include "a7xx_enums.xml.h"
#include "a8xx_enums.xml.h"
#include "freedreno_pm4.h"
#include "a6xx_descriptors.xml.h"
#include "a6xx.xml.h"

typedef std::vector<uint32_t> Words;
static uint32_t lo(uint64_t v) { return (uint32_t)v; }
static uint32_t hi(uint64_t v) { return (uint32_t)(v >> 32); }
static void put(Words &out, uint32_t header, const Words &payload) {
    out.push_back(header);
    out.insert(out.end(), payload.begin(), payload.end());
}
static void reg(Words &out, uint32_t offset, const Words &v) { put(out, pm4_pkt4_hdr(offset, v.size()), v); }
static void op(Words &out, uint8_t opcode, const Words &v) { put(out, pm4_pkt7_hdr(opcode, v.size()), v); }
static void print(const char *name, const Words &words) {
    printf("%s", name);
    for (uint32_t w : words) printf(" %08x", w);
    printf("\n");
}

struct Job {
    uint64_t code; unsigned instrlen, local[3], groups[3], full, half, stack, shared_size, wgid, lid;
    std::vector<uint64_t> sets;
};

static Words dispatch(const Job &j) {
    Words o;
    op(o, CP_SET_MARKER, {RM6_COMPUTE});
    reg(o, REG_A6XX_SP_UPDATE_CNTL, {A6XX_SP_UPDATE_CNTL_VS_STATE | A6XX_SP_UPDATE_CNTL_HS_STATE |
        A6XX_SP_UPDATE_CNTL_DS_STATE | A6XX_SP_UPDATE_CNTL_GS_STATE | A6XX_SP_UPDATE_CNTL_FS_STATE |
        A6XX_SP_UPDATE_CNTL_CS_STATE | A6XX_SP_UPDATE_CNTL_CS_UAV | A6XX_SP_UPDATE_CNTL_GFX_UAV});
    reg(o, REG_A6XX_SP_CS_CONST_CONFIG, {A6XX_SP_CS_CONST_CONFIG_CONSTLEN(0) | A6XX_SP_CS_CONST_CONFIG_ENABLED});
    reg(o, REG_A6XX_SP_CS_CONFIG, {A6XX_SP_CS_CONFIG_BINDLESS_UAV | A6XX_SP_CS_CONFIG_ENABLED});
    assert(REG_A6XX_SP_CS_WGE_CNTL == REG_A6XX_SP_CS_CONST_CONFIG_0 + 1);
    reg(o, REG_A6XX_SP_CS_CONST_CONFIG_0, {
        A6XX_SP_CS_CONST_CONFIG_0_WGIDCONSTID(j.wgid) | A6XX_SP_CS_CONST_CONFIG_0_WGSIZECONSTID(0xfc) |
        A6XX_SP_CS_CONST_CONFIG_0_WGOFFSETCONSTID(0xfc) | A6XX_SP_CS_CONST_CONFIG_0_LOCALIDREGID(j.lid),
        A6XX_SP_CS_WGE_CNTL_LINEARLOCALIDREGID(0xfc) | A6XX_SP_CS_WGE_CNTL_THREADSIZE(THREAD64)});
    reg(o, REG_A6XX_SP_CS_CNTL_0, {A6XX_SP_CS_CNTL_0_THREADMODE(MULTI) |
        A6XX_SP_CS_CNTL_0_HALFREGFOOTPRINT(j.half) | A6XX_SP_CS_CNTL_0_FULLREGFOOTPRINT(j.full) |
        A6XX_SP_CS_CNTL_0_BRANCHSTACK(j.stack) | A6XX_SP_CS_CNTL_0_THREADSIZE(THREAD64) |
        A6XX_SP_CS_CNTL_0_MERGEDREGS});
    assert(REG_A6XX_SP_CS_BASE == REG_A6XX_SP_CS_PROGRAM_COUNTER_OFFSET + 1);
    reg(o, REG_A6XX_SP_CS_PROGRAM_COUNTER_OFFSET, {0, lo(j.code), hi(j.code)});
    assert(REG_A6XX_SP_CS_PVT_MEM_BASE == REG_A6XX_SP_CS_PVT_MEM_PARAM + 1 &&
           REG_A6XX_SP_CS_PVT_MEM_SIZE == REG_A6XX_SP_CS_PVT_MEM_PARAM + 3 &&
           REG_A6XX_SP_CS_TSIZE == REG_A6XX_SP_CS_PVT_MEM_PARAM + 4);
    reg(o, REG_A6XX_SP_CS_PVT_MEM_PARAM, {0, 0, 0, A6XX_SP_CS_PVT_MEM_SIZE_PERWAVEMEMLAYOUT, 0});
    reg(o, REG_A6XX_SP_CS_INSTR_SIZE, {j.instrlen});
    reg(o, REG_A6XX_SP_CS_PVT_MEM_STACK_OFFSET, {A6XX_SP_CS_PVT_MEM_STACK_OFFSET_OFFSET(0)});
    reg(o, REG_A6XX_SP_CS_USIZE, {0});
    op(o, CP_LOAD_STATE6_FRAG, {CP_LOAD_STATE6_0_DST_OFF(0) | CP_LOAD_STATE6_0_STATE_TYPE(ST6_SHADER) |
        CP_LOAD_STATE6_0_STATE_SRC(SS6_INDIRECT) | CP_LOAD_STATE6_0_STATE_BLOCK(SB6_CS_SHADER) |
        CP_LOAD_STATE6_0_NUM_UNIT(j.instrlen), lo(j.code), hi(j.code)});
    reg(o, REG_A6XX_SP_UPDATE_CNTL, {A6XX_SP_UPDATE_CNTL_CS_BINDLESS(0x1f)});
    Words bases;
    for (uint64_t set : j.sets) {
        bases.push_back(lo(set) | BINDLESS_DESCRIPTOR_64B);
        bases.push_back(hi(set));
    }
    assert(REG_A6XX_SP_CS_BINDLESS_BASE(1) == REG_A6XX_SP_CS_BINDLESS_BASE(0) + 2);
    reg(o, REG_A6XX_SP_CS_BINDLESS_BASE(0), bases);
    reg(o, REG_A6XX_HLSQ_CS_BINDLESS_BASE(0), bases);
    reg(o, REG_A6XX_SP_CS_CNTL_1, {A6XX_SP_CS_CNTL_1_SHARED_SIZE(j.shared_size) |
        A6XX_SP_CS_CNTL_1_CONSTANTRAMMODE(CONSTLEN_128)});
    assert(REG_A6XX_SP_CS_NDRANGE_6 == REG_A6XX_SP_CS_NDRANGE_0 + 6);
    reg(o, REG_A6XX_SP_CS_NDRANGE_0, {A6XX_SP_CS_NDRANGE_0_KERNELDIM(3) |
        A6XX_SP_CS_NDRANGE_0_LOCALSIZEX(j.local[0] - 1) | A6XX_SP_CS_NDRANGE_0_LOCALSIZEY(j.local[1] - 1) |
        A6XX_SP_CS_NDRANGE_0_LOCALSIZEZ(j.local[2] - 1),
        j.local[0] * j.groups[0], 0, j.local[1] * j.groups[1], 0, j.local[2] * j.groups[2], 0});
    assert(REG_A6XX_SP_CS_KERNEL_GROUP_Z == REG_A6XX_SP_CS_KERNEL_GROUP_X + 2);
    reg(o, REG_A6XX_SP_CS_KERNEL_GROUP_X, {j.groups[0], j.groups[1], j.groups[2]});
    op(o, CP_EXEC_CS, {0, j.groups[0], j.groups[1], j.groups[2]});
    return o;
}

// fdl6_buffer_view_init for PIPE_FORMAT_R32_UINT with the identity swizzle.
static Words descriptor(uint64_t iova, uint32_t elements) {
    Words d(16);
    uint64_t base = iova & ~0x3full;
    d[0] = A6XX_TEX_MEMOBJ_0_TILE_MODE(TILE6_LINEAR) | A6XX_TEX_MEMOBJ_0_SWAP(WZYX) |
        A6XX_TEX_MEMOBJ_0_FMT(FMT6_32_UINT) | A6XX_TEX_MEMOBJ_0_SWIZ_X(A6XX_TEX_X) |
        A6XX_TEX_MEMOBJ_0_SWIZ_Y(A6XX_TEX_Y) | A6XX_TEX_MEMOBJ_0_SWIZ_Z(A6XX_TEX_Z) |
        A6XX_TEX_MEMOBJ_0_SWIZ_W(A6XX_TEX_ONE);
    d[1] = A6XX_TEX_MEMOBJ_1_WIDTH(elements & 0x7fff) | A6XX_TEX_MEMOBJ_1_HEIGHT(elements >> 15);
    d[2] = A6XX_TEX_MEMOBJ_2_STRUCTSIZETEXELS(1) | A6XX_TEX_MEMOBJ_2_STARTOFFSETTEXELS((iova & 0x3f) / 4) |
        A6XX_TEX_MEMOBJ_2_TYPE(A6XX_TEX_BUFFER);
    d[4] = lo(base);
    d[5] = hi(base);
    return d;
}

int main() {
    // The N2 job, then one that puts a different value in every field.
    const Job n2 = {0x22000, 1, {64, 1, 1}, {2, 1, 1}, 1, 0, 0, 1, 192, 0, {0x23000}};
    const Job wide = {0x1234567880, 127, {8, 4, 2}, {3, 5, 7}, 48, 5, 6, 31, 196, 9,
                      {0x1000000040, 0x1ffffffffffc0}};
    print("dispatch-n2", dispatch(n2));
    print("dispatch-wide", dispatch(wide));
    print("descriptor-n2", descriptor(0x21120, 128));
    print("descriptor-wide", descriptor(0x123456783c, (1u << 27) / 4));

    // NativeAdrenoRing generation 6 around one indirect buffer.
    Words ring;
    for (unsigned event : {CACHE_INVALIDATE, PC_CCU_INVALIDATE_DEPTH, PC_CCU_INVALIDATE_COLOR})
        op(ring, CP_EVENT_WRITE, {event});
    op(ring, CP_INDIRECT_BUFFER, {0x24000, 0, A5XX_CP_INDIRECT_BUFFER_2_IB_SIZE((uint32_t)dispatch(n2).size())});
    reg(ring, REG_A6XX_CP_SCRATCH(2), {42});
    op(ring, CP_EVENT_WRITE, {CP_EVENT_WRITE_0_EVENT(CACHE_FLUSH_TS) | CP_EVENT_WRITE_0_IRQ, 0x20004, 0, 42});
    print("ring-n2", ring);
}
