// SPDX-License-Identifier: BSD-2-Clause-Patent
/* Compiled with the production patch, host XNU types and external Rust ABI. */
#include <assert.h>
#include <errno.h>
#define CONFIG_ROUTE_A_SOSETTA_RUST_FFI 1
#define CONFIG_ROUTE_A_SOSETTA_JIT 1
#define TUNABLE(t, var, arg, value) t var = value
#define SECURITY_READ_ONLY_LATE(t) t
#define LCK_GRP_DECLARE(var, name) int var
#define LCK_ATTR_NULL NULL
#define STARTUP(sub, rank, fn) static void (*const boot)(void) = fn
#define __builtin_arm_dmb(scope) ((void)0)
#define ml_get_timebase() 123u
#define PSR64_IS_USER64(c) (((c) & 31u) == 0)
#define is_saved_state64(s) ((s) != NULL)
#define saved_state64(s) (&(s)->ss_64)
#define get_saved_state_cpsr(s) ((s)->ss_64.cpsr)
#define neon_state64(n) (&(n)->ns_64)
#define current_thread() (&owner)
#define owner owners[0].thread
typedef uintptr_t user_addr_t;
typedef struct { bool initialized, held; } lck_mtx_t;
static lck_mtx_t *locked, *last;
static unsigned neon_checks, locks;
static bool is_neon_saved_state64(arm_neon_saved_state_t *n) {
    neon_checks++;
    return n->nsh.flavor == ARM_NEON_SAVED_STATE64;
}
static void lck_mtx_init(lck_mtx_t *m, int *group, void *attr) {
    assert(group && !attr && !m->initialized);
    m->initialized = true;
}
static void lck_mtx_lock(lck_mtx_t *m) {
    assert(!locked && m->initialized && !m->held);
    m->held = true;
    locked = last = m;
    locks++;
}
static void lck_mtx_unlock(lck_mtx_t *m) {
    assert(locked == m && m->held);
    m->held = false;
    locked = NULL;
}
static int copyin(user_addr_t addr, void *dst, size_t n) {
    if (!addr) return EFAULT;
    memcpy(dst, (void *)addr, n);
    return 0;
}
static int copyout(const void *src, user_addr_t addr, size_t n) {
    memcpy((void *)addr, src, n);
    return 0;
}

/* XNU_GLUE */

static _Alignas(4096) uint32_t code[1024], islands[1024];
static struct sosetta_jit_pool pool;
static unsigned begun, finished, writes, flushes;
static bool proven, published, reject_commit, changed;
static uint32_t original_word;
static struct sosetta_jit_pool original_pool;
static int read_code(void *ctx, uint64_t addr, void *dst, size_t len, int acq) {
    assert(ctx == &pool && !acq && addr >= pool.code_lo && addr + len <= pool.code_hi);
    if (changed && addr == pool.code_lo) {
        uint32_t nop = 0xd503201f;
        assert(len == sizeof(nop));
        memcpy(dst, &nop, len);
        return 0;
    }
    return copyin(addr, dst, len);
}
static int write_code(void *ctx, uint64_t addr, const void *src, size_t len, int rel) {
    assert(ctx == &pool && rel && addr == (uintptr_t)code && len == 4);
    writes++;
    return copyout(src, addr, len);
}
static int code_site(void *ctx, uint64_t addr) {
    assert(ctx == &pool);
    return proven && addr == (uintptr_t)code;
}
static void flush(void *ctx, uint64_t addr, size_t len) {
    assert(ctx == &pool && addr && len);
    flushes++;
}
static bool finish(void *ctx, bool publish) {
    assert(ctx == &pool);
    finished++;
    published = publish && !reject_commit;
    if (!published) {
        pool = original_pool;
        code[0] = original_word;
    }
    return published;
}
static bool begin(thread_t t, uint64_t pc, uint32_t word, struct route_a_sosetta_batch *batch) {
    assert(t == &owner && pc == (uintptr_t)code && word == code[0]);
    original_pool = pool;
    original_word = word;
    begun++;
    batch->pool = &pool;
    batch->page_size = sizeof(code);
    batch->ops = (struct sosetta_rt_ops){.ctx = &pool, .read_mem = read_code, .write_mem = write_code,
        .flush_icache = flush, .is_code_site = code_site};
    batch->finish = finish;
    return true;
}
int main(void) {
    boot();
    for (uintptr_t i = 0; i < 64; ++i) {
        lck_mtx_t *m = route_a_sosetta_stripe(i * 64);
        assert((uintptr_t)m % 64 == 0 && m->initialized);
        for (unsigned b = 1; b < 64; ++b) assert(route_a_sosetta_stripe(i * 64 + b) == m);
        for (unsigned j = 0; j < i; ++j) assert(route_a_sosetta_stripe(j * 64) != m);
        assert(route_a_sosetta_stripe(i * 64 + 4096) == m);
    }
    arm_context_t ctx = {0};
    arm_saved_state64_t *s = &ctx.ss.ss_64;
    s->pc = (uintptr_t)code;
    s->cpsr = 0x3c0;
    memset(&ctx.ns, 0xa5, sizeof(ctx.ns));
    arm_neon_saved_state_t before = ctx.ns;
    code[0] = 0xd500401f; /* CFINV */
    assert(route_a_sosetta_handle_undef(&ctx));
    assert(s->pc == (uintptr_t)code + 4 && s->cpsr == 0x200003c0);
    assert(!neon_checks && !memcmp(&before, &ctx.ns, sizeof(before)));
    s->pc = (uintptr_t)code;
    code[0] = 0;
    assert(!route_a_sosetta_handle_undef(&ctx) && !neon_checks);
    code[0] = 0xce020c20; /* EOR3 v0,v1,v2,v3 */
    struct sosetta_rt_int_state lean, original;
    route_a_sosetta_load_int(&lean, s, &owner);
    original = lean;
    assert(sosetta_rt_emulate_int_only_rs(&lean, code[0], &route_a_sosetta_ops,
        CONFIG_ROUTE_A_SOSETTA_POLICY) == SOSETTA_RT_NEEDS_FP);
    assert(!memcmp(&original, &lean, sizeof(lean)));
    assert(!route_a_sosetta_handle_undef(&ctx) && s->pc == (uintptr_t)code);
    ctx.ns.nsh.flavor = ARM_NEON_SAVED_STATE64;
    ctx.ns.ns_64.v.q[1][0] = 0x42;
    assert(route_a_sosetta_handle_undef(&ctx) && ctx.ns.ns_64.v.q[0][0] == 0x42);
    assert(neon_checks == 2 && s->pc == (uintptr_t)code + 4);
    _Alignas(64) unsigned char mem[128] = {0};
    for (unsigned i = 0; i < 2; ++i) {
        s->pc = (uintptr_t)code;
        uint64_t addr = (uintptr_t)&mem[64*i+1];
        s->sp = i ? addr : 0;
        s->x[2] = i ? 0 : addr;
        s->x[0] = 0;
        s->x[1] = 55;
        code[0] = 0xc8e0fc01 | ((i ? 31u : 2u) << 5); /* CASAL */
        assert(!align_fault(&ctx.ss, NULL) && mem[64*i+1] == 55);
        assert(!locked && last == route_a_sosetta_stripe(addr) && locks == i+1);
    }
    s->pc = (uintptr_t)code;
    s->sp = 0;
    assert(align_fault(&ctx.ss, NULL) == EFAULT && !locked && locks == 3);
    assert(neon_checks == 2 && s->pc == (uintptr_t)code);
    code[0] = code[1] = 0xd50330ff; /* SB followed by identical unproven data */
    route_a_sosetta_jit_begin = begin;
    assert(route_a_sosetta_handle_undef(&ctx) && !begun);
    route_a_sosetta_jit_enabled = 1;
    sosetta_jit_init_rs(&pool, (uint8_t *)islands, sizeof(islands), (uintptr_t)code,
        (uintptr_t)code + sizeof(code), 1);
    struct sosetta_rt_ops ops = {.ctx = &pool, .flush_icache = flush};
    assert(sosetta_jit_prewarm_helpers_rs(&pool, &ops) > 0 && flushes == 1);
    s->pc = (uintptr_t)code;
    assert(route_a_sosetta_handle_undef(&ctx) && finished == 1 && !published && !writes);
    proven = true;
    s->pc = (uintptr_t)code;
    assert(route_a_sosetta_handle_undef(&ctx) && finished == 2 && published && writes == 1);
    assert(code[0] != code[1] && code[1] == 0xd50330ff && flushes > 1);
    assert(s->pc == (uintptr_t)code + 4 && neon_checks == 2);

    /* Retire CNT once through the integer ABI. Only the proven site is patched. */
    const uint32_t flags = s->cpsr;
    uint64_t prior = pool.used, shared = pool.stats.helpers_emitted;
    code[0] = code[1] = 0xdac01c63; /* CNT X3, X3 */
    s->pc = (uintptr_t)code;
    s->x[3] = 0x80000000000000ffULL;
    assert(route_a_sosetta_handle_undef(&ctx) && finished == 3 && published && writes == 2);
    assert(s->x[3] == 9 && s->pc == (uintptr_t)code + 4 && s->cpsr == flags);
    assert(code[0] != code[1] && code[1] == 0xdac01c63 && pool.used > prior);
    assert(pool.stats.helpers_emitted == shared && neon_checks == 2);

    /* Reuse the prewarmed SMAX helper through a four-word trampoline. */
    prior = pool.used;
    code[0] = code[1] = 0x9ac16000; /* SMAX X0, X0, X1 */
    s->pc = (uintptr_t)code;
    s->x[0] = UINT64_MAX;
    s->x[1] = 17;
    assert(route_a_sosetta_handle_undef(&ctx) && finished == 4 && published && writes == 3);
    assert(s->x[0] == 17 && s->pc == (uintptr_t)code + 4 && s->cpsr == flags);
    assert(code[0] != code[1] && code[1] == 0x9ac16000 && pool.used == prior + 16);
    assert(pool.stats.helpers_emitted == shared && pool.stats.patched_shared == 1);
    assert(neon_checks == 2);

    /* The current trap must retire in the integer emulator before a
     * proven FP site can publish a guest SIMD island for later use. */
    prior = pool.used;
    code[0] = code[1] = 0x4e21e800; /* FRINT32Z V0.4S, V0.4S */
    s->pc = (uintptr_t)code;
    const uint32_t inputs[4] = {0x3fc00000, 0xbf000000, 0x4f000000, 0xcf000000};
    const uint32_t outputs[4] = {0x3f800000, 0x80000000, 0xcf000000, 0xcf000000};
    ctx.ns.ns_64.fpcr = 0;
    ctx.ns.ns_64.fpsr = 0;
    memcpy(ctx.ns.ns_64.v.q[0], inputs, sizeof(inputs));
    assert(route_a_sosetta_handle_undef(&ctx) && finished == 5 && published && writes == 4);
    assert(neon_checks == 3 && s->pc == (uintptr_t)code + 4 && s->cpsr == flags);
    assert(!memcmp(ctx.ns.ns_64.v.q[0], outputs, sizeof(outputs)));
    assert(ctx.ns.ns_64.fpsr == (SOSETTA_RT_FPSR_IOC | SOSETTA_RT_FPSR_IXC));
    assert(code[0] != code[1] && code[1] == 0x4e21e800 && pool.used > prior);

    /* The default EL1 policy still excludes software FCMA emulation. */
    s->pc = (uintptr_t)code;
    code[0] = code[1] = 0x6e82c420;
#if CONFIG_ROUTE_A_SOSETTA_JIT_FCMA
    arm_context_t saved = ctx;
    prior = pool.used;
    route_a_sosetta_jit_enabled = 0;
    assert(!route_a_sosetta_handle_undef(&ctx) && finished == 5 && writes == 4);
    route_a_sosetta_jit_enabled = 1;
    proven = false;
    assert(!route_a_sosetta_handle_undef(&ctx) && finished == 6 && !published);
    proven = true;
    changed = true;
    assert(!route_a_sosetta_handle_undef(&ctx) && finished == 7 && writes == 4);
    changed = false;
    reject_commit = true;
    assert(!route_a_sosetta_handle_undef(&ctx) && finished == 8 && !published && writes == 5);
    assert(pool.used == prior && code[0] == code[1] && !memcmp(&ctx, &saved, sizeof(ctx)));
    reject_commit = false;
    assert(route_a_sosetta_handle_undef(&ctx) && finished == 9 && published && writes == 6);
    assert(pool.used > prior && code[0] != code[1] && code[1] == 0x6e82c420);
    assert(!memcmp(&ctx, &saved, sizeof(ctx)));
    code[0] = 0;
    assert(!route_a_sosetta_handle_undef(&ctx) && finished == 9);
#else
    assert(!route_a_sosetta_handle_undef(&ctx) && finished == 5 && writes == 4);
#endif
    assert(s->pc == (uintptr_t)code && neon_checks == 3);
    return 0;
}
