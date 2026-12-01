// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Sosetta Real-Time Translation Differential Guest (freestanding AArch64 Linux).
//
// Executes batches of architectural test cases in four selectable modes:
//   mode 0 : Native oracle (no interception; runs on QEMU max)
//   mode 1 : Tier 1 trap-and-emulate (SIGILL -> sosetta_rt_emulate,
//            SIGBUS -> sosetta_rt_emulate_align)
//   mode 2 : Tier 2 lazy self-patching JIT (direct islands + Tier 1 fallback)
//   mode 3 : Tier 2 lazy self-patching JIT (shared-helper trampolines + Tier 1)
//
// Every test case enters and exits via a full Linux signal frame on an
// alternate stack, capturing x0-x30, SP, PC, NZCV, V0-V31, FPCR, FPSR,
// 8 KiB memory arena hash (preserving the 128-byte XNU red zone), and live
// trap / JIT patch telemetry. No libc is linked.

#include <stddef.h>
#include <stdint.h>
#include "sosetta_rt_emulate.h"
#include "sosetta_rt_jit.h"

#define RT_CODE_VA      0x10000000UL
#define RT_CODE_BYTES   0x10000UL      /* 64 KiB RWX code window */
#define RT_POOL_VA      0x10010000UL
#define RT_POOL_BYTES   0x40000UL      /* 256 KiB RWX JIT island pool */
#define RT_ARENA_VA     0x20000000UL
#define RT_ARENA_BYTES  0x2000UL
#define RT_MAGIC        0x54524F53u    /* "SORT" */
#define RT_VERSION      1u
#define RT_MAX_CASES    65536u
#define RT_SITE_WORDS   16u

#define RT_FLAG_KEEP_CODE   (1u << 0)  /* reuse existing code + JIT pool (warm pass) */

struct rt_header {
    uint32_t magic;
    uint32_t version;
    uint32_t mode;
    uint32_t policy;
    uint32_t cases;
    uint32_t record;
};

struct rt_testcase {
    uint64_t x[31];
    uint64_t sp;
    uint64_t nzcv;
    uint64_t seed;
    uint64_t dead_low;
    uint64_t dead_high;
    uint32_t fpcr;
    uint32_t fpsr;
    uint32_t site_words;
    uint32_t flags;
    uint32_t site[RT_SITE_WORDS];
    uint8_t  v[32][16];
};

struct rt_outcome {
    uint64_t x[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t nzcv;
    uint64_t fault;
    uint64_t arena;
    uint32_t fpcr;
    uint32_t fpsr;
    uint32_t signal;
    uint32_t code;
    uint32_t traps_ill;
    uint32_t traps_bus;
    uint32_t jit_patched;
    uint32_t jit_emulated;
    uint32_t jit_helpers;
    uint32_t jit_pool_used;
    uint32_t jit_rej_excl;
    uint32_t virt_pstate;
    uint8_t  v[32][16];
};

/* Linux arch/arm64 uapi sigcontext / ucontext / siginfo / sigaction */
struct linux_sigcontext {
    uint64_t fault_address;
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
    uint8_t  reserved[4096] __attribute__((aligned(16)));
};

struct linux_ucontext {
    uint64_t flags;
    void    *link;
    struct { void *sp; int flags; uint64_t size; } stack;
    uint64_t sigmask;
    uint8_t  unused[1024 / 8 - 8];
    struct linux_sigcontext mcontext;
};

struct linux_fpsimd {
    uint32_t magic;
    uint32_t size;
    uint32_t fpsr;
    uint32_t fpcr;
    uint8_t  vregs[32][16];
};

struct linux_siginfo {
    int      signo;
    int      error;
    int      code;
    int      pad;
    uint64_t address;
};

struct linux_sigaction {
    void (*handler)(int, struct linux_siginfo *, void *);
    uint64_t flags;
    void    *restorer;
    uint64_t mask;
};

static struct rt_testcase *g_cases;
static struct rt_outcome  *g_outcomes;
static uint32_t g_total;
static uint32_t g_mode;
static uint32_t g_policy;
static int64_t  g_current = -1;
static struct linux_sigcontext g_saved;
static struct sosetta_jit_pool g_pool;
static uint32_t g_cur_ill;
static uint32_t g_cur_bus;
static uint32_t g_cur_patched;
static uint32_t g_cur_emulated;
static uint32_t g_cur_virt_pstate;
static uint8_t  g_altstack[65536] __attribute__((aligned(16)));

static int64_t syscall6(int64_t n, int64_t a, int64_t b, int64_t c, int64_t d, int64_t e, int64_t f) {
    register int64_t x8 __asm__("x8") = n;
    register int64_t x0 __asm__("x0") = a;
    register int64_t x1 __asm__("x1") = b;
    register int64_t x2 __asm__("x2") = c;
    register int64_t x3 __asm__("x3") = d;
    register int64_t x4 __asm__("x4") = e;
    register int64_t x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static void quit(int status) {
    for (;;) syscall6(93, status, 0, 0, 0, 0, 0);
}

static void mem_copy(void *to, const void *from, size_t size) {
    uint8_t *d = (uint8_t *)to;
    const uint8_t *s = (const uint8_t *)from;
    while (size--) *d++ = *s++;
}

static void *map_mem(uint64_t addr, uint64_t size, int prot) {
    int64_t flags = 0x22 | (addr ? 0x100000 : 0);
    int64_t got = syscall6(222, (int64_t)addr, (int64_t)size, prot, flags, -1, 0);
    if (got < 0 && got > -4096) quit(3);
    if (addr && (uint64_t)got != addr) quit(4);
    return (void *)(uintptr_t)got;
}

static void transfer_all(int fd, void *buf, size_t size, int64_t nr) {
    uint8_t *p = (uint8_t *)buf;
    while (size) {
        int64_t done = syscall6(nr, fd, (int64_t)(uintptr_t)p, (int64_t)size, 0, 0, 0);
        if (done <= 0) quit(5);
        p += done;
        size -= (size_t)done;
    }
}

static struct linux_fpsimd *find_fpsimd(struct linux_sigcontext *ctx) {
    uint8_t *p = ctx->reserved;
    uint8_t *end = p + sizeof ctx->reserved;
    while (p + 8 <= end) {
        uint32_t *hdr = (uint32_t *)p;
        if (hdr[0] == 0x46508001u) return (struct linux_fpsimd *)p;
        if (!hdr[0] || hdr[1] < 8u) break;
        p += hdr[1];
    }
    quit(6);
    return 0;
}

static void fill_arena(uint64_t seed) {
    uint64_t *w = (uint64_t *)(uintptr_t)RT_ARENA_VA;
    for (uint64_t i = 0; i < RT_ARENA_BYTES / 8u; i++) {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        w[i] = seed;
    }
}

static uint64_t hash_arena(uint64_t low, uint64_t high) {
    uint64_t h = 0xcbf29ce484222325ULL;
    const uint8_t *b = (const uint8_t *)(uintptr_t)RT_ARENA_VA;
    for (uint64_t i = 0; i < RT_ARENA_BYTES; i++) {
        uint64_t addr = RT_ARENA_VA + i;
        if (addr >= low && addr < high) continue;
        h = (h ^ b[i]) * 0x100000001b3ULL;
    }
    return h;
}

static void load_state_from_ucontext(struct sosetta_rt_state *st,
                                     const struct linux_sigcontext *ctx,
                                     const struct linux_fpsimd *fp) {
    mem_copy(st->x, ctx->regs, sizeof st->x);
    st->sp = ctx->sp;
    st->pc = ctx->pc;
    st->nzcv = (uint32_t)(ctx->pstate & 0xF0000000ULL);
    st->fpcr = fp->fpcr;
    st->fpsr = fp->fpsr;
    st->virt_pstate = g_cur_virt_pstate;
    mem_copy(st->v, fp->vregs, sizeof st->v);
}

static void store_state_to_ucontext(const struct sosetta_rt_state *st,
                                    struct linux_sigcontext *ctx,
                                    struct linux_fpsimd *fp) {
    mem_copy(ctx->regs, st->x, sizeof ctx->regs);
    ctx->sp = st->sp;
    ctx->pc = st->pc;
    ctx->pstate = (ctx->pstate & ~0xF0000000ULL) | (uint64_t)(st->nzcv & 0xF0000000u);
    fp->fpcr = st->fpcr;
    fp->fpsr = st->fpsr;
    g_cur_virt_pstate = st->virt_pstate;
    mem_copy(fp->vregs, st->v, sizeof fp->vregs);
}

static void sig_handler(int signo, struct linux_siginfo *info, void *raw) {
    struct linux_sigcontext *ctx = &((struct linux_ucontext *)raw)->mcontext;
    struct linux_fpsimd *fp = find_fpsimd(ctx);

    if (g_current >= 0 && g_mode != 0u) {
        if (signo == 4 /* SIGILL */ && g_cur_ill < 128u) {
            struct sosetta_rt_state st;
            load_state_from_ucontext(&st, ctx, fp);
            int rc;
            if (g_mode == 1u) {
                uint32_t word = *(const volatile uint32_t *)(uintptr_t)st.pc;
                rc = sosetta_rt_emulate(&st, word, NULL, g_policy);
                if (rc == SOSETTA_RT_HANDLED) {
                    g_cur_ill++;
                    g_cur_emulated++;
                    store_state_to_ucontext(&st, ctx, fp);
                    return;
                }
            } else {
                rc = sosetta_jit_handle_sigill(&g_pool, &st, NULL, g_policy);
                if (rc == SOSETTA_JIT_PATCHED || rc == SOSETTA_JIT_EMULATED) {
                    g_cur_ill++;
                    if (rc == SOSETTA_JIT_PATCHED) g_cur_patched++;
                    else                           g_cur_emulated++;
                    store_state_to_ucontext(&st, ctx, fp);
                    return;
                }
            }
        } else if (signo == 7 /* SIGBUS */ && g_cur_bus < 128u) {
            struct sosetta_rt_state st;
            load_state_from_ucontext(&st, ctx, fp);
            int rc = sosetta_jit_handle_sigbus((g_mode >= 2u) ? &g_pool : NULL, &st, NULL, g_policy);
            if (rc == SOSETTA_JIT_EMULATED) {
                g_cur_bus++;
                g_cur_emulated++;
                store_state_to_ucontext(&st, ctx, fp);
                return;
            }
        }
    }

    if (g_current < 0) {
        mem_copy(&g_saved, ctx, sizeof g_saved);
    } else {
        struct rt_outcome *out = &g_outcomes[g_current];
        const struct rt_testcase *done = &g_cases[g_current];
        mem_copy(out->x, ctx->regs, sizeof out->x);
        out->sp = ctx->sp;
        out->pc = ctx->pc;
        out->nzcv = (ctx->pstate >> 28) & 15u;
        out->fault = info->address;
        out->arena = hash_arena(done->dead_low, done->dead_high);
        out->fpcr = fp->fpcr;
        out->fpsr = fp->fpsr;
        out->signal = (uint32_t)signo;
        out->code = (uint32_t)info->code;
        out->traps_ill = g_cur_ill;
        out->traps_bus = g_cur_bus;
        out->jit_patched = g_cur_patched;
        out->jit_emulated = g_cur_emulated;
        out->jit_helpers = (uint32_t)g_pool.stats.helpers_emitted;
        out->jit_pool_used = (uint32_t)g_pool.used;
        out->jit_rej_excl = (uint32_t)g_pool.stats.rejected_exclusive;
        out->virt_pstate = g_cur_virt_pstate;
        mem_copy(out->v, fp->vregs, sizeof out->v);
    }

    if (++g_current == (int64_t)g_total) {
        mem_copy(ctx, &g_saved, sizeof g_saved);
        ctx->pc += 4u;
        return;
    }

    const struct rt_testcase *next = &g_cases[g_current];
    if (next->site_words > RT_SITE_WORDS) quit(7);

    g_cur_ill = 0u;
    g_cur_bus = 0u;
    g_cur_patched = 0u;
    g_cur_emulated = 0u;
    g_cur_virt_pstate = 0u;

    if (!(next->flags & RT_FLAG_KEEP_CODE)) {
        uint32_t *code = (uint32_t *)(uintptr_t)RT_CODE_VA;
        for (uint64_t i = 0; i < 64u; i++) code[i] = 0xD4200000u; /* BRK #0 */
        mem_copy(code, next->site, 4UL * next->site_words);
        sosetta_jit_flush_icache(RT_CODE_VA, 256u);
        if (g_mode >= 2u) {
            sosetta_jit_init(&g_pool, (void *)(uintptr_t)RT_POOL_VA, RT_POOL_BYTES,
                             RT_CODE_VA, RT_CODE_VA + 4ULL * next->site_words,
                             g_mode == 3u ? 1 : 0);
        }
    }

    fill_arena(next->seed);
    mem_copy(ctx->regs, next->x, sizeof ctx->regs);
    ctx->sp = next->sp;
    ctx->pc = RT_CODE_VA;
    ctx->pstate = (ctx->pstate & ~0xF0000000ULL) | ((next->nzcv & 15ULL) << 28);
    fp->fpcr = next->fpcr;
    fp->fpsr = next->fpsr;
    mem_copy(fp->vregs, next->v, sizeof fp->vregs);
}

static void run_main(void) {
    struct rt_header head;
    transfer_all(0, &head, sizeof head, 63);
    if (head.magic != RT_MAGIC || head.version != RT_VERSION ||
        head.record != sizeof(struct rt_testcase) ||
        !head.cases || head.cases > RT_MAX_CASES || head.mode > 3u) {
        quit(2);
    }
    g_total = head.cases;
    g_mode = head.mode;
    g_policy = head.policy;
    g_cases = (struct rt_testcase *)map_mem(0, (uint64_t)g_total * sizeof *g_cases, 3);
    g_outcomes = (struct rt_outcome *)map_mem(0, (uint64_t)g_total * sizeof *g_outcomes, 3);
    transfer_all(0, g_cases, (uint64_t)g_total * sizeof *g_cases, 63);

    map_mem(RT_CODE_VA, RT_CODE_BYTES, 7);
    map_mem(RT_POOL_VA, RT_POOL_BYTES, 7);
    map_mem(RT_ARENA_VA, RT_ARENA_BYTES, 3);

    struct { void *sp; int flags; uint64_t size; } stack = { g_altstack, 0, sizeof g_altstack };
    if (syscall6(132, (int64_t)(uintptr_t)&stack, 0, 0, 0, 0, 0)) quit(8);

    struct linux_sigaction act = { sig_handler, 0x08000004ULL /* SA_ONSTACK|SA_SIGINFO */, 0, 0 };
    static const int sigs[] = { 4, 5, 7, 8, 11 }; /* ILL TRAP BUS FPE SEGV */
    for (size_t i = 0; i < sizeof sigs / sizeof *sigs; i++) {
        if (syscall6(134, sigs[i], (int64_t)(uintptr_t)&act, 0, 8, 0, 0)) quit(9);
    }

    __asm__ volatile("brk #1" ::: "memory", "cc");

    head.record = sizeof(struct rt_outcome);
    transfer_all(1, &head, sizeof head, 64);
    transfer_all(1, g_outcomes, (uint64_t)g_total * sizeof *g_outcomes, 64);
    quit(0);
}

__attribute__((naked, noreturn)) void _start(void) {
    __asm__("mov x29, #0\n"
            "mov x30, #0\n"
            "mov x9, sp\n"
            "and x9, x9, #-16\n"
            "mov sp, x9\n"
            "b run_entry");
}

__attribute__((noreturn, used)) void run_entry(void) {
    run_main();
    quit(1);
    for (;;);
}
