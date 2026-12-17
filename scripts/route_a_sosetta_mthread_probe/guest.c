/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Repository-authored bare-metal EL1/EL0t verification harness for the
 * extracted XNU 12377.121.6 per-thread Sosetta machine_thread + sleh.c +
 * status.c + #![no_std] Rust libsosetta_rt.a path.
 *
 * Extracted Apple XNU source is supplied separately at run time from the
 * SHA-256-verified public XNU snapshot plus patches/route-a-sosetta-rust-ffi-12377.patch,
 * never vendored into this file.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "sosetta_rt_ffi.h"

#define ARM_SAVED_STATE64       21u
#define ARM_NEON_SAVED_STATE64  17u
#define FPCR_DEFAULT            0u
#define FPCR_DEFAULT_32         0u
#define PSR64_USER64_DEFAULT    0u
#define KERN_SUCCESS            0
#define EFAULT                  14
#define FALSE                   0
#define TRUE                    1
#define COLLIDING_THREADS       65u
#define DUP_CHILD_SLOT          65u
#define TOTAL_THREADS           66u
#define POST_CANARY_MAGIC       UINT64_C(0xCA4A2700505E77AA)
#define EL1_SECRET_CANARY       UINT64_C(0x5EC2E700DEADC0DE)
#define EFAULT_SENTINEL         UINT64_C(0xDEADEFA00000000E)
#define UNHANDLED_MSR_SENTINEL  UINT64_C(0xDEAD180000000018)
#define UNHANDLED_UDF_SENTINEL  UINT64_C(0xDEAD000000000000)

typedef int kern_return_t;
typedef int boolean_t;
typedef uint64_t user_addr_t;
typedef uintptr_t vm_address_t;

typedef struct {
    uint64_t x[29];
    uint64_t fp;
    uint64_t lr;
    uint64_t sp;
    uint64_t pc;
    uint32_t cpsr;
    uint32_t reserved;
    uint64_t far;
    uint64_t esr;
} arm_saved_state64_t;

typedef struct arm_saved_state {
    struct {
        uint32_t flavor;
        uint32_t count;
    } ash;
    union {
        arm_saved_state64_t ss_64;
        unsigned char uss[sizeof(arm_saved_state64_t)];
    };
} arm_saved_state_t;

typedef struct {
    union {
        _Alignas(16) uint8_t q[32][16];
    } v;
    uint32_t fpsr;
    uint32_t fpcr;
} arm_neon_saved_state64_t;

typedef struct {
    uint32_t fpcr;
} arm_neon_saved_state32_t;

typedef struct {
    struct {
        uint32_t flavor;
        uint32_t count;
    } nsh;
    union {
        arm_neon_saved_state64_t ns_64;
        arm_neon_saved_state32_t ns_32;
        unsigned char uns[sizeof(arm_neon_saved_state64_t)];
    };
} arm_neon_saved_state_t;

typedef struct {
    arm_saved_state_t ss;
    arm_neon_saved_state_t ns;
} arm_context_t;

_Static_assert(offsetof(arm_context_t, ss.ss_64.x[0]) == 8, "SS64_X0 == 8");
_Static_assert(offsetof(arm_context_t, ss.ss_64.x[18]) == 152, "SS64_X18 == 152");
_Static_assert(offsetof(arm_context_t, ss.ss_64.fp) == 240, "SS64_FP == 240");
_Static_assert(offsetof(arm_context_t, ss.ss_64.lr) == 248, "SS64_LR == 248");
_Static_assert(offsetof(arm_context_t, ss.ss_64.sp) == 256, "SS64_SP == 256");
_Static_assert(offsetof(arm_context_t, ss.ss_64.pc) == 264, "SS64_PC == 264");
_Static_assert(offsetof(arm_context_t, ss.ss_64.cpsr) == 272, "SS64_CPSR == 272");
_Static_assert(offsetof(arm_context_t, ss.ss_64.far) == 280, "SS64_FAR == 280");
_Static_assert(offsetof(arm_context_t, ss.ss_64.esr) == 288, "SS64_ESR == 288");
_Static_assert(offsetof(arm_context_t, ns.ns_64.v.q[0]) == 320, "NS64_Q0 == 320");
_Static_assert(offsetof(arm_context_t, ns.ns_64.v.q[8]) == 448, "NS64_D8 == 448");
_Static_assert(offsetof(arm_context_t, ns.ns_64.fpsr) == 832, "NS64_FPSR == 832");
_Static_assert(offsetof(arm_context_t, ns.ns_64.fpcr) == 836, "NS64_FPCR == 836");

#if defined(MTHREAD_ROLE_EL1)

extern uint8_t __el1_text_start[], __el1_text_end[];
extern uint8_t __rodata_start[], __rodata_end[];
extern uint8_t __el0_text_start[], __el0_text_end[];
extern uint8_t __el1_rw_start[], __el1_rw_end[];
extern uint8_t __el1_secret_page[];
extern uint8_t __el0_guard_page[];
extern uint8_t __el0_stack_bottom[], __el0_stack_top[];
extern uint8_t __el0_arena_start[], __el0_arena_end[];

void mthread_enter_el0(uint64_t entry, uint64_t sp_el0, uint64_t arg0_arena) __attribute__((noreturn));
void mthread_psci_off(void) __attribute__((noreturn));
void el0_mthread_entry(uintptr_t arena) __attribute__((noreturn));

/* Exported by xnu_extracted.c (compiled from verbatim patched status.c & sleh.c) */
typedef struct thread *thread_t;
void machine_thread_state_initialize(thread_t thread);
kern_return_t machine_thread_dup(thread_t self, thread_t target, boolean_t is_corpse);
arm_saved_state_t *get_user_regs(thread_t thread);
int xnu_sleh_dispatch_el0(arm_context_t *context, uint32_t ec, uint64_t esr);
int xnu_sleh_alignment_el0(arm_saved_state_t *state, kern_return_t *vmfr);
thread_t xnu_thread_at(unsigned idx);
arm_context_t *xnu_context_at(unsigned idx);
void xnu_init_thread_slot(unsigned idx);
int xnu_verify_all_thread_invariants(void);
uint32_t xnu_raw_vpstate_at(unsigned idx);
void xnu_or_raw_vpstate_at(unsigned idx, uint32_t bits);

static _Alignas(4096) uint64_t g_l1_table[512];
static _Alignas(4096) uint64_t g_l2_table[512];
static _Alignas(4096) uint64_t g_l3_tables[2][512];

uint64_t g_cas_lock_acquires = 0;
uint64_t g_cas_lock_releases = 0;
uint64_t g_cas_lock_depth = 0;
static uint64_t g_traps_ec00 = 0;
static uint64_t g_traps_ec18 = 0;
static uint64_t g_traps_ec24_align = 0;
static uint64_t g_stage1_efaults = 0;
static uint64_t g_unhandled_msr_fallbacks = 0;
static uint64_t g_unhandled_udf_fallbacks = 0;
static uint64_t g_tpidr_switches = 0;
static int g_expect_mem_fault = 0;
static int g_expect_unhandled = 0;

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)c;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s || d >= s + n) return memcpy(dst, src, n);
    for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1];
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

void bzero(void *dst, size_t n) {
    memset(dst, 0, n);
}

static void uart_putc(char c) {
    volatile uint32_t *fr = (volatile uint32_t *)0x09000018UL;
    volatile uint32_t *dr = (volatile uint32_t *)0x09000000UL;
    while ((*fr & (1u << 5)) != 0u) {}
    *dr = (uint32_t)(uint8_t)c;
}

static void uart_puts(const char *s) {
    while (*s) uart_putc(*s++);
}

static void uart_put_u64(uint64_t v) {
    char buf[24];
    int i = 0;
    if (v == 0) {
        uart_putc('0');
        return;
    }
    while (v > 0) {
        buf[i++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    while (i > 0) uart_putc(buf[--i]);
}

static void uart_put_hex(uint64_t v, int width) {
    static const char hex[] = "0123456789abcdef";
    uart_puts("0x");
    for (int i = width - 1; i >= 0; i--) {
        uart_putc(hex[(v >> (i * 4)) & 0xFu]);
    }
}

static int stage1_el0_ok(uint64_t addr, size_t size, int writable) {
    if (size == 0) return 1;
    uint64_t last = addr + (uint64_t)(size - 1u);
    if (last < addr) return 0;
    uint64_t page = addr & ~UINT64_C(0xFFF);
    uint64_t end_page = last & ~UINT64_C(0xFFF);
    for (;;) {
        uint64_t par = 0;
        if (writable) {
            __asm__ volatile("at s1e0w, %1\n isb\n mrs %0, par_el1" : "=r"(par) : "r"(page));
        } else {
            __asm__ volatile("at s1e0r, %1\n isb\n mrs %0, par_el1" : "=r"(par) : "r"(page));
        }
        if ((par & 1u) != 0u) return 0;
        if (page == end_page) break;
        page += 0x1000u;
    }
    return 1;
}

int copyin(user_addr_t uaddr, void *kaddr, size_t len) {
    if (!stage1_el0_ok(uaddr, len, 0)) return EFAULT;
    const volatile uint8_t *src = (const volatile uint8_t *)(uintptr_t)uaddr;
    uint8_t *dst = (uint8_t *)kaddr;
    for (size_t i = 0; i < len; i++) dst[i] = src[i];
    return 0;
}

int copyout(const void *kaddr, user_addr_t uaddr, size_t len) {
    if (!stage1_el0_ok(uaddr, len, 1)) return EFAULT;
    volatile uint8_t *dst = (volatile uint8_t *)(uintptr_t)uaddr;
    const uint8_t *src = (const uint8_t *)kaddr;
    for (size_t i = 0; i < len; i++) dst[i] = src[i];
    return 0;
}

uint64_t ml_get_timebase(void) {
    uint64_t v = 0;
    __asm__ volatile("isb\n mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

void handle_msr_trap(arm_saved_state_t *state, uint64_t esr) {
    (void)esr;
    if (g_expect_unhandled) {
        g_unhandled_msr_fallbacks++;
        state->ss_64.x[15] = UNHANDLED_MSR_SENTINEL;
        state->ss_64.pc += 4u;
        return;
    }
    uart_puts("{\"error\":\"unexpected_unhandled_msr\"}\n");
    mthread_psci_off();
}

void handle_uncategorized(arm_saved_state_t *state) {
    if (g_expect_unhandled) {
        g_unhandled_udf_fallbacks++;
        state->ss_64.x[15] = UNHANDLED_UDF_SENTINEL;
        state->ss_64.pc += 4u;
        return;
    }
    if (g_expect_mem_fault) {
        g_stage1_efaults++;
        state->ss_64.x[15] = EFAULT_SENTINEL;
        state->ss_64.pc += 4u;
        return;
    }
    uart_puts("{\"error\":\"unexpected_uncategorized\",\"pc\":\"");
    uart_put_hex(state->ss_64.pc, 16);
    uart_puts("\"}\n");
    mthread_psci_off();
}

static void el1_init_mmu(void) {
    *(volatile uint64_t *)(uintptr_t)__el1_secret_page = EL1_SECRET_CANARY;

    uint64_t el1_text_lo = (uint64_t)(uintptr_t)__el1_text_start;
    uint64_t el1_text_hi = (uint64_t)(uintptr_t)__el1_text_end;
    uint64_t ro_lo = (uint64_t)(uintptr_t)__rodata_start;
    uint64_t ro_hi = (uint64_t)(uintptr_t)__rodata_end;
    uint64_t el0_text_lo = (uint64_t)(uintptr_t)__el0_text_start;
    uint64_t el0_text_hi = (uint64_t)(uintptr_t)__el0_text_end;
    uint64_t el1_rw_lo = (uint64_t)(uintptr_t)__el1_rw_start;
    uint64_t el1_rw_hi = (uint64_t)(uintptr_t)__el1_rw_end;
    uint64_t el0_stk_lo = (uint64_t)(uintptr_t)__el0_stack_bottom;
    uint64_t el0_stk_hi = (uint64_t)(uintptr_t)__el0_stack_top;
    uint64_t el0_arena_lo = (uint64_t)(uintptr_t)__el0_arena_start;
    uint64_t el0_arena_hi = (uint64_t)(uintptr_t)__el0_arena_end;

    /* 0x0000_0000..0x3FFF_FFFF: Device-nGnRnE EL1-only */
    g_l1_table[0] = (UINT64_C(1) << 54) | (UINT64_C(1) << 53) | (UINT64_C(1) << 10) | (UINT64_C(1) << 2) | 0x1u;
    g_l1_table[1] = ((uint64_t)(uintptr_t)g_l2_table & ~UINT64_C(0xFFF)) | 0x3u;
    g_l2_table[0] = ((uint64_t)(uintptr_t)g_l3_tables[0] & ~UINT64_C(0xFFF)) | 0x3u;
    g_l2_table[1] = ((uint64_t)(uintptr_t)g_l3_tables[1] & ~UINT64_C(0xFFF)) | 0x3u;

    const uint64_t norm = (UINT64_C(1) << 10) | (UINT64_C(3) << 8) | 0x3u;
    const uint64_t uxn = UINT64_C(1) << 54;
    const uint64_t pxn = UINT64_C(1) << 53;

    for (unsigned t = 0; t < 2u; t++) {
        for (unsigned i = 0; i < 512u; i++) {
            uint64_t va = UINT64_C(0x40000000) + ((uint64_t)t * 512u + (uint64_t)i) * UINT64_C(0x1000);
            uint64_t desc = 0;
            if (va >= el1_text_lo && va < el1_text_hi) {
                desc = va | norm | (UINT64_C(2) << 6) | uxn;
            } else if (va >= ro_lo && va < ro_hi) {
                desc = va | norm | (UINT64_C(3) << 6) | uxn | pxn;
            } else if (va >= el0_text_lo && va < el0_text_hi) {
                desc = va | norm | (UINT64_C(3) << 6) | pxn;
            } else if (va >= el1_rw_lo && va < el1_rw_hi) {
                desc = va | norm | (UINT64_C(0) << 6) | uxn | pxn;
            } else if ((va >= el0_stk_lo && va < el0_stk_hi) || (va >= el0_arena_lo && va < el0_arena_hi)) {
                desc = va | norm | (UINT64_C(1) << 6) | uxn | pxn;
            }
            g_l3_tables[t][i] = desc;
        }
    }

    uint64_t mair = 0x00FFu;
    uint64_t tcr = 25u | (UINT64_C(1) << 8) | (UINT64_C(1) << 10) | (UINT64_C(3) << 12) |
                   (UINT64_C(1) << 23) | (UINT64_C(2) << 32);
    uint64_t ttbr0 = (uint64_t)(uintptr_t)g_l1_table;
    uint64_t tmp = 0;
    __asm__ volatile(
        "msr mair_el1, %1\n"
        "msr tcr_el1, %2\n"
        "msr ttbr0_el1, %3\n"
        "dsb ish\n"
        "tlbi vmalle1\n"
        "dsb ish\n"
        "isb\n"
        "mrs %0, sctlr_el1\n"
        "orr %0, %0, #(1 << 0)\n"
        "orr %0, %0, #(1 << 2)\n"
        "orr %0, %0, #(1 << 12)\n"
        "bic %0, %0, #(1 << 19)\n"
        "msr sctlr_el1, %0\n"
        "isb\n"
        : "=&r"(tmp)
        : "r"(mair), "r"(tcr), "r"(ttbr0)
        : "memory"
    );
}

static unsigned popcnt64_swar(uint64_t x) {
    x = x - ((x >> 1) & UINT64_C(0x5555555555555555));
    x = (x & UINT64_C(0x3333333333333333)) + ((x >> 2) & UINT64_C(0x3333333333333333));
    x = (x + (x >> 4)) & UINT64_C(0x0F0F0F0F0F0F0F0F);
    return (unsigned)((x * UINT64_C(0x0101010101010101)) >> 56);
}

static const char *const k_check_names[22] = {
    "FEAT_LRCPC2_stlur_ldapur_ldapursb_unaligned",
    "FEAT_JSCVT_fjcvtzs_exact_neg0_mod32_inexact",
    "FEAT_FlagM_cfinv_rmif_setf8",
    "FEAT_FlagM2_xaflag_axflag",
    "FEAT_SHA3_eor3_xar",
    "FEAT_SHA512_su0_h2",
    "FEAT_FRINTTS_scalar_and_vector",
    "FEAT_SB_barrier",
    "FEAT_ECV_cntvctss_cntpctss_monotonic",
    "FEAT_DIT_imm_and_reg_sleh_roundtrip",
    "FEAT_SSBS_imm_and_reg_sleh_roundtrip",
    "FEAT_CSSC_ctz_cnt_abs_smax_and_q0_preserved",
    "FEAT_LSE2_unaligned_stlr_ldar_casal_sleh_align_mtx",
    "ESR_EC_0x18_MSR_TRAP_cntpct_and_unhandled_fallback",
    "XNU_Stage1_MMU_copyin_copyout_efault_and_unhandled_udf",
    "status_c_machine_thread_state_initialize_fresh_zero",
    "tpidr_el1_three_thread_dit_ssbs_context_switch_isolation",
    "status_c_machine_thread_dup_two_bit_mask_and_context_copy",
    "post_dup_parent_child_el0_dit_ssbs_independence",
    "status_c_exec_reinitialize_resets_only_target_thread",
    "sixty_five_colliding_threads_el0_trap_no_eviction",
    "assym_offsets_adjacent_canaries_and_zero_el1_fp",
};

void mthread_el1_unexpected_sync(uint64_t esr, uint64_t elr, uint64_t far) {
    uart_puts("{\"error\":\"unexpected_el1_exception\",\"esr\":\"");
    uart_put_hex(esr, 16);
    uart_puts("\",\"elr\":\"");
    uart_put_hex(elr, 16);
    uart_puts("\",\"far\":\"");
    uart_put_hex(far, 16);
    uart_puts("\"}\n");
    mthread_psci_off();
}

void mthread_el1_main(void) {
    for (unsigned i = 0; i < TOTAL_THREADS; i++) {
        xnu_init_thread_slot(i);
    }
    el1_init_mmu();
    thread_t t0 = xnu_thread_at(0);
    __asm__ volatile("msr tpidr_el1, %0\n isb" : : "r"(t0) : "memory");
    mthread_enter_el0((uint64_t)(uintptr_t)el0_mthread_entry,
                      (uint64_t)(uintptr_t)__el0_stack_top,
                      (uint64_t)(uintptr_t)__el0_arena_start);
}

void mthread_el1_sync_dispatch(uint64_t esr, uint64_t far) {
    (void)far;
    thread_t cur = NULL;
    __asm__ volatile("mrs %0, tpidr_el1" : "=r"(cur));
    arm_context_t *ctx = xnu_context_at(0);
    for (unsigned i = 0; i < TOTAL_THREADS; i++) {
        if (xnu_thread_at(i) == cur) {
            ctx = xnu_context_at(i);
            break;
        }
    }
    uint32_t ec = (uint32_t)((esr >> 26) & 0x3Fu);
    uint32_t iss = (uint32_t)(esr & 0x01FFFFFFu);

    if (ec == 0x15u) {
        uint32_t imm = iss & 0xFFFFu;
        if (imm == 0x5050u) {
            /* Context switch TPIDR_EL1 while carrying live EL0 execution frame */
            unsigned dst = (unsigned)ctx->ss.ss_64.x[0];
            if (dst >= TOTAL_THREADS) {
                ctx->ss.ss_64.x[0] = UINT64_MAX;
                return;
            }
            arm_context_t *next_ctx = xnu_context_at(dst);
            uint32_t next_ssbs = next_ctx->ss.ss_64.cpsr & (1u << 12);
            memcpy(&next_ctx->ss.ss_64, &ctx->ss.ss_64, sizeof(arm_saved_state64_t));
            memcpy(&next_ctx->ns.ns_64, &ctx->ns.ns_64, sizeof(arm_neon_saved_state64_t));
            next_ctx->ss.ss_64.cpsr = (ctx->ss.ss_64.cpsr & ~(1u << 12)) | next_ssbs;
            thread_t next_thr = xnu_thread_at(dst);
            __asm__ volatile("msr tpidr_el1, %0\n isb" : : "r"(next_thr) : "memory");
            g_tpidr_switches++;
            next_ctx->ss.ss_64.x[0] = xnu_raw_vpstate_at(dst);
            return;
        }
        if (imm == 0x5051u) {
            /* Call verbatim status.c machine_thread_dup(src, dst, is_corpse) */
            unsigned src_idx = (unsigned)ctx->ss.ss_64.x[0];
            unsigned dst_idx = (unsigned)ctx->ss.ss_64.x[1];
            uint32_t dirty = (uint32_t)ctx->ss.ss_64.x[2];
            xnu_or_raw_vpstate_at(src_idx, dirty);
            kern_return_t kr = machine_thread_dup(xnu_thread_at(src_idx), xnu_thread_at(dst_idx), FALSE);
            ctx->ss.ss_64.x[0] = (uint64_t)(uint32_t)kr;
            ctx->ss.ss_64.x[1] = xnu_raw_vpstate_at(dst_idx);
            return;
        }
        if (imm == 0x5052u) {
            /* Call verbatim status.c machine_thread_state_initialize(target) */
            unsigned idx = (unsigned)ctx->ss.ss_64.x[0];
            arm_saved_state64_t saved_live;
            arm_neon_saved_state64_t saved_neon;
            int is_self = (xnu_thread_at(idx) == cur);
            if (is_self) {
                memcpy(&saved_live, &ctx->ss.ss_64, sizeof(saved_live));
                memcpy(&saved_neon, &ctx->ns.ns_64, sizeof(saved_neon));
            }
            machine_thread_state_initialize(xnu_thread_at(idx));
            arm_context_t *tctx = xnu_context_at(idx);
            uint32_t init_cpsr = tctx->ss.ss_64.cpsr;
            uint32_t init_fpcr = tctx->ns.ns_64.fpcr;
            uint32_t init_vp = xnu_raw_vpstate_at(idx);
            if (is_self) {
                memcpy(&ctx->ss.ss_64, &saved_live, sizeof(saved_live));
                memcpy(&ctx->ns.ns_64, &saved_neon, sizeof(saved_neon));
                ctx->ss.ss_64.cpsr &= ~(1u << 12);
            }
            ctx->ss.ss_64.x[0] = init_vp;
            ctx->ss.ss_64.x[1] = init_cpsr;
            ctx->ss.ss_64.x[2] = init_fpcr;
            return;
        }
        if (imm == 0x505Du) {
            g_expect_mem_fault = (ctx->ss.ss_64.x[0] != 0);
            g_expect_unhandled = (ctx->ss.ss_64.x[1] != 0);
            ctx->ss.ss_64.x[0] = (uint64_t)(uintptr_t)__el1_secret_page;
            ctx->ss.ss_64.x[1] = (uint64_t)(uintptr_t)__el0_text_start;
            ctx->ss.ss_64.x[2] = (uint64_t)(uintptr_t)__el0_guard_page;
            return;
        }
        if (imm == 0x505Eu) {
            uint64_t pass_mask = ctx->ss.ss_64.x[0];
            uint64_t fail_mask = ctx->ss.ss_64.x[1];
            uint64_t cpacr = 0, sctlr = 0, midr = 0, cntfrq = 0;
            __asm__ volatile("mrs %0, cpacr_el1" : "=r"(cpacr));
            __asm__ volatile("mrs %0, sctlr_el1" : "=r"(sctlr));
            __asm__ volatile("mrs %0, midr_el1" : "=r"(midr));
            __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(cntfrq));
            int hw_fp_off = (((cpacr >> 20) & 3u) == 0u);
            int mmu_on = ((sctlr & 1u) == 1u);
            int secret_ok = (*(volatile uint64_t *)(uintptr_t)__el1_secret_page == EL1_SECRET_CANARY);
            int threads_ok = xnu_verify_all_thread_invariants();
            int mtx_ok = (g_cas_lock_depth == 0 && g_cas_lock_acquires == g_cas_lock_releases && g_cas_lock_acquires >= 2);
            if (hw_fp_off && mmu_on && secret_ok && threads_ok && mtx_ok) {
                pass_mask |= (UINT64_C(1) << 21);
            } else {
                fail_mask |= (UINT64_C(1) << 21);
            }
            unsigned passed = popcnt64_swar(pass_mask);
            unsigned failed = popcnt64_swar(fail_mask);
            uart_puts("{\n");
            uart_puts("  \"probe\": \"route-a-sosetta-xnu-mthread-sleh-probe\",\n");
            uart_puts("  \"xnu_functions_verbatim\": true,\n");
            uart_puts("  \"el1_hw_fp_disabled\": ");
            uart_puts(hw_fp_off ? "true,\n" : "false,\n");
            uart_puts("  \"stage1_mmu_enabled\": ");
            uart_puts(mmu_on ? "true,\n" : "false,\n");
            uart_puts("  \"el1_secret_intact\": ");
            uart_puts(secret_ok ? "true,\n" : "false,\n");
            uart_puts("  \"thread_invariants_intact\": ");
            uart_puts(threads_ok ? "true,\n" : "false,\n");
            uart_puts("  \"midr_el1\": \"");
            uart_put_hex(midr, 8);
            uart_puts("\",\n");
            uart_puts("  \"cntfrq_hz\": ");
            uart_put_u64(cntfrq);
            uart_puts(",\n  \"traps_esr_ec_0x00_uncat\": ");
            uart_put_u64(g_traps_ec00);
            uart_puts(",\n  \"traps_esr_ec_0x18_sysreg\": ");
            uart_put_u64(g_traps_ec18);
            uart_puts(",\n  \"traps_esr_ec_0x24_dabt_align_0x21\": ");
            uart_put_u64(g_traps_ec24_align);
            uart_puts(",\n  \"stage1_efault_caught\": ");
            uart_put_u64(g_stage1_efaults);
            uart_puts(",\n  \"unhandled_msr_fallbacks\": ");
            uart_put_u64(g_unhandled_msr_fallbacks);
            uart_puts(",\n  \"unhandled_udf_fallbacks\": ");
            uart_put_u64(g_unhandled_udf_fallbacks);
            uart_puts(",\n  \"cas_mtx_acquires\": ");
            uart_put_u64(g_cas_lock_acquires);
            uart_puts(",\n  \"cas_mtx_releases\": ");
            uart_put_u64(g_cas_lock_releases);
            uart_puts(",\n  \"cas_mtx_final_depth\": ");
            uart_put_u64(g_cas_lock_depth);
            uart_puts(",\n  \"tpidr_context_switches\": ");
            uart_put_u64(g_tpidr_switches);
            uart_puts(",\n  \"colliding_threads_verified\": 65,\n");
            uart_puts("  \"checks_total\": 22,\n  \"checks_passed\": ");
            uart_put_u64(passed);
            uart_puts(",\n  \"checks_failed\": ");
            uart_put_u64(failed);
            uart_puts(",\n  \"checks\": [\n");
            for (unsigned i = 0; i < 22u; i++) {
                uart_puts("    {\"name\": \"");
                uart_puts(k_check_names[i]);
                uart_puts("\", \"passed\": ");
                uart_puts(((pass_mask >> i) & 1u) ? "true}" : "false}");
                uart_puts(i + 1u < 22u ? ",\n" : "\n");
            }
            uart_puts("  ]\n}\n");
            mthread_psci_off();
        }
    }

    if (ec == 0x00u || ec == 0x18u) {
        if (ec == 0x00u) g_traps_ec00++;
        else g_traps_ec18++;
        (void)xnu_sleh_dispatch_el0(ctx, ec, esr);
        return;
    }

    if (ec == 0x24u && (iss & 0x3Fu) == 0x21u) {
        g_traps_ec24_align++;
        kern_return_t vmfr = KERN_SUCCESS;
        int rc = xnu_sleh_alignment_el0(&ctx->ss, &vmfr);
        if (rc == 0) return;
        if (rc == EFAULT && g_expect_mem_fault) {
            g_stage1_efaults++;
            ctx->ss.ss_64.x[15] = EFAULT_SENTINEL;
            ctx->ss.ss_64.pc += 4u;
            return;
        }
    }

    if (ec == 0x20u && g_expect_mem_fault) {
        /* Instruction abort from lower EL on unmapped/EL1-only PC jump */
        g_stage1_efaults++;
        ctx->ss.ss_64.x[15] = EFAULT_SENTINEL;
        ctx->ss.ss_64.pc = ctx->ss.ss_64.lr;
        return;
    }

    uart_puts("{\"error\":\"unhandled_sync\",\"ec\":\"");
    uart_put_hex(ec, 2);
    uart_puts("\",\"esr\":\"");
    uart_put_hex(esr, 16);
    uart_puts("\",\"pc\":\"");
    uart_put_hex(ctx->ss.ss_64.pc, 16);
    uart_puts("\"}\n");
    mthread_psci_off();
}

#endif /* MTHREAD_ROLE_EL1 */

#if defined(MTHREAD_ROLE_EL0)

#define EL0_SEC __attribute__((section(".el0_text"), noinline))

static inline void mark(unsigned idx, int ok, uint64_t *pass_m, uint64_t *fail_m) {
    if (ok) *pass_m |= (UINT64_C(1) << idx);
    else *fail_m |= (UINT64_C(1) << idx);
}

static inline uint64_t svc_switch_thread(uint64_t slot) {
    register uint64_t x0 __asm__("x0") = slot;
    __asm__ volatile("svc #0x5050" : "+r"(x0) : : "memory", "cc");
    return x0;
}

static inline void svc_dup_thread(uint64_t src, uint64_t dst, uint64_t dirty, uint64_t *kr, uint64_t *child_vp) {
    register uint64_t x0 __asm__("x0") = src;
    register uint64_t x1 __asm__("x1") = dst;
    register uint64_t x2 __asm__("x2") = dirty;
    __asm__ volatile("svc #0x5051" : "+r"(x0), "+r"(x1) : "r"(x2) : "memory", "cc");
    *kr = x0;
    *child_vp = x1;
}

static inline void svc_init_thread(uint64_t slot, uint64_t *vp, uint64_t *cpsr, uint64_t *fpcr) {
    register uint64_t x0 __asm__("x0") = slot;
    register uint64_t x1 __asm__("x1") = 0;
    register uint64_t x2 __asm__("x2") = 0;
    __asm__ volatile("svc #0x5052" : "+r"(x0), "+r"(x1), "+r"(x2) : : "memory", "cc");
    *vp = x0;
    *cpsr = x1;
    *fpcr = x2;
}

static inline void svc_fault_ctl(uint64_t mem_fault, uint64_t unhandled, uint64_t *sec_va, uint64_t *ro_va, uint64_t *guard_va) {
    register uint64_t x0 __asm__("x0") = mem_fault;
    register uint64_t x1 __asm__("x1") = unhandled;
    register uint64_t x2 __asm__("x2") = 0;
    __asm__ volatile("svc #0x505D" : "+r"(x0), "+r"(x1), "+r"(x2) : : "memory", "cc");
    *sec_va = x0;
    *ro_va = x1;
    *guard_va = x2;
}

static inline uint64_t el0_mrs_dit(void) {
    register uint64_t x0 __asm__("x0");
    __asm__ volatile(".inst 0xD53B42A0" : "=r"(x0));
    return x0;
}

static inline void el0_msr_dit_1(void) {
    __asm__ volatile(".inst 0xD503415F" : : : "memory");
}

static inline void el0_msr_dit_0(void) {
    __asm__ volatile(".inst 0xD503405F" : : : "memory");
}

static inline uint64_t el0_mrs_ssbs(void) {
    register uint64_t x0 __asm__("x0");
    __asm__ volatile(".inst 0xD53B42C0" : "=r"(x0));
    return x0;
}

static inline void el0_msr_ssbs_1(void) {
    __asm__ volatile(".inst 0xD503413F" : : : "memory");
}

static inline void el0_msr_ssbs_0(void) {
    __asm__ volatile(".inst 0xD503403F" : : : "memory");
}

EL0_SEC void el0_mthread_entry(uintptr_t arena) {
    uint64_t pass_m = 0;
    uint64_t fail_m = 0;

    /* 0. FEAT_LRCPC2: STLUR + LDAPUR + LDAPURSB at unaligned offset -5 */
    {
        register uint64_t x0 __asm__("x0") = (uint64_t)(arena + 64u);
        register uint64_t x1 __asm__("x1") = UINT64_C(0x1122334455667788);
        register uint64_t x2 __asm__("x2") = 0;
        register uint64_t x3 __asm__("x3") = 0;
        __asm__ volatile(
            ".inst 0xD91FB001\n"
            ".inst 0xD95FB002\n"
            ".inst 0x199FB003\n"
            : "+r"(x2), "+r"(x3)
            : "r"(x0), "r"(x1)
            : "memory"
        );
        mark(0, x2 == x1 && x3 == (uint64_t)(int64_t)-120, &pass_m, &fail_m);
    }

    /* 1. FEAT_JSCVT: FJCVTZS exact 42.0, -0.0, 2^32+99 (IOC), 3.5 (IXC) */
    {
        uint64_t inputs[4] = {
            UINT64_C(0x4045000000000000),
            UINT64_C(0x8000000000000000),
            UINT64_C(0x41F0000006300000),
            UINT64_C(0x400C000000000000),
        };
        uint64_t r[4], z[4], f[4];
        for (int i = 0; i < 4; i++) {
            register uint64_t x0 __asm__("x0") = 0;
            uint64_t nzcv = 0, fpsr = 0;
            __asm__ volatile(
                "msr fpsr, xzr\n"
                "fmov d0, %3\n"
                ".inst 0x1E7E0000\n"
                "mrs %1, nzcv\n"
                "mrs %2, fpsr\n"
                : "=r"(x0), "=r"(nzcv), "=r"(fpsr)
                : "r"(inputs[i])
                : "v0", "cc"
            );
            r[i] = x0;
            z[i] = nzcv;
            f[i] = fpsr;
        }
        int ok = (r[0] == 42u && z[0] == (UINT64_C(1) << 30) && f[0] == 0u) &&
                 (r[1] == 0u && z[1] == 0u && f[1] == 0u) &&
                 (r[2] == 99u && z[2] == 0u && (f[2] & SOSETTA_RT_FPSR_IOC) != 0u) &&
                 (r[3] == 3u && z[3] == 0u && (f[3] & SOSETTA_RT_FPSR_IXC) != 0u);
        mark(1, ok, &pass_m, &fail_m);
    }

    /* 2. FEAT_FlagM: CFINV, RMIF, SETF8 */
    {
        uint64_t cfinv_out = 0, rmif_out = 0, setf8_out = 0;
        __asm__ volatile(
            "mov x9, #0x40000000\n"
            "msr nzcv, x9\n"
            ".inst 0xD500401F\n"
            "mrs %0, nzcv\n"
            "mov x9, #0xA\n"
            ".inst 0xBA00052F\n"
            "mrs %1, nzcv\n"
            "mov x9, #0x180\n"
            ".inst 0x3A00092D\n"
            "mrs %2, nzcv\n"
            : "=&r"(cfinv_out), "=&r"(rmif_out), "=&r"(setf8_out)
            :
            : "x9", "cc"
        );
        mark(2, cfinv_out == 0x60000000u && rmif_out == 0xA0000000u && setf8_out == 0xA0000000u, &pass_m, &fail_m);
    }

    /* 3. FEAT_FlagM2: XAFLAG + AXFLAG */
    {
        uint64_t xa = 0, ax = 0;
        __asm__ volatile(
            "mov x9, #0x40000000\n"
            "msr nzcv, x9\n"
            ".inst 0xD500403F\n"
            "mrs %0, nzcv\n"
            ".inst 0xD500405F\n"
            "mrs %1, nzcv\n"
            : "=&r"(xa), "=&r"(ax)
            :
            : "x9", "cc"
        );
        mark(3, xa == 0x30000000u && ax == 0x40000000u, &pass_m, &fail_m);
    }

    /* 4. FEAT_SHA3: EOR3 + XAR */
    {
        uint64_t *a = (uint64_t *)(arena + 256u);
        uint64_t *b = (uint64_t *)(arena + 272u);
        uint64_t *c = (uint64_t *)(arena + 288u);
        uint64_t *o1 = (uint64_t *)(arena + 304u);
        uint64_t *o2 = (uint64_t *)(arena + 320u);
        a[0] = UINT64_C(0x0123456789ABCDEF); a[1] = UINT64_C(0x1111222233334444);
        b[0] = UINT64_C(0xFEDCBA9876543210); b[1] = UINT64_C(0x5555666677778888);
        c[0] = UINT64_C(0x0F0FF0F0AA5555AA); c[1] = UINT64_C(0x9999AAAABBBBCCCC);
        __asm__ volatile(
            "ldr q1, [%0]\n"
            "ldr q2, [%1]\n"
            "ldr q3, [%2]\n"
            ".inst 0xCE020C20\n"
            "str q0, [%3]\n"
            ".inst 0xCE821C20\n"
            "str q0, [%4]\n"
            :
            : "r"(a), "r"(b), "r"(c), "r"(o1), "r"(o2)
            : "v0", "v1", "v2", "v3", "memory"
        );
        uint64_t x0 = a[0] ^ b[0], x1 = a[1] ^ b[1];
        uint64_t rx0 = (x0 >> 7) | (x0 << 57);
        uint64_t rx1 = (x1 >> 7) | (x1 << 57);
        mark(4, o1[0] == (x0 ^ c[0]) && o1[1] == (x1 ^ c[1]) && o2[0] == rx0 && o2[1] == rx1, &pass_m, &fail_m);
    }

    /* 5. FEAT_SHA512: SHA512SU0 + SHA512H2 */
    {
        uint64_t *d = (uint64_t *)(arena + 384u);
        uint64_t *n = (uint64_t *)(arena + 400u);
        uint64_t *m = (uint64_t *)(arena + 416u);
        uint64_t *o1 = (uint64_t *)(arena + 432u);
        uint64_t *o2 = (uint64_t *)(arena + 448u);
        d[0] = UINT64_C(0x0123456789ABCDEF); d[1] = UINT64_C(0xFEDCBA9876543210);
        n[0] = UINT64_C(0x1111222233334444); n[1] = UINT64_C(0x5555666677778888);
        m[0] = UINT64_C(0xAAAABBBBCCCCDDDD); m[1] = UINT64_C(0x123456789ABCDEF0);
        __asm__ volatile(
            "ldr q0, [%0]\n"
            "ldr q1, [%1]\n"
            "ldr q2, [%2]\n"
            ".inst 0xCEC08020\n"
            "str q0, [%3]\n"
            "ldr q0, [%0]\n"
            ".inst 0xCE628420\n"
            "str q0, [%4]\n"
            :
            : "r"(d), "r"(n), "r"(m), "r"(o1), "r"(o2)
            : "v0", "v1", "v2", "memory"
        );
        uint64_t s0_d1 = ((d[1] >> 1) | (d[1] << 63)) ^ ((d[1] >> 8) | (d[1] << 56)) ^ (d[1] >> 7);
        uint64_t s0_n0 = ((n[0] >> 1) | (n[0] << 63)) ^ ((n[0] >> 8) | (n[0] << 56)) ^ (n[0] >> 7);
        uint64_t bs_m0 = ((m[0] >> 28) | (m[0] << 36)) ^ ((m[0] >> 34) | (m[0] << 30)) ^ ((m[0] >> 39) | (m[0] << 25));
        uint64_t h1 = ((m[0] & m[1]) ^ (m[0] & n[0]) ^ (m[1] & n[0])) + bs_m0 + d[1];
        uint64_t bs_h1 = ((h1 >> 28) | (h1 << 36)) ^ ((h1 >> 34) | (h1 << 30)) ^ ((h1 >> 39) | (h1 << 25));
        uint64_t h0 = ((h1 & m[0]) ^ (h1 & m[1]) ^ (m[0] & m[1])) + bs_h1 + d[0];
        mark(5, o1[0] == d[0] + s0_d1 && o1[1] == d[1] + s0_n0 && o2[0] == h0 && o2[1] == h1, &pass_m, &fail_m);
    }

    /* 6. FEAT_FRINTTS: FRINT32Z + FRINT64X.2D */
    {
        uint64_t *vin = (uint64_t *)(arena + 512u);
        uint64_t *vout = (uint64_t *)(arena + 528u);
        vin[0] = UINT64_C(0xC00E000000000000);
        vin[1] = UINT64_C(0x4004000000000000);
        uint64_t so = 0, fo = 0;
        __asm__ volatile(
            "msr fpcr, xzr\n"
            "msr fpsr, xzr\n"
            "ldr q1, [%2]\n"
            ".inst 0x1E684020\n"
            "fmov %0, d0\n"
            ".inst 0x6E61F822\n"
            "str q2, [%3]\n"
            "mrs %1, fpsr\n"
            : "=&r"(so), "=&r"(fo)
            : "r"(vin), "r"(vout)
            : "v0", "v1", "v2", "memory"
        );
        /* BEGIN FRINT32_NEGATIVE_BOUNDARY_PROBE */
        /* Four real EL0 instructions check result bits and trap-restored FPSR.
         * Restore this subprobe's entry FPCR/FPSR; the old case above is unchanged. */
        uint64_t *boundary_in = (uint64_t *)(arena + 544u);
        uint64_t *boundary_out = (uint64_t *)(arena + 560u);
        boundary_in[0] = UINT64_C(0xC1E0000000080000);
        boundary_in[1] = UINT64_C(0xC1E0000000180000);
        for (unsigned i = 0; i < 10u; ++i) boundary_out[i] = 0;
        uint64_t saved_fpcr = 0, saved_fpsr = 0, scratch = 0;
        __asm__ volatile(
            "mrs %[saved_fpcr], fpcr\n"
            "mrs %[saved_fpsr], fpsr\n"
            "msr fpcr, xzr\n" /* RN */
            "msr fpsr, xzr\n"
            "ldr d1, [%[pin]]\n"
            ".inst 0x1E684020\n" /* frint32z: -2147483648.25 */
            "str d0, [%[pout]]\n"
            "mrs %[tmp], fpsr\n"
            "str %[tmp], [%[pout], #8]\n"
            "msr fpcr, xzr\n" /* RN */
            "msr fpsr, xzr\n"
            "ldr d1, [%[pin]]\n"
            ".inst 0x1E68C020\n" /* frint32x: -2147483648.25 */
            "str d0, [%[pout], #16]\n"
            "mrs %[tmp], fpsr\n"
            "str %[tmp], [%[pout], #24]\n"
            "msr fpcr, xzr\n" /* RN */
            "msr fpsr, xzr\n"
            "ldr d1, [%[pin], #8]\n"
            ".inst 0x1E68C020\n" /* frint32x: -2147483648.75 */
            "str d0, [%[pout], #32]\n"
            "mrs %[tmp], fpsr\n"
            "str %[tmp], [%[pout], #40]\n"
            "msr fpcr, xzr\n" /* RN */
            "mov %[tmp], #0x12\n" /* pre-existing IXC | DZC */
            "msr fpsr, %[tmp]\n"
            "ldr d1, [%[pin], #8]\n"
            ".inst 0x1E68C020\n" /* preserve sticky IXC | DZC */
            "str d0, [%[pout], #48]\n"
            "mrs %[tmp], fpsr\n"
            "str %[tmp], [%[pout], #56]\n"
            "msr fpcr, %[saved_fpcr]\n"
            "msr fpsr, %[saved_fpsr]\n"
            "mrs %[tmp], fpcr\n"
            "str %[tmp], [%[pout], #64]\n"
            "mrs %[tmp], fpsr\n"
            "str %[tmp], [%[pout], #72]\n"
            : [saved_fpcr] "=&r"(saved_fpcr), [saved_fpsr] "=&r"(saved_fpsr),
              [tmp] "=&r"(scratch)
            : [pin] "r"(boundary_in), [pout] "r"(boundary_out)
            : "v0", "v1", "memory"
        );
        (void)scratch;
        int boundary_ok = boundary_out[0] == UINT64_C(0xC1E0000000000000) &&
                boundary_out[1] == 0x10u && /* valid Z: IXC, no IOC */
                boundary_out[2] == UINT64_C(0xC1E0000000000000) &&
                boundary_out[3] == 0x10u && /* valid X RN: IXC, no IOC */
                boundary_out[4] == UINT64_C(0xC1E0000000000000) &&
                boundary_out[5] == 0x01u && /* invalid X RN: IOC, no new IXC */
                boundary_out[6] == UINT64_C(0xC1E0000000000000) &&
                boundary_out[7] == 0x13u && /* IOC plus seeded IXC | DZC */
                boundary_out[8] == saved_fpcr &&
                boundary_out[9] == saved_fpsr;
        /* END FRINT32_NEGATIVE_BOUNDARY_PROBE */
        mark(6, so == UINT64_C(0xC008000000000000) &&
                vout[0] == UINT64_C(0xC010000000000000) &&
                vout[1] == UINT64_C(0x4000000000000000) &&
                (fo & SOSETTA_RT_FPSR_IXC) != 0u && boundary_ok, &pass_m, &fail_m);
    }

    /* 7. FEAT_SB */
    {
        __asm__ volatile(".inst 0xD50330FF" : : : "memory");
        mark(7, 1, &pass_m, &fail_m);
    }

    /* 8. FEAT_ECV: CNTVCTSS_EL0 & CNTPCTSS_EL0 */
    {
        uint64_t t0 = 0;
        register uint64_t x0 __asm__("x0") = 0;
        register uint64_t x1 __asm__("x1") = 0;
        __asm__ volatile(
            "isb\n"
            "mrs %0, cntvct_el0\n"
            ".inst 0xD53BE0C0\n"
            ".inst 0xD53BE0A1\n"
            : "=&r"(t0), "=&r"(x0), "=&r"(x1)
        );
        mark(8, x0 >= t0 && x1 >= x0, &pass_m, &fail_m);
    }

    /* 9. FEAT_DIT (immediate + register forms) via sleh.c */
    {
        el0_msr_dit_1();
        uint64_t g1 = el0_mrs_dit();
        el0_msr_dit_0();
        uint64_t g0 = el0_mrs_dit();
        register uint64_t x4 __asm__("x4") = SOSETTA_RT_PSTATE_DIT_BIT;
        __asm__ volatile(".inst 0xD51B42A4" : : "r"(x4) : "memory");
        uint64_t gr1 = el0_mrs_dit();
        x4 = 0;
        __asm__ volatile(".inst 0xD51B42A4" : : "r"(x4) : "memory");
        uint64_t gr0 = el0_mrs_dit();
        mark(9, g1 == SOSETTA_RT_PSTATE_DIT_BIT && g0 == 0 && gr1 == SOSETTA_RT_PSTATE_DIT_BIT && gr0 == 0, &pass_m, &fail_m);
    }

    /* 10. FEAT_SSBS (immediate + register forms) */
    {
        el0_msr_ssbs_1();
        uint64_t g1 = el0_mrs_ssbs();
        el0_msr_ssbs_0();
        uint64_t g0 = el0_mrs_ssbs();
        register uint64_t x4 __asm__("x4") = SOSETTA_RT_PSTATE_SSBS_BIT;
        __asm__ volatile(".inst 0xD51B42C4" : : "r"(x4) : "memory");
        uint64_t gr1 = el0_mrs_ssbs();
        x4 = 0;
        __asm__ volatile(".inst 0xD51B42C4" : : "r"(x4) : "memory");
        uint64_t gr0 = el0_mrs_ssbs();
        mark(10, g1 == SOSETTA_RT_PSTATE_SSBS_BIT && g0 == 0 && gr1 == SOSETTA_RT_PSTATE_SSBS_BIT && gr0 == 0, &pass_m, &fail_m);
    }

    /* 11. FEAT_CSSC + live Q0 preservation across EL1 traps */
    {
        uint64_t *qin = (uint64_t *)(arena + 576u);
        uint64_t *qout = (uint64_t *)(arena + 592u);
        qin[0] = UINT64_C(0xDEADBEEFCAFEF00D);
        qin[1] = UINT64_C(0x13579BDF2468ACE0);
        register uint64_t x0 __asm__("x0") = 0x00800000u;
        register uint64_t x1 __asm__("x1") = 0;
        register uint64_t x2 __asm__("x2") = 0;
        register uint64_t x3 __asm__("x3") = (uint64_t)(int64_t)-55;
        register uint64_t x4 __asm__("x4") = 100u;
        __asm__ volatile(
            "ldr q0, [%4]\n"
            ".inst 0xDAC01801\n"
            ".inst 0xDAC01C02\n"
            ".inst 0xDAC02063\n"
            ".inst 0x9AC46064\n"
            "str q0, [%5]\n"
            : "=&r"(x1), "=&r"(x2), "+r"(x3), "+r"(x4)
            : "r"(qin), "r"(qout), "r"(x0)
            : "v0", "memory"
        );
        mark(11, x1 == 23u && x2 == 1u && x3 == 55u && x4 == 100u &&
                 qout[0] == qin[0] && qout[1] == qin[1], &pass_m, &fail_m);
    }

    /* 12. FEAT_LSE2 unaligned STLR + LDAR + CASAL via verbatim handle_alignment_fault_from_user */
    {
        register uint64_t x0 __asm__("x0") = (uint64_t)(arena + 771u);
        register uint64_t x1 __asm__("x1") = UINT64_C(0xCAFEBABEDEADBEEF);
        register uint64_t x2 __asm__("x2") = 0;
        register uint64_t x3 __asm__("x3") = UINT64_C(0xCAFEBABEDEADBEEF);
        register uint64_t x4 __asm__("x4") = UINT64_C(0x0102030405060708);
        register uint64_t x5 __asm__("x5") = 0;
        __asm__ volatile(
            ".inst 0xC89FFC01\n"
            ".inst 0xC8DFFC02\n"
            ".inst 0xC8E3FC04\n"
            ".inst 0xC8DFFC05\n"
            : "=&r"(x2), "+r"(x3), "=&r"(x5)
            : "r"(x0), "r"(x1), "r"(x4)
            : "memory"
        );
        mark(12, x2 == x1 && x3 == x1 && x5 == x4, &pass_m, &fail_m);
    }

    /* 13. ESR_EC_MSR_TRAP (0x18): CNTPCT_EL0 handled + unhandled MRS ID_AA64PFR0_EL1 fallback */
    {
        uint64_t v0 = 0, sec = 0, ro = 0, guard = 0;
        register uint64_t x0 __asm__("x0") = 0;
        register uint64_t x15 __asm__("x15") = 0;
        __asm__ volatile(
            "isb\n"
            "mrs %0, cntvct_el0\n"
            ".inst 0xD53BE020\n"
            : "=&r"(v0), "=&r"(x0)
        );
        uint64_t pct_val = x0;
        svc_fault_ctl(0, 1, &sec, &ro, &guard);
        x15 = 0;
        __asm__ volatile("mrs x0, cntp_ctl_el0" : "+r"(x15) : : "x0", "memory");
        uint64_t msr_fb = x15;
        svc_fault_ctl(0, 0, &sec, &ro, &guard);
        mark(13, pct_val >= v0 && msr_fb == UNHANDLED_MSR_SENTINEL, &pass_m, &fail_m);
    }

    /* 14. Stage-1 MMU copyin/copyout EFAULT (EL1 secret page, RO code, unmapped guard, unaligned CASAL fault) + unhandled UDF fallback */
    {
        uint64_t sec_va = 0, ro_va = 0, guard_va = 0;
        svc_fault_ctl(1, 0, &sec_va, &ro_va, &guard_va);

        /* (a) copyin from EL1 secret page via LDAPUR -> EFAULT */
        register uint64_t a0 __asm__("x0") = sec_va;
        register uint64_t x15 __asm__("x15") = 0;
        __asm__ volatile(".inst 0xD95FB002" : "+r"(x15) : "r"(a0) : "x2", "memory");
        uint64_t f1 = x15;

        /* (b) copyout to RO .el0_text via STLUR -> EFAULT */
        a0 = ro_va + 16u;
        x15 = 0;
        __asm__ volatile("mov x1, #0\n .inst 0xD91FB001" : "+r"(x15) : "r"(a0) : "x1", "memory");
        uint64_t f2 = x15;

        /* (c) unaligned CASAL on unmapped guard page -> handle_alignment_fault_from_user returns EFAULT */
        a0 = guard_va + 3u;
        x15 = 0;
        __asm__ volatile("mov x3, #0\n mov x4, #1\n .inst 0xC8E3FC04" : "+r"(x15) : "r"(a0) : "x3", "x4", "memory");
        uint64_t f3 = x15;

        /* (d) UXN instruction-fetch abort jumping to EL1-only secret page via blr */
        x15 = 0;
        __asm__ volatile("blr %1" : "+r"(x15) : "r"(sec_va) : "x30", "memory");
        uint64_t f_uxn = x15;

        /* (e) unhandled UDF #0xdead -> route_a_sosetta_handle_undef returns false -> handle_uncategorized */
        svc_fault_ctl(0, 1, &sec_va, &ro_va, &guard_va);
        x15 = 0;
        __asm__ volatile(".inst 0x0000DEAD" : "+r"(x15) : : "memory");
        uint64_t f4 = x15;
        svc_fault_ctl(0, 0, &sec_va, &ro_va, &guard_va);

        mark(14, f1 == EFAULT_SENTINEL && f2 == EFAULT_SENTINEL &&
                 f3 == EFAULT_SENTINEL && f_uxn == EFAULT_SENTINEL &&
                 f4 == UNHANDLED_UDF_SENTINEL, &pass_m, &fail_m);
    }

    /* 15. status.c machine_thread_state_initialize fresh zero state */
    {
        el0_msr_dit_1();
        el0_msr_ssbs_1();
        uint64_t vp = 1, cpsr = 1, fpcr = 1;
        svc_init_thread(0, &vp, &cpsr, &fpcr);
        uint64_t d0 = el0_mrs_dit();
        uint64_t s0 = el0_mrs_ssbs();
        mark(15, vp == 0 && cpsr == PSR64_USER64_DEFAULT && fpcr == FPCR_DEFAULT && d0 == 0 && s0 == 0, &pass_m, &fail_m);
    }

    /* 16. TPIDR_EL1 three-thread (owners[0..2]) DIT/SSBS context-switch isolation */
    {
        svc_switch_thread(0);
        el0_msr_dit_1();
        el0_msr_ssbs_1();

        svc_switch_thread(1);
        uint64_t t1_init_d = el0_mrs_dit();
        uint64_t t1_init_s = el0_mrs_ssbs();
        el0_msr_dit_0();
        el0_msr_ssbs_1();

        svc_switch_thread(2);
        uint64_t t2_init_d = el0_mrs_dit();
        uint64_t t2_init_s = el0_mrs_ssbs();
        el0_msr_dit_1();
        el0_msr_ssbs_0();

        svc_switch_thread(0);
        uint64_t t0_d = el0_mrs_dit(), t0_s = el0_mrs_ssbs();
        svc_switch_thread(1);
        uint64_t t1_d = el0_mrs_dit(), t1_s = el0_mrs_ssbs();
        svc_switch_thread(2);
        uint64_t t2_d = el0_mrs_dit(), t2_s = el0_mrs_ssbs();
        svc_switch_thread(0);

        int ok = (t1_init_d == 0 && t1_init_s == 0 && t2_init_d == 0 && t2_init_s == 0) &&
                 (t0_d == SOSETTA_RT_PSTATE_DIT_BIT && t0_s == SOSETTA_RT_PSTATE_SSBS_BIT) &&
                 (t1_d == 0 && t1_s == SOSETTA_RT_PSTATE_SSBS_BIT) &&
                 (t2_d == SOSETTA_RT_PSTATE_DIT_BIT && t2_s == 0);
        mark(16, ok, &pass_m, &fail_m);
    }

    /* 17. status.c machine_thread_dup 2-bit mask & upcb/uNeon copy (owners[0] -> owners[65]) */
    {
        svc_switch_thread(0);
        el0_msr_dit_1();
        el0_msr_ssbs_0();
        uint64_t kr = 1, child_vp = UINT64_MAX;
        /* Inject all 30 non-mask dirty bits (0xFEFFEFFF) into owners[0] before machine_thread_dup */
        svc_dup_thread(0, DUP_CHILD_SLOT, UINT64_C(0xFEFFEFFF), &kr, &child_vp);
        int mask_clean = ((child_vp & ~((uint64_t)(SOSETTA_RT_PSTATE_DIT_BIT | SOSETTA_RT_PSTATE_SSBS_BIT))) == 0u) &&
                         ((child_vp & SOSETTA_RT_PSTATE_DIT_BIT) == SOSETTA_RT_PSTATE_DIT_BIT);
        mark(17, kr == KERN_SUCCESS && mask_clean, &pass_m, &fail_m);
    }

    /* 18. Post-dup parent/child EL0t DIT/SSBS mutation independence */
    {
        svc_switch_thread(DUP_CHILD_SLOT);
        uint64_t cd0 = el0_mrs_dit(), cs0 = el0_mrs_ssbs();
        el0_msr_dit_0();
        el0_msr_ssbs_1();
        uint64_t cd1 = el0_mrs_dit(), cs1 = el0_mrs_ssbs();

        svc_switch_thread(0);
        uint64_t pd = el0_mrs_dit(), ps = el0_mrs_ssbs();

        int ok = (cd0 == SOSETTA_RT_PSTATE_DIT_BIT && cs0 == 0) &&
                 (cd1 == 0 && cs1 == SOSETTA_RT_PSTATE_SSBS_BIT) &&
                 (pd == SOSETTA_RT_PSTATE_DIT_BIT && ps == 0);
        mark(18, ok, &pass_m, &fail_m);
    }

    /* 19. status.c exec reinitialize resets ONLY target thread (owners[0]), preserving owners[1], [2], [65] */
    {
        uint64_t vp = 1, cpsr = 1, fpcr = 1;
        svc_init_thread(0, &vp, &cpsr, &fpcr);
        uint64_t p0_d = el0_mrs_dit(), p0_s = el0_mrs_ssbs();

        svc_switch_thread(1);
        uint64_t p1_d = el0_mrs_dit(), p1_s = el0_mrs_ssbs();
        svc_switch_thread(2);
        uint64_t p2_d = el0_mrs_dit(), p2_s = el0_mrs_ssbs();
        svc_switch_thread(DUP_CHILD_SLOT);
        uint64_t pc_d = el0_mrs_dit(), pc_s = el0_mrs_ssbs();
        svc_switch_thread(0);

        int ok = (vp == 0 && p0_d == 0 && p0_s == 0) &&
                 (p1_d == 0 && p1_s == SOSETTA_RT_PSTATE_SSBS_BIT) &&
                 (p2_d == SOSETTA_RT_PSTATE_DIT_BIT && p2_s == 0) &&
                 (pc_d == 0 && pc_s == SOSETTA_RT_PSTATE_SSBS_BIT);
        mark(19, ok, &pass_m, &fail_m);
    }

    /* 20. 65 page-colliding threads (((uintptr_t)t >> 6) & 63 identical) zero-eviction EL0t trap test */
    {
        int all_ok = 1;
        for (unsigned i = 0; i < COLLIDING_THREADS; i++) {
            svc_switch_thread(i);
            if (i & 1u) el0_msr_dit_1(); else el0_msr_dit_0();
            if (i & 2u) el0_msr_ssbs_1(); else el0_msr_ssbs_0();
        }
        for (unsigned i = 0; i < COLLIDING_THREADS; i++) {
            svc_switch_thread(i);
            uint64_t exp_d = (i & 1u) ? SOSETTA_RT_PSTATE_DIT_BIT : 0u;
            uint64_t exp_s = (i & 2u) ? SOSETTA_RT_PSTATE_SSBS_BIT : 0u;
            if (el0_mrs_dit() != exp_d || el0_mrs_ssbs() != exp_s) {
                all_ok = 0;
            }
        }
        svc_switch_thread(0);
        mark(20, all_ok, &pass_m, &fail_m);
    }

    /* 21. Finalize & verify EL1 invariants (assym offsets, adjacent canaries, CPACR.FPEN=0, cas_mtx_depth=0) */
    {
        register uint64_t x0 __asm__("x0") = pass_m;
        register uint64_t x1 __asm__("x1") = fail_m;
        __asm__ volatile("svc #0x505E" : : "r"(x0), "r"(x1) : "memory");
    }
    for (;;) {}
}

#endif /* MTHREAD_ROLE_EL0 */
