/*
 * Ordinary AArch64 Linux/Android EL0 probe. All key material is public test data.
 * The production QARMA helper and saved-state handler run as normal C at EL0.
 * This does not install or exercise XNU's exception entry/return path.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "pacga_qarma5.h"
#include "route_a_pacga_abi.h"

typedef struct {
    uint64_t x[29], fp, lr, sp, pc;
    uint32_t cpsr, reserved;
    uint64_t far, esr;
} arm_saved_state64_t;
typedef struct { arm_saved_state64_t state; } arm_saved_state_t;
_Static_assert(sizeof(arm_saved_state64_t) == 288, "saved state size");
_Static_assert(offsetof(arm_saved_state64_t, cpsr) == 264, "CPSR layout");
static arm_saved_state64_t *saved_state64(arm_saved_state_t *s) { return &s->state; }
static struct route_a_pacga_key route_a_pacga_boot_key = {
    UINT64_C(0xec2802d4e0a488e9), UINT64_C(0x84be85ce9804e94b)
};
static uint32_t route_a_pacga_ready = 1; /* Public fixture key, not production bootstrap. */

static long raw_syscall3(long number, long a, long b, long c) {
    register long x8 __asm__("x8") = number;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
}
static size_t length(const char *s) {
    size_t n = 0; while (s[n]) ++n; return n;
}
static void out(const char *s) {
    size_t left = length(s);
    while (left) {
        long n = raw_syscall3(64, 1, (long)s, (long)left);
        if (n <= 0) { raw_syscall3(94, 120, 0, 0); for (;;) {} }
        s += n; left -= (size_t)n;
    }
}
static void hex(uint64_t value) {
    char text[19] = "0x0000000000000000";
    for (unsigned i = 0; i < 16; ++i)
        text[17 - i] = "0123456789abcdef"[(value >> (4 * i)) & 15];
    out(text);
}
static void decimal(uint64_t value) {
    char text[24]; unsigned i = 23; text[i] = 0;
    do { text[--i] = (char)('0' + value % 10); value /= 10; } while (value);
    out(text + i);
}
static _Noreturn void panic(const char *message, ...) {
    (void)message;
    out("{\"status\":\"fail\",\"reason\":\"production_handler_panicked\"}\n");
    raw_syscall3(94, 121, 0, 0);
    for (;;) {}
}
void *memcpy(void *destination, const void *source, size_t n) {
    unsigned char *d = destination; const unsigned char *s = source;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return destination;
}
void *memset(void *destination, int v, size_t n) {
    unsigned char *d = destination;
    for (size_t i = 0; i < n; ++i) d[i] = (unsigned char)v;
    return destination;
}
static int different(const void *a, const void *b, size_t n) {
    const unsigned char *x = a, *y = b;
    for (size_t i = 0; i < n; ++i) if (x[i] != y[i]) return 1;
    return 0;
}
#include "handler.inc"

static uint64_t register_value(const arm_saved_state64_t *s, unsigned reg) {
    uint64_t value;
    memcpy(&value, (const unsigned char *)s + reg * 8, 8);
    return value;
}
static void set_register(arm_saved_state64_t *s, unsigned reg, uint64_t value) {
    memcpy((unsigned char *)s + reg * 8, &value, 8);
}
static int handler_matrix(unsigned *cases) {
    arm_saved_state_t initial;
    memset(&initial, 0xa5, sizeof(initial));
    for (unsigned r = 0; r < 32; ++r)
        set_register(&initial.state, r, UINT64_C(0xfedcba9876543210) ^
                     ((uint64_t)r * UINT64_C(0x0102040810204081)));
    initial.state.sp = UINT64_C(0x123456789abcdef3);
    initial.state.pc = UINT64_C(0x1020304050607084);
    initial.state.cpsr = UINT32_C(0xa0000000);
    initial.state.reserved = 0;
    for (unsigned n = 0; n < 32; ++n) {
        for (unsigned m = 0; m < 32; ++m) {
            uint64_t value = n == 31 ? 0 : register_value(&initial.state, n);
            uint64_t signature = route_a_pacga_signature(
                value, register_value(&initial.state, m), &route_a_pacga_boot_key);
            for (unsigned d = 0; d < 32; ++d) {
                arm_saved_state_t observed = initial, expected = initial;
                if (d != 31) set_register(&expected.state, d, signature);
                expected.state.reserved = ROUTE_A_PACGA_RETURN_TAG;
                uint64_t esr = UINT64_C(0x56008000) | d | ((uint64_t)n << 5) | ((uint64_t)m << 10);
                if (!route_a_pacga_svc(&observed, esr) ||
                    different(&observed, &expected, sizeof(expected))) return 1;
                ++*cases;
            }
        }
    }
    return 0;
}
struct syscall_record { uint64_t completed, mismatches, last_return, observed_x18; };
extern void probe_x18_syscalls(uint64_t, unsigned, unsigned, struct syscall_record *);

static int reject_contexts(unsigned *cases) {
    const uint64_t esrs[] = {0, UINT64_C(0x56000000), UINT64_C(0x56007fff),
                            UINT64_C(0x56018000), UINT64_C(0x44008000)};
    for (unsigned i = 0; i < sizeof(esrs) / sizeof(esrs[0]); ++i) {
        arm_saved_state_t s = {0}, before = s;
        if (route_a_pacga_svc(&s, esrs[i]) || different(&s, &before, sizeof(s))) return 1;
        ++*cases;
    }
    const unsigned modes[] = {1, 4, 5, 0x10, 0x1f};
    for (unsigned i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i) {
        arm_saved_state_t s = {0}; s.state.cpsr = modes[i]; arm_saved_state_t before = s;
        if (route_a_pacga_svc(&s, UINT64_C(0x56008000)) ||
            different(&s, &before, sizeof(s))) return 1;
        ++*cases;
    }
    return 0;
}

int probe_main(const uint64_t *stack) {
    uint64_t hwcap = 0, hwcap2 = 0, pagesz = 0;
    unsigned bounded = 0;
    uint64_t argc = *stack++;
    if (argc > 4096) return 122;
    stack += argc + 1;
    while (*stack && bounded++ < 4096) ++stack;
    if (bounded >= 4096) return 123;
    ++stack;
    for (unsigned i = 0; i < 128 && stack[0]; ++i, stack += 2) {
        if (stack[0] == 16) hwcap = stack[1];
        if (stack[0] == 26) hwcap2 = stack[1];
        if (stack[0] == 6) pagesz = stack[1];
    }
    uint64_t full = route_a_qarma5(UINT64_C(0xfb623599da6e8127),
                                  UINT64_C(0x477d469dec0b8762), &route_a_pacga_boot_key);
    unsigned handler_cases = 0, rejected_cases = 0;
    int failure = full != UINT64_C(0xc003b93999b33765);
    if (!failure) failure = handler_matrix(&handler_cases);
    if (!failure) failure = reject_contexts(&rejected_cases);
    const uint64_t sentinels[] = {0, UINT64_MAX, UINT64_C(0xaaaaaaaa55555555),
        UINT64_C(0x55555555aaaaaaaa), UINT64_C(0x9123456789abcdef),
        UINT64_C(0xfedcba9876543210), UINT64_C(1) << 63, 1};
    uint64_t syscall_cases = 0, mismatches = 0;
    for (unsigned s = 0; s < sizeof(sentinels) / sizeof(sentinels[0]); ++s) {
        for (unsigned kind = 0; kind < 2; ++kind) {
            struct syscall_record result = {0};
            probe_x18_syscalls(sentinels[s], kind ? 124 : 172, 32, &result);
            syscall_cases += result.completed;
            mismatches += result.mismatches;
            if ((kind && result.last_return != 0) ||
                (!kind && (int64_t)result.last_return <= 0)) failure = 1;
        }
    }
    failure |= mismatches != 0 || handler_cases != 32768 || rejected_cases != 10 ||
               syscall_cases != 512;
    out("{\"schema\":\"route-a-android-el0-probe-v1\",\"status\":\"");
    out(failure ? "fail" : "pass");
    out("\",\"paper_qarma5\":\""); hex(full);
    out("\",\"production_saved_state_cases\":"); decimal(handler_cases);
    out(",\"rejected_contexts\":"); decimal(rejected_cases);
    out(",\"linux_x18_syscalls\":"); decimal(syscall_cases);
    out(",\"x18_mismatches\":"); decimal(mismatches);
    out(",\"hwcap\":\""); hex(hwcap);
    out("\",\"hwcap2\":\""); hex(hwcap2);
    out("\",\"page_size\":"); decimal(pagesz);
    out(",\"hwcap_pacg\":"); out(hwcap & (UINT64_C(1) << 31) ? "true" : "false");
    out(",\"root_required\":false,\"xnu_exception_path\":false,"
        "\"native_pacga_executed\":false,\"production_random_bootstrap\":false}\n");
    return failure ? 1 : 0;
}
