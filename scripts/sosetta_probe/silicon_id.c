// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Freestanding AArch64 Linux CPUID and auxiliary-vector probe for physical
// Sosetta targets. Reads AT_HWCAP, AT_HWCAP2, AT_PAGESZ and the EL0-visible
// identification registers (trapping SIGILL cleanly if any register is
// unavailable on the running kernel), then prints deterministic key=value lines.

typedef unsigned char u8;
typedef unsigned long u64;
typedef long i64;

struct sigcontext {
    u64 fault_address, regs[31], sp, pc, pstate;
    u8 reserved[4096] __attribute__((aligned(16)));
};
struct ucontext {
    u64 flags; void *link;
    struct { void *sp; int flags; u64 size; } stack;
    u64 sigmask; u8 unused[1024 / 8 - 8];
    struct sigcontext mcontext;
};
struct siginfo { int signo, error, code, pad; u64 address; };
struct sigaction { void (*handler)(int, struct siginfo *, void *); u64 flags; void *restorer; u64 mask; };

static volatile int trapped_signal;
static u8 altstack[65536] __attribute__((aligned(16)));

static i64 syscall6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c, x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static void quit(int status) { for (;;) syscall6(93, status, 0, 0, 0, 0, 0); }

static void write_str(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    const char *at = s;
    while (n) {
        i64 done = syscall6(64, 1, (i64)at, (i64)n, 0, 0, 0);
        if (done <= 0) quit(5);
        at += done;
        n -= (u64)done;
    }
}

static void write_hex(u64 value) {
    char buf[19];
    static const char hex[] = "0123456789abcdef";
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; i++) buf[17 - i] = hex[(value >> (i * 4)) & 15];
    buf[18] = '\0';
    write_str(buf);
}

static void handler(int signo, struct siginfo *info, void *raw) {
    (void)info;
    struct sigcontext *ctx = &((struct ucontext *)raw)->mcontext;
    trapped_signal = signo;
    ctx->pc += 4;
}

#define PROBE_SYSREG(name, encoding) do { \
    u64 value = 0; \
    trapped_signal = 0; \
    __asm__ volatile("mrs %0, " encoding : "=r"(value) : : "memory"); \
    write_str(name "="); \
    if (trapped_signal) { \
        write_str("TRAPPED:"); \
        write_hex((u64)trapped_signal); \
        write_str("\n"); \
    } else { \
        write_hex(value); \
        write_str("\n"); \
    } \
} while (0)

__attribute__((used)) void run_probe(u64 *sp) {
    u64 argc = sp[0];
    u64 *envp = sp + 1 + argc + 1;
    while (*envp) envp++;
    u64 *auxv = envp + 1;
    u64 hwcap = 0, hwcap2 = 0, pagesz = 0;
    for (; auxv[0]; auxv += 2) {
        if (auxv[0] == 16) hwcap = auxv[1];
        else if (auxv[0] == 26) hwcap2 = auxv[1];
        else if (auxv[0] == 6) pagesz = auxv[1];
    }

    struct { void *sp; int flags; u64 size; } stack = { altstack, 0, sizeof altstack };
    if (syscall6(132, (i64)&stack, 0, 0, 0, 0, 0)) quit(8);
    struct sigaction action = { handler, 0x08000004UL, 0, 0 };
    static const int signals[] = { 4, 5, 7, 11 };
    for (u64 i = 0; i < sizeof signals / sizeof *signals; i++) {
        if (syscall6(134, signals[i], (i64)&action, 0, 8, 0, 0)) quit(9);
    }

    write_str("AT_HWCAP="); write_hex(hwcap); write_str("\n");
    write_str("AT_HWCAP2="); write_hex(hwcap2); write_str("\n");
    write_str("AT_PAGESZ="); write_hex(pagesz); write_str("\n");

    PROBE_SYSREG("MIDR_EL1", "S3_0_C0_C0_0");
    PROBE_SYSREG("REVIDR_EL1", "S3_0_C0_C0_6");
    PROBE_SYSREG("CTR_EL0", "CTR_EL0");
    PROBE_SYSREG("DCZID_EL0", "DCZID_EL0");
    PROBE_SYSREG("ID_AA64PFR0_EL1", "S3_0_C0_C4_0");
    PROBE_SYSREG("ID_AA64PFR1_EL1", "S3_0_C0_C4_1");
    PROBE_SYSREG("ID_AA64DFR0_EL1", "S3_0_C0_C5_0");
    PROBE_SYSREG("ID_AA64ISAR0_EL1", "S3_0_C0_C6_0");
    PROBE_SYSREG("ID_AA64ISAR1_EL1", "S3_0_C0_C6_1");
    PROBE_SYSREG("ID_AA64ISAR2_EL1", "S3_0_C0_C6_2");
    PROBE_SYSREG("ID_AA64MMFR0_EL1", "S3_0_C0_C7_0");
    PROBE_SYSREG("ID_AA64MMFR1_EL1", "S3_0_C0_C7_1");
    PROBE_SYSREG("ID_AA64MMFR2_EL1", "S3_0_C0_C7_2");

    quit(0);
}

__attribute__((naked, noreturn)) void _start(void) {
    __asm__("mov x0, sp\n mov x29, xzr\n b run_probe\n");
}
