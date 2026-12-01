// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Sosetta differential-execution guest: a freestanding AArch64 Linux program.
//
// It reads test cases from standard input, runs each one from a completely
// specified register state, and writes the complete resulting state. A case
// is entered and left through a signal frame: the handler rewrites the saved
// context with the case's registers and returns, and the case ends when its
// code traps. The kernel (or QEMU's user-mode emulation of it) therefore loads
// and captures x0-x30, SP, NZCV, V0-V31, FPCR and FPSR without any register
// being reserved for the harness. The handler runs on an alternate stack, so
// nothing is written near the case's stack pointer.
//
// No libc is linked. Layouts follow Linux arch/arm64/include/uapi/asm/
// sigcontext.h and ucontext.h, and include/uapi/asm-generic/siginfo.h.

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

#define CODE_VA    0x10000000UL
#define CODE_BYTES 0x2000UL
#define ISLAND_OFF 0x1000UL
#define ARENA_VA   0x20000000UL
#define ARENA_BYTES 0x2000UL
#define MAGIC      0x45534f53u /* "SOSE" */
#define MAX_CASES  65536u
#define SITE_WORDS 4
#define ISLAND_WORDS 60

struct testcase {
    u64 x[31], sp, nzcv, seed, dead_low, dead_high;
    u32 fpcr, fpsr, site_words, island_words;
    u32 site[SITE_WORDS], island[ISLAND_WORDS];
    u8 v[32][16];
};

struct outcome {
    u64 x[31], sp, pc, nzcv, fault, arena;
    u32 fpcr, fpsr, signal, code;
    u8 v[32][16];
};

struct header { u32 magic, version, cases, record; };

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
struct fpsimd { u32 magic, size, fpsr, fpcr; u8 vregs[32][16]; };
struct siginfo { int signo, error, code, pad; u64 address; };
struct sigaction { void (*handler)(int, struct siginfo *, void *); u64 flags; void *restorer; u64 mask; };

static struct testcase *cases;
static struct outcome *outcomes;
static u32 total;
static i64 current = -1;
static struct sigcontext saved;
static u8 altstack[65536] __attribute__((aligned(16)));

static i64 syscall6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c, x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}
static void quit(int status) { for (;;) syscall6(93, status, 0, 0, 0, 0, 0); }
static void copy(void *to, const void *from, u64 size) {
    u8 *d = to; const u8 *s = from;
    while (size--) *d++ = *s++;
}
static void *map(u64 address, u64 size, int protection) {
    i64 flags = 0x22 | (address ? 0x100000 : 0);    /* PRIVATE|ANONYMOUS, FIXED_NOREPLACE */
    i64 got = syscall6(222, address, size, protection, flags, -1, 0);
    if (got < 0 && got > -4096) quit(3);
    if (address && (u64)got != address) quit(4);
    return (void *)got;
}
static void transfer(int fd, void *buffer, u64 size, i64 number) {
    u8 *at = buffer;
    while (size) {
        i64 done = syscall6(number, fd, (i64)at, size, 0, 0, 0);
        if (done <= 0) quit(5);
        at += done; size -= done;
    }
}

static void flush_code(void) {
    u64 ctr;
    __asm__("mrs %0, ctr_el0" : "=r"(ctr));
    u64 dline = 4UL << ((ctr >> 16) & 15), iline = 4UL << (ctr & 15);
    for (u64 at = CODE_VA & ~(dline - 1); at < CODE_VA + CODE_BYTES; at += dline)
        __asm__ volatile("dc cvau, %0" : : "r"(at) : "memory");
    __asm__ volatile("dsb ish" : : : "memory");
    for (u64 at = CODE_VA & ~(iline - 1); at < CODE_VA + CODE_BYTES; at += iline)
        __asm__ volatile("ic ivau, %0" : : "r"(at) : "memory");
    __asm__ volatile("dsb ish\nisb" : : : "memory");
}

static struct fpsimd *vector_state(struct sigcontext *context) {
    u8 *at = context->reserved, *end = at + sizeof context->reserved;
    while (at + 8 <= end) {
        u32 *head = (u32 *)at;
        if (head[0] == 0x46508001u) return (struct fpsimd *)at;
        if (!head[0] || head[1] < 8) break;
        at += head[1];
    }
    quit(6);
    return 0;
}

/* Arena contents are a pure function of the seed, so both runs start equal. */
static void fill_arena(u64 seed) {
    u64 *word = (u64 *)ARENA_VA;
    for (u64 i = 0; i < ARENA_BYTES / 8; i++) {
        seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
        word[i] = seed;
    }
}
/* FNV-1a over the arena, skipping the range a case declares dead. */
static u64 hash_arena(u64 low, u64 high) {
    u64 hash = 0xcbf29ce484222325UL;
    const u8 *byte = (const u8 *)ARENA_VA;
    for (u64 i = 0; i < ARENA_BYTES; i++) {
        u64 address = ARENA_VA + i;
        if (address >= low && address < high) continue;
        hash = (hash ^ byte[i]) * 0x100000001b3UL;
    }
    return hash;
}

static void handler(int number, struct siginfo *info, void *raw) {
    struct sigcontext *context = &((struct ucontext *)raw)->mcontext;
    struct fpsimd *vectors = vector_state(context);
    if (current < 0) {
        copy(&saved, context, sizeof saved);
    } else {
        struct outcome *out = &outcomes[current];
        const struct testcase *done = &cases[current];
        copy(out->x, context->regs, sizeof out->x);
        out->sp = context->sp; out->pc = context->pc;
        out->nzcv = context->pstate >> 28 & 15;
        out->fault = info->address; out->signal = number; out->code = info->code;
        out->fpcr = vectors->fpcr; out->fpsr = vectors->fpsr;
        copy(out->v, vectors->vregs, sizeof out->v);
        out->arena = hash_arena(done->dead_low, done->dead_high);
    }
    if (++current == total) {
        copy(context, &saved, sizeof saved);
        context->pc += 4;               /* step over the BRK that started the run */
        return;
    }
    const struct testcase *next = &cases[current];
    if (next->site_words > SITE_WORDS || next->island_words > ISLAND_WORDS) quit(7);
    u32 *code = (u32 *)CODE_VA;
    for (u64 i = 0; i < CODE_BYTES / 4; i++) code[i] = 0xd4200000u;    /* BRK #0 */
    copy(code, next->site, 4UL * next->site_words);
    copy((u8 *)CODE_VA + ISLAND_OFF, next->island, 4UL * next->island_words);
    flush_code();
    fill_arena(next->seed);
    copy(context->regs, next->x, sizeof context->regs);
    context->sp = next->sp; context->pc = CODE_VA;
    context->pstate = (context->pstate & ~0xf0000000UL) | (next->nzcv & 15) << 28;
    vectors->fpcr = next->fpcr; vectors->fpsr = next->fpsr;
    copy(vectors->vregs, next->v, sizeof vectors->vregs);
}

static void run(void) {
    struct header head;
    transfer(0, &head, sizeof head, 63);
    if (head.magic != MAGIC || head.version != 1 || head.record != sizeof(struct testcase) ||
        !head.cases || head.cases > MAX_CASES) quit(2);
    total = head.cases;
    cases = map(0, (u64)total * sizeof *cases, 3);
    outcomes = map(0, (u64)total * sizeof *outcomes, 3);
    transfer(0, cases, (u64)total * sizeof *cases, 63);
    map(CODE_VA, CODE_BYTES, 7);
    map(ARENA_VA, ARENA_BYTES, 3);
    struct { void *sp; int flags; u64 size; } stack = { altstack, 0, sizeof altstack };
    if (syscall6(132, (i64)&stack, 0, 0, 0, 0, 0)) quit(8);
    struct sigaction action = { handler, 0x08000004UL /* SA_ONSTACK|SA_SIGINFO */, 0, 0 };
    static const int signals[] = { 4, 5, 7, 8, 11 };   /* ILL TRAP BUS FPE SEGV */
    for (u64 i = 0; i < sizeof signals / sizeof *signals; i++)
        if (syscall6(134, signals[i], (i64)&action, 0, 8, 0, 0)) quit(9);
    __asm__ volatile("brk #1" : : : "memory", "cc");
    head.record = sizeof(struct outcome);
    transfer(1, &head, sizeof head, 64);
    transfer(1, outcomes, (u64)total * sizeof *outcomes, 64);
    quit(0);
}

__attribute__((naked, noreturn)) void _start(void) {
    __asm__("mov x29, #0\nmov x30, #0\nmov x9, sp\nand x9, x9, #-16\nmov sp, x9\nb run_entry");
}
__attribute__((noreturn, used)) void run_entry(void) { run(); quit(1); for (;;); }
