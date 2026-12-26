"""Production C contracts for the XNU 12377 Rust-FFI thread shadow.

No guest or Apple payload is used. Kernel types below are host-only fixtures;
these tests do not establish target structure layout or a complete XNU build.
Compiled sources, logs and patch trees are retained outside the repository.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import sosetta_cli
PATCH = ROOT / "patches/route-a-sosetta-rust-ffi-12377.patch"
LEGACY_PATCH = ROOT / "patches/route-a-sosetta-undef-12377.patch"
XNU_COMMIT = "ac9718fb1af618d5ce8678d0dc6e8a58f252216f"
# Exact public source bytes, not a prepared kernel or an Apple binary.
XNU_SOURCES = {
    "osfmk/arm/thread.h": (9314, "577387330636febfb4618a0b6ae38bef0c6506ed7ac0ebb1137235336b77799b"),
    "osfmk/arm64/status.c": (75225, "770eb6df762274e6379e93aed10045f2464f64836df104d405c47a97076484a0"),
    "osfmk/arm64/sleh.c": (105843, "4eeb208fb2510bfdc0338d1a1d7d2d702fe9eb65d332eea388720ef6574375d1"),
    "osfmk/arm64/locore.s": (84690, "e18b09d48981bdaec5dbdf43e47f223d953e5b65727e7ba199570b7a10cd6124"),
    "osfmk/arm64/exception_asm.h": (11010, "6175d244c81c112d05df65f0d4a1ee5f8f4a622ceb2f9e6fbcc5239e9e9a918e"),
}
_ARTIFACTS = None


def artifacts():
    global _ARTIFACTS
    if _ARTIFACTS is None:
        requested = os.environ.get("SOSETTA_THREAD_STATE_TEST_OUTPUT")
        if requested:
            _ARTIFACTS = Path(requested)
            if not _ARTIFACTS.is_absolute():
                raise AssertionError("SOSETTA_THREAD_STATE_TEST_OUTPUT must be absolute")
            _ARTIFACTS.mkdir(parents=True, exist_ok=False)
        else:
            _ARTIFACTS = Path(tempfile.mkdtemp(prefix="sosetta-thread-state-"))
        print("Sosetta thread-state artifacts retained:", _ARTIFACTS, flush=True)
    return _ARTIFACTS


def run(command, label, cwd=None, timeout=60):
    """Bounded owned subprocess; retain its exact command and both raw pipes."""
    record = artifacts() / label
    with record.with_suffix(".command.json").open("x") as stream:
        json.dump({"argv": [str(x) for x in command], "cwd": str(cwd) if cwd else None,
                   "timeout_seconds": timeout}, stream)
        stream.write("\n")
    process = subprocess.Popen(command, cwd=cwd, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               start_new_session=True)
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = process.communicate(timeout=5)
    for suffix, raw in ((".stdout", stdout), (".stderr", stderr)):
        with record.with_suffix(suffix).open("xb") as stream:
            stream.write(raw)
    with record.with_suffix(".result.json").open("x") as stream:
        json.dump({"returncode": process.returncode, "timed_out": timed_out,
                   "direct_child_reaped": process.returncode is not None}, stream)
        stream.write("\n")
    if timed_out:
        raise AssertionError(f"owned subprocess timed out: {record}")
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


def postimages(patch):
    """Retain the actual context/additions of each production diff, by path."""
    result = {}
    path = None
    in_hunk = False
    for line in patch.splitlines(keepends=True):
        if line.startswith("diff --git "):
            path = line.rstrip().split(" b/", 1)[1]
            if path in result:
                raise AssertionError("duplicate file diff: " + path)
            result[path] = []
            in_hunk = False
        elif line.startswith("@@ "):
            in_hunk = True
        elif in_hunk:
            if line[:1] in (" ", "+"):
                result[path].append(line[1:])
            elif line[:1] not in ("-", "\\"):
                raise AssertionError("unexpected diff hunk line")
    return {name: "".join(lines) for name, lines in result.items()}


def function(source, name):
    signature = re.compile(
        r"(?m)^(?:static )?(?:__mockable )?(?:void|uint32_t|kern_return_t)\n"
        + re.escape(name) + r"\(")
    matches = list(signature.finditer(source))
    if len(matches) != 1:
        raise AssertionError("production function extraction is ambiguous: " + name)
    start = matches[0].start()
    cursor = source.index("{", matches[0].end())
    depth = 1
    end = cursor + 1
    # The pinned functions have no braces in strings/comments. Reject drift
    # rather than normalizing or rewriting any extracted production bytes.
    while depth:
        if end >= len(source):
            raise AssertionError("unterminated production function: " + name)
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


def production():
    images = postimages(PATCH.read_text())
    expected = {"osfmk/arm/thread.h", "osfmk/arm64/status.c", "osfmk/arm64/sleh.c"}
    if set(images) != expected:
        raise AssertionError("unexpected Rust FFI patch file set")
    header = images["osfmk/arm/thread.h"]
    mask = re.findall(r"(?m)^#define ARM_THREAD_SOSETTA_PSTATE_MASK .+$", header)
    field = re.findall(r"(?m)^\tuint32_t[ \t]+sosetta_virt_pstate;$", header)
    if len(mask) != 1 or len(field) != 1 or "CONFIG_ROUTE_A_SOSETTA_RUST_FFI" in header:
        raise AssertionError("thread field/mask must be unique and unconditional")
    sleh = images["osfmk/arm64/sleh.c"]
    assertion = re.findall(
        r'_Static_assert\(ARM_THREAD_SOSETTA_PSTATE_MASK ==.*?;\n', sleh, re.S)
    if len(assertion) != 1:
        raise AssertionError("missing unique FFI/thread mask assertion")
    lifecycle = "\n\n".join(function(images["osfmk/arm64/status.c"], name) for name in
                            ("machine_thread_state_initialize", "machine_thread_dup"))
    glue = "\n\n".join(function(sleh, name) for name in
                       ("route_a_sosetta_get_vpstate", "route_a_sosetta_set_vpstate",
                        "route_a_sosetta_load_state", "route_a_sosetta_store_state",
                        "route_a_sosetta_load_int", "route_a_sosetta_store_int"))
    if "route_a_sosetta_vstate[" in sleh or "LCK_SPIN_DECLARE" in sleh:
        raise AssertionError("bounded global thread state must not return")
    return images, mask[0], field[0], assertion[0], lifecycle, glue


HOST_TYPES = r"""
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sosetta_rt_ffi.h"

#define __mockable
#define __unused __attribute__((unused))
#define HAVE_MACHINE_THREAD_MATRIX_STATE 0
#define ARM_NEON_SAVED_STATE64 17
#define FPCR_DEFAULT 0u
#define FPCR_DEFAULT_32 0u
#define PSR64_USER64_DEFAULT 0u
#define KERN_SUCCESS 0
#define FALSE 0
#define TRUE 1
#define bzero(p, n) memset((p), 0, (n))
#define bcopy(a, b, n) memmove((b), (a), (n))
typedef int kern_return_t;
typedef int boolean_t;
/* Host dependency stubs, not target XNU layout assertions. */
typedef struct {
    uint64_t x[29], fp, lr, sp, pc;
    uint32_t cpsr, reserved;
    uint64_t far, esr;
} arm_saved_state64_t;
struct arm_saved_state {
    union {
        arm_saved_state64_t ss_64;
        unsigned char uss[sizeof(arm_saved_state64_t)];
    };
};
typedef struct arm_saved_state arm_saved_state_t;
typedef struct {
    union { uint8_t q[32][16]; } v;
    uint32_t fpsr, fpcr;
} arm_neon_saved_state64_t;
typedef struct { uint32_t fpcr; } arm_neon_saved_state32_t;
typedef struct {
    struct { uint32_t flavor, count; } nsh;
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
struct machine_thread {
    arm_context_t *contextData;
    arm_saved_state_t *upcb;
    arm_neon_saved_state_t *uNeon;
    void *DebugData;
    uintptr_t cthread_self;
@FIELD@
};
struct thread {
    uint64_t before;
    struct machine_thread machine;
    uint64_t after;
};
typedef struct thread *thread_t;
_Static_assert(sizeof(((struct machine_thread *)0)->sosetta_virt_pstate) ==
    sizeof(((struct sosetta_rt_state *)0)->virt_pstate), "shadow is a 32-bit FFI value");

union owner_page { struct thread thread; unsigned char page[4096]; };
_Static_assert(sizeof(union owner_page) == 4096, "host collision fixture stride");
static _Alignas(4096) union owner_page owners[130];
#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #x); return 1; \
} } while (0)
"""


HOST_CASES = r"""
static int lifecycle_reset(void)
{
    thread_t t = &owners[0].thread;
    memset(t, 0xa5, sizeof(*t));
    t->before = UINT64_C(0x1122334455667788);
    t->after = UINT64_C(0x8877665544332211);
    t->machine.contextData = NULL;
    t->machine.sosetta_virt_pstate = UINT32_MAX;
    machine_thread_state_initialize(t);
    CHECK(t->machine.sosetta_virt_pstate == 0 && t->machine.DebugData == NULL);
    CHECK(t->before == UINT64_C(0x1122334455667788));
    CHECK(t->after == UINT64_C(0x8877665544332211));
    /* Same live object reset (exec) and same address reused for a new owner. */
    for (unsigned reuse = 0; reuse < 3; reuse++) {
        t->machine.sosetta_virt_pstate = ARM_THREAD_SOSETTA_PSTATE_MASK;
        machine_thread_state_initialize(t);
        CHECK(t->machine.sosetta_virt_pstate == 0);
    }
    arm_context_t context;
    memset(&context, 0x6b, sizeof(context));
    context.ns.nsh.flavor = ARM_NEON_SAVED_STATE64;
    context.ns.nsh.count = 77;
    t->machine.contextData = &context;
    t->machine.sosetta_virt_pstate = ARM_THREAD_SOSETTA_PSTATE_MASK;
    machine_thread_state_initialize(t);
    CHECK(t->machine.sosetta_virt_pstate == 0);
    CHECK(context.ss.ss_64.pc == 0 && context.ss.ss_64.x[0] == 0);
    CHECK(context.ns.ns_64.fpcr == FPCR_DEFAULT);
    CHECK(context.ns.nsh.flavor == ARM_NEON_SAVED_STATE64 && context.ns.nsh.count == 77);
    CHECK(context.ss.ss_64.cpsr == PSR64_USER64_DEFAULT);
    return 0;
}

static int lifecycle_dup(void)
{
    thread_t src = &owners[0].thread, dst = &owners[1].thread;
    arm_context_t source_context, target_context;
    memset(&source_context, 0x42, sizeof(source_context));
    memset(&target_context, 0x96, sizeof(target_context));
    src->machine.upcb = &source_context.ss;
    src->machine.uNeon = &source_context.ns;
    dst->machine.upcb = &target_context.ss;
    dst->machine.uNeon = &target_context.ns;
    src->machine.cthread_self = UINT64_C(0x11223344);
    src->machine.sosetta_virt_pstate = ARM_THREAD_SOSETTA_PSTATE_MASK | (1u << 17);
    for (unsigned corpse = 0; corpse < 2; corpse++) {
        dst->machine.sosetta_virt_pstate = 0;
        CHECK(machine_thread_dup(src, dst, corpse) == KERN_SUCCESS);
        CHECK(dst->machine.sosetta_virt_pstate == ARM_THREAD_SOSETTA_PSTATE_MASK);
        CHECK(src->machine.sosetta_virt_pstate == (ARM_THREAD_SOSETTA_PSTATE_MASK | (1u << 17)));
        CHECK(dst->machine.cthread_self == src->machine.cthread_self);
        CHECK(memcmp(dst->machine.upcb, src->machine.upcb, sizeof(source_context.ss)) == 0);
        CHECK(memcmp(dst->machine.uNeon, src->machine.uNeon, sizeof(source_context.ns)) == 0);
        dst->machine.sosetta_virt_pstate = SOSETTA_RT_PSTATE_SSBS_BIT;
        CHECK(src->machine.sosetta_virt_pstate == (ARM_THREAD_SOSETTA_PSTATE_MASK | (1u << 17)));
    }
    return 0;
}

#if CONFIG_ROUTE_A_SOSETTA_RUST_FFI
static int capacity(void)
{
    const uint32_t values[] = {SOSETTA_RT_PSTATE_DIT_BIT, SOSETTA_RT_PSTATE_SSBS_BIT,
                              ARM_THREAD_SOSETTA_PSTATE_MASK, 0};
    for (unsigned i = 0; i < 130; i++) {
        thread_t t = &owners[i].thread;
        CHECK((((uintptr_t)t >> 6) & 63) == (((uintptr_t)&owners[0].thread >> 6) & 63));
        t->machine.contextData = NULL;
        machine_thread_state_initialize(t);
        route_a_sosetta_set_vpstate(t, values[i % 4]);
    }
    for (unsigned i = 0; i < 130; i++) {
        CHECK(route_a_sosetta_get_vpstate(&owners[i].thread) == values[i % 4]);
    }
    for (unsigned i = 130; i-- > 0;) {
        route_a_sosetta_set_vpstate(&owners[i].thread, values[(i + 1) % 4]);
    }
    for (unsigned i = 0; i < 130; i++) {
        CHECK(route_a_sosetta_get_vpstate(&owners[i].thread) == values[(i + 1) % 4]);
    }
    return 0;
}

static int mask_and_independence(void)
{
    thread_t a = &owners[0].thread, b = &owners[1].thread;
    route_a_sosetta_set_vpstate(a, UINT32_MAX);
    CHECK(a->machine.sosetta_virt_pstate == ARM_THREAD_SOSETTA_PSTATE_MASK);
    b->machine.sosetta_virt_pstate = UINT32_MAX;
    CHECK(route_a_sosetta_get_vpstate(b) == ARM_THREAD_SOSETTA_PSTATE_MASK);
    for (unsigned i = 0; i < 8; i++) {
        route_a_sosetta_set_vpstate(a, (i & 1) ? SOSETTA_RT_PSTATE_DIT_BIT : 0);
        route_a_sosetta_set_vpstate(b, (i & 2) ? SOSETTA_RT_PSTATE_SSBS_BIT : 0);
        CHECK(route_a_sosetta_get_vpstate(a) == ((i & 1) ? SOSETTA_RT_PSTATE_DIT_BIT : 0));
        CHECK(route_a_sosetta_get_vpstate(b) == ((i & 2) ? SOSETTA_RT_PSTATE_SSBS_BIT : 0));
    }
    return 0;
}

static int unrelated_store(void)
{
    route_a_sosetta_set_vpstate(&owners[0].thread, ARM_THREAD_SOSETTA_PSTATE_MASK);
    for (unsigned i = 1; i < 130; i++) {
        struct sosetta_rt_int_state state = {0};
        arm_saved_state64_t saved = {0};
        state.pc = 4u * i;
        route_a_sosetta_store_int(&state, &saved, &owners[i].thread);
        CHECK(saved.pc == state.pc);
    }
    CHECK(route_a_sosetta_get_vpstate(&owners[0].thread) == ARM_THREAD_SOSETTA_PSTATE_MASK);
    return 0;
}

static int state_roundtrip(void)
{
    struct sosetta_rt_state input = {0}, output = {0};
    arm_saved_state64_t saved = {0};
    arm_neon_saved_state64_t neon = {0};
    thread_t t = &owners[0].thread;
    for (unsigned i = 0; i < 31; i++) input.x[i] = UINT64_C(0x1234567800000000) + i;
    input.sp = UINT64_C(0xabcdef00);
    input.pc = UINT64_C(0x12340004);
    input.nzcv = 0xa000001fu;
    input.fpcr = 0x1234u;
    input.fpsr = 0x5678u;
    input.virt_pstate = UINT32_MAX;
    for (unsigned i = 0; i < sizeof(input.v); i++) ((uint8_t *)input.v)[i] = (uint8_t)(i ^ 0xa5);
    saved.cpsr = 0x01230005u;
    saved.far = UINT64_C(0x1122446688);
    saved.esr = UINT64_C(0x2233557799);
    route_a_sosetta_store_state(&input, &saved, &neon, t);
    route_a_sosetta_load_state(&output, &saved, &neon, t);
    CHECK(memcmp(input.x, output.x, sizeof(input.x)) == 0);
    CHECK(input.sp == output.sp && input.pc == output.pc);
    CHECK(output.nzcv == 0xa0000000u && saved.cpsr == 0xa1230005u);
    CHECK(output.fpcr == input.fpcr && output.fpsr == input.fpsr);
    CHECK(output.virt_pstate == ARM_THREAD_SOSETTA_PSTATE_MASK);
    CHECK(memcmp(input.v, output.v, sizeof(input.v)) == 0);
    CHECK(saved.far == UINT64_C(0x1122446688) && saved.esr == UINT64_C(0x2233557799));
    struct sosetta_rt_int_state lean;
    route_a_sosetta_load_int(&lean, &saved, t);
    CHECK(lean.pstate == saved.cpsr && lean.virt_pstate == output.virt_pstate);
    CHECK(lean.pc == input.pc && lean.sp == input.sp);
    CHECK(memcmp(lean.x, input.x, sizeof(lean.x)) == 0);
    return 0;
}
#endif

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    int result = 2;
    if (!strcmp(argv[1], "lifecycle-reset")) result = lifecycle_reset();
    else if (!strcmp(argv[1], "lifecycle-dup")) result = lifecycle_dup();
#if CONFIG_ROUTE_A_SOSETTA_RUST_FFI
    else if (!strcmp(argv[1], "capacity")) result = capacity();
    else if (!strcmp(argv[1], "mask-independence")) result = mask_and_independence();
    else if (!strcmp(argv[1], "unrelated-store")) result = unrelated_store();
    else if (!strcmp(argv[1], "state-roundtrip")) result = state_roundtrip();
#endif
    if (!result) printf("PASS %s\n", argv[1]);
    return result;
}
"""


LEGACY_CASES = r"""
int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    if (!strcmp(argv[1], "legacy-eviction")) {
        for (unsigned i = 0; i < 65; i++) {
            CHECK((((uintptr_t)&owners[i].thread >> 6) & 63) ==
                  (((uintptr_t)&owners[0].thread >> 6) & 63));
            route_a_sosetta_set_vpstate(&owners[i].thread, SOSETTA_RT_PSTATE_DIT_BIT);
        }
        CHECK(route_a_sosetta_get_vpstate(&owners[0].thread) == 0);
        CHECK(route_a_sosetta_get_vpstate(&owners[64].thread) == SOSETTA_RT_PSTATE_DIT_BIT);
    } else if (!strcmp(argv[1], "legacy-reuse")) {
        thread_t t = &owners[0].thread;
        route_a_sosetta_set_vpstate(t, SOSETTA_RT_PSTATE_SSBS_BIT);
        memset(t, 0, sizeof(*t)); /* New object bytes at the identical address. */
        CHECK(route_a_sosetta_get_vpstate(t) == SOSETTA_RT_PSTATE_SSBS_BIT);
    } else return 2;
    printf("PASS %s (expected historical defect observed)\n", argv[1]);
    return 0;
}
"""


class SosettaThreadStateC(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which("cc") or shutil.which("clang")
        if compiler is None:
            raise AssertionError("Sosetta thread-state C contracts require a C compiler")
        images, mask, field, assertion, lifecycle, glue = production()
        common = mask + "\n" + HOST_TYPES.replace("@FIELD@", field)
        source = (common + "\n" + lifecycle + "\n#if CONFIG_ROUTE_A_SOSETTA_RUST_FFI\n"
                  + assertion + "\n" + glue + "\n#endif\n" + HOST_CASES)
        legacy_image = postimages(LEGACY_PATCH.read_text())["osfmk/arm64/sleh.c"]
        begin = legacy_image.index("struct route_a_sosetta_vstate_slot {")
        end = legacy_image.index("static int\nroute_a_sosetta_copyin(", begin)
        legacy = (common + "\nstatic unsigned route_a_sosetta_lck;\n"
                  "static void lck_spin_lock(unsigned *p) { (void)p; }\n"
                  "static void lck_spin_unlock(unsigned *p) { (void)p; }\n"
                  + legacy_image[begin:end] + LEGACY_CASES)
        cls.binaries = {}
        hashes = {}
        for name, text, option in (("enabled", source, 1), ("disabled", source, 0),
                                   ("legacy", legacy, 0)):
            cpath = artifacts() / (name + ".c")
            with cpath.open("x") as stream:
                stream.write(text)
            binary = artifacts() / name
            command = [compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                       f"-DCONFIG_ROUTE_A_SOSETTA_RUST_FFI={option}",
                       "-I", str(sosetta_cli.include_dir()), str(cpath), "-o", str(binary)]
            result = run(command, name + "-compile")
            if result.returncode:
                raise AssertionError(result.stderr.decode(errors="replace"))
            cls.binaries[name] = binary
            hashes[name] = {"c_sha256": hashlib.sha256(cpath.read_bytes()).hexdigest(),
                            "executable_sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}
        sroot = sosetta_cli.sosetta_root()
        inputs = [PATCH, LEGACY_PATCH, sosetta_cli.include_dir() / "sosetta_rt_ffi.h",
                  Path(__file__).resolve()]
        with (artifacts() / "source-identity.json").open("x") as stream:
            json.dump({"production_inputs": {
                sosetta_cli._source_key(p, sroot): {"bytes": len(p.read_bytes()),
                    "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in inputs},
                "compiled": hashes, "target_layout_verified": False,
                "kernel_boot_verified": False}, stream, indent=2)
            stream.write("\n")

    def case(self, name, binary="enabled"):
        result = run([str(self.binaries[binary]), name], binary + "-" + name, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertTrue(result.stdout.startswith(("PASS " + name).encode()), result.stdout)

    def test_more_than_64_threads_with_identical_old_hash(self):
        self.case("capacity")

    def test_initialize_clears_exec_reuse_and_null_context(self):
        self.case("lifecycle-reset")

    def test_duplicate_copies_masked_state_and_keeps_independence(self):
        self.case("lifecycle-dup")

    def test_mask_and_independent_dit_ssbs_updates(self):
        self.case("mask-independence")

    def test_unrelated_instruction_store_does_not_evict_an_owner(self):
        self.case("unrelated-store")

    def test_actual_load_store_preserves_registers_and_shadow(self):
        self.case("state-roundtrip")

    def test_disabled_ffi_still_initializes_and_duplicates_state(self):
        self.case("lifecycle-reset", "disabled")
        self.case("lifecycle-dup", "disabled")

    def test_actual_legacy_table_exposes_eviction(self):
        self.case("legacy-eviction", "legacy")

    def test_actual_legacy_table_exposes_reused_address_state(self):
        self.case("legacy-reuse", "legacy")


class SosettaThreadStatePinnedPatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        configured = os.environ.get("SOSETTA_THREAD_STATE_XNU_DIR")
        if not configured:
            raise unittest.SkipTest("set SOSETTA_THREAD_STATE_XNU_DIR to the five pinned public XNU files")
        cls.original = Path(configured)
        cls.original_bytes = {}
        for name, (size, digest) in XNU_SOURCES.items():
            path = cls.original / name
            if not path.is_file() or path.is_symlink():
                raise AssertionError("missing regular pinned source: " + str(path))
            raw = path.read_bytes()
            if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
                raise AssertionError("pinned XNU source differs: " + name)
            cls.original_bytes[name] = raw
        if shutil.which("git") is None:
            raise AssertionError("strict pinned patch validation requires git")

    def exercise(self, stacked):
        name = "patch-stacked" if stacked else "patch-standalone"
        tree = artifacts() / name
        tree.mkdir()
        for relative, raw in self.original_bytes.items():
            path = tree / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(raw)
        def apply(label, patch, *options):
            result = run(["git", "-c", "core.hooksPath=/dev/null", "apply",
                          *options, str(patch)], name + "-" + label, cwd=tree, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        if stacked:
            pacga = ROOT / "patches/route-a-pacga-svc-12377.patch"
            apply("pacga-check", pacga, "--check")
            apply("pacga-apply", pacga)
        baseline = {p: (tree / p).read_bytes() for p in XNU_SOURCES}
        apply("check", PATCH, "--check")
        apply("apply", PATCH)
        patched = {p: (tree / p).read_bytes() for p in XNU_SOURCES}
        self.assertEqual({p for p in patched if patched[p] != baseline[p]},
                         {"osfmk/arm/thread.h", "osfmk/arm64/status.c", "osfmk/arm64/sleh.c"})
        # Bind the C compiled above to the complete actually patched source.
        images = production()[0]
        for path, names in {
            "osfmk/arm64/status.c": ("machine_thread_state_initialize", "machine_thread_dup"),
            "osfmk/arm64/sleh.c": ("route_a_sosetta_get_vpstate", "route_a_sosetta_set_vpstate",
                                  "route_a_sosetta_load_state", "route_a_sosetta_store_state",
                        "route_a_sosetta_load_int", "route_a_sosetta_store_int"),
        }.items():
            for symbol in names:
                self.assertEqual(function(patched[path].decode(), symbol),
                                 function(images[path], symbol))
        apply("reverse-check", PATCH, "--reverse", "--check")
        apply("reverse", PATCH, "--reverse")
        self.assertEqual({p: (tree / p).read_bytes() for p in XNU_SOURCES}, baseline)
        apply("reapply-check", PATCH, "--check")
        apply("reapply", PATCH)
        self.assertEqual({p: (tree / p).read_bytes() for p in XNU_SOURCES}, patched)
        self.assertEqual({p: (self.original / p).read_bytes() for p in XNU_SOURCES},
                         self.original_bytes)

    def test_fixed_xnu_standalone_apply_reverse_reapply(self):
        self.exercise(False)

    def test_fixed_xnu_pacga_stacked_apply_reverse_reapply(self):
        self.exercise(True)


if __name__ == "__main__":
    unittest.main()
