"""Execute the real patched XNU stack initializer/allocation/free arithmetic.

The unchanged APSL fixture is osfmk/kern/stack.c from Apple XNU
ac9718fb1af618d5ce8678d0dc6e8a58f252216f, byte-identical to the prepared
macOS input. Kernel services are replaced by host observations. The VM model
implements the separately reviewed guard-before alignment relation from
vm_map_store_lookup_hole{,_backwards}; no kernel or guard fault is executed.
"""
import ctypes
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests/fixtures/route_a_macos_stack_source.c"
PATCH = ROOT / "patches/route-a-macos-kernel-stack-shift.patch"
SOURCE_SHA = "c1bfddf91ec4fcdc982f0edee755aaf1f384f7faa4b09f064131d124b439befe"
PATCH_SHA = "523b5fc41eadf8f616116ee5ae9f1ef3ee3a28d3c3f7e93e8f1cbfdd575b7ae1"
PATCHED_SHA = "275f7a8978195edd40e231d94cfe9539dc9c5b43bc9e5578290952107e20c829"


def function(source, name):
    starts = list(re.finditer(r"(?m)^(?:static (?:inline )?)?(?:void|vm_offset_t)\n" +
                              re.escape(name) + r"\(", source))
    if len(starts) != 1:
        raise AssertionError("ambiguous production function: " + name)
    start = starts[0].start()
    return source[start:source.index("\n}", starts[0].end()) + 2]


class Observation(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in (
        "size", "mask", "kernel_mask", "shift", "shift_bytes", "allocation_start",
        "allocation_size", "allocation_mask", "allocation_flags", "allocation_calls",
        "stack_base", "freed_address", "freed_size", "freed_flags", "free_calls")]


# Distinct host flag values make omitted guard flags observable. They are not
# claims about XNU's ABI values. All production call sites remain verbatim.
HARNESS = r"""
#include <stdint.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
typedef uint64_t vm_offset_t;
typedef unsigned kma_flags_t;
typedef int spl_t;
_Static_assert(sizeof(unsigned long) == 8, "XNU arm64 ctzl requires 64 bits");
#define SECURITY_READ_ONLY_LATE(type) type
#define KMA_NOFAIL 1u
#define KMA_GUARD_FIRST 2u
#define KMA_GUARD_LAST 4u
#define KMA_GUARD_STACK 8u
#define KMA_KSTACK 16u
#define KMA_KOBJECT 32u
#define KMA_ZERO 64u
#define KMF_GUARD_FIRST 2u
#define KMF_GUARD_LAST 4u
#define KMF_GUARD_STACK 8u
#define VM_KERN_MEMORY_STACK 47u
#define STACK_CACHE_SIZE 2u
#define PAGE_SIZE host_page_size
#define KERNEL_STACK_SIZE host_default_size
#define ptoa(value) ((vm_offset_t)(value) * PAGE_SIZE)
#define atop(value) ((value) / PAGE_SIZE)
#define round_page(value) (((value) + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1))
#define VM_MAP_PAGE_MASK(map) (PAGE_SIZE - 1)
#define vm_map_trunc_page(value, mask) ((value) & ~(mask))
#define STARTUP(group, rank, callback) static void (*host_startup)(void) = callback
static vm_offset_t host_page_size, host_default_size, host_hole_min, host_hole_max;
static uint32_t host_pages;
static int host_has_tunable, host_backwards;
static jmp_buf host_panic_target;
#define panic(...) longjmp(host_panic_target, 1)
static vm_offset_t stack_addr_mask, kernel_stack_size, kernel_stack_mask;
static vm_offset_t stack_free_list;
static unsigned stack_free_count, stack_total, stack_hiwat, stack_new_count;
static unsigned stack_collect_tick, last_stack_tick, stack_free_target;
static unsigned processor_count;
static unsigned long long stack_allocs;
static int stack_free_delta;
static int kernel_map;
struct observation {
    uint64_t size, mask, kernel_mask, shift, shift_bytes, allocation_start;
    uint64_t allocation_size, allocation_mask, allocation_flags, allocation_calls;
    uint64_t stack_base, freed_address, freed_size, freed_flags, free_calls;
};
static struct observation observed;
static int PE_parse_boot_argn(const char *name, void *value, size_t size) {
    if (strcmp(name, "kernel_stack_pages") || size != sizeof(uint32_t))
        longjmp(host_panic_target, 1);
    if (host_has_tunable) memcpy(value, &host_pages, sizeof(host_pages));
    return host_has_tunable;
}
static unsigned flsll(uint64_t value) {
    return value ? 64u - (unsigned)__builtin_clzll(value) : 0u;
}
static spl_t splsched(void) { return 0; }
static void splx(spl_t level) { (void)level; }
static void stack_lock(void) {}
static void stack_unlock(void) {}
static vm_offset_t stack_get_next(vm_offset_t stack) { (void)stack; return 0; }
static void kernel_memory_allocate(int map, vm_offset_t *address, vm_offset_t size,
                                   vm_offset_t mask, kma_flags_t flags, unsigned tag) {
    (void)map;
    if (tag != VM_KERN_MEMORY_STACK) longjmp(host_panic_target, 1);
    /* Real VM aligns the start after FIRST guard, not after both stack guards.
     * Forward: round up hole.min + P; backward: round down hole.max - (size-P).
     * These independently reviewed VM relations are external to stack.c.
     */
    vm_offset_t guard = (flags & KMA_GUARD_FIRST) ? PAGE_SIZE : 0;
    vm_offset_t aligned = host_backwards ?
        (host_hole_max - (size - guard)) & ~mask :
        (host_hole_min + guard + mask) & ~mask;
    *address = aligned - guard;
    observed.allocation_start = *address;
    observed.allocation_size = size;
    observed.allocation_mask = mask;
    observed.allocation_flags = flags;
    observed.allocation_calls++;
}
static void kmem_free(int map, vm_offset_t address, vm_offset_t size, unsigned flags) {
    (void)map;
    observed.freed_address = address;
    observed.freed_size = size;
    observed.freed_flags = flags;
    observed.free_calls++;
}
"""

WRAPPER = r"""
int host_run(uint64_t default_size, uint32_t pages, uint64_t page_size,
             int has_tunable, int backwards, uint64_t skew,
             struct observation *result) {
    memset(&observed, 0, sizeof(observed));
    host_default_size = default_size;
    host_page_size = page_size;
    host_pages = pages;
    host_has_tunable = has_tunable;
    host_backwards = backwards;
    host_hole_min = UINT64_C(0xffff000100000000) + skew * page_size;
    host_hole_max = host_hole_min + UINT64_C(0x10000000);
    stack_free_list = 0;
    stack_free_count = stack_total = stack_hiwat = stack_new_count = 0;
    stack_free_target = processor_count = stack_free_delta = 0;
    stack_collect_tick = last_stack_tick = 0;
    if (setjmp(host_panic_target)) {
        *result = observed;
        return 1;
    }
    host_startup();
    observed.size = kernel_stack_size;
    observed.mask = stack_addr_mask;
    observed.kernel_mask = kernel_stack_mask;
    observed.shift = HOST_SHIFT;
    observed.shift_bytes = HOST_SHIFT_BYTES;
    observed.stack_base = stack_alloc_internal();
    /* Return that same allocation via the unmodified real collector. */
    stack_free_list = observed.stack_base;
    stack_free_count = 1;
    stack_free_delta = 0;
    stack_collect_tick = 1;
    stack_collect();
    *result = observed;
    return 0;
}
"""


def ce_rejects(sp, shift):
    # The observed ARM64 reader uses LSL W8, W8, W9 and MVN W8, W8.
    # Model their 32-bit result and register-shift semantics explicitly.
    mask = ~((0xffffffff << (shift & 31)) & 0xffffffff) & 0xffffffff
    return sp & mask < 0x80


class MacOSStackSemantics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which("cc") or shutil.which("clang")
        if compiler is None:
            raise unittest.SkipTest("host C compiler required for actual stack.c execution")
        cls.temporary = tempfile.TemporaryDirectory(prefix="route-a-macos-stack-")
        cls.addClassCleanup(cls.temporary.cleanup)
        directory = Path(cls.temporary.name)
        original = SOURCE.read_bytes()
        if (len(original), hashlib.sha256(original).hexdigest()) != (11225, SOURCE_SHA):
            raise AssertionError("original XNU stack fixture differs")
        if hashlib.sha256(PATCH.read_bytes()).hexdigest() != PATCH_SHA:
            raise AssertionError("reviewed stack patch differs")
        source = directory / "osfmk/kern/stack.c"
        source.parent.mkdir(parents=True)
        source.write_bytes(original)
        subprocess.run(["git", "apply", "--check", str(PATCH)], cwd=directory, check=True,
                       capture_output=True)
        subprocess.run(["git", "apply", str(PATCH)], cwd=directory, check=True, capture_output=True)
        patched = source.read_bytes()
        if (len(patched), hashlib.sha256(patched).hexdigest()) != (11964, PATCHED_SHA):
            raise AssertionError("derived XNU stack fixture differs")
        subprocess.run(["git", "apply", "--reverse", str(PATCH)], cwd=directory, check=True,
                       capture_output=True)
        if source.read_bytes() != original:
            raise AssertionError("stack patch reverse changed original source")
        cls.sources = (original.decode(), patched.decode())
        cls.libraries = []
        for index, text in enumerate(cls.sources):
            # Extract whole production functions without editing their bodies.
            parts = [function(text, name) for name in (
                "roundup_pow2", "stack_init", "stack_alloc_internal", "stack_collect")]
            startup = re.findall(r"(?m)^STARTUP\(TUNABLES, STARTUP_RANK_MIDDLE, stack_init\);$", text)
            if len(startup) != 1:
                raise AssertionError("real stack initialization hook differs")
            if index:
                declaration = re.findall(r"(?m)^__attribute__\(\(used\)\) SECURITY_READ_ONLY_LATE\(uint32_t\) unixnu_kernel_stack_shift;$", text)
                if len(declaration) != 1:
                    raise AssertionError("real uint32_t export differs")
                observed_shift = (declaration[0] + "\n#define HOST_SHIFT unixnu_kernel_stack_shift\n"
                                  "#define HOST_SHIFT_BYTES sizeof(unixnu_kernel_stack_shift)\n")
            else:
                # Observe the old allocator's alignment to expose the failure
                # of merely exporting its shift, without modifying old code.
                observed_shift = ("#define HOST_SHIFT __builtin_ctzl(stack_addr_mask + 1)\n"
                                  "#define HOST_SHIFT_BYTES 0\n")
            unit = directory / ("stack-host-%d.c" % index)
            unit.write_text(HARNESS + observed_shift + "\n" + "\n\n".join(parts) +
                            "\n" + startup[0] + "\n" + WRAPPER)
            library = unit.with_suffix(".so")
            compiled = subprocess.run([compiler, "-shared", "-fPIC", "-std=c11", "-O2",
                                       "-Wall", "-Wextra", "-Werror", str(unit), "-o", str(library)],
                                      capture_output=True, text=True, timeout=30)
            if compiled.returncode:
                raise AssertionError("real stack C harness did not compile:\n" + compiled.stderr)
            loaded = ctypes.CDLL(str(library))
            loaded.host_run.argtypes = [ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint64,
                                       ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                       ctypes.POINTER(Observation)]
            loaded.host_run.restype = ctypes.c_int
            cls.libraries.append(loaded)

    def run_stack(self, *, patched=True, default=16384, pages=4, page=4096,
                  tunable=False, backwards=False, skew=0):
        result = Observation()
        status = self.libraries[int(patched)].host_run(
            default, pages, page, tunable, backwards, skew, ctypes.byref(result))
        self.assertEqual(status, 0)
        return result

    def test_default_export_and_real_allocation_agree(self):
        result = self.run_stack()
        self.assertEqual((result.size, result.mask + 1, result.shift, result.shift_bytes),
                         (16384, 32768, 15, 4))
        self.assertEqual(result.allocation_mask, result.mask)
        self.assertEqual(result.kernel_mask, (~result.mask) & ((1 << 64) - 1))
        boundary = result.allocation_start + 4096
        self.assertEqual(boundary % 32768, 0)
        self.assertEqual((result.stack_base - boundary, result.stack_base + result.size - boundary),
                         (4096, 20480))

    def test_actual_early_initializer_uses_tunable_at_power_transitions(self):
        for page in (4096, 16384):
            for pages in range(1, 65):
                with self.subTest(page=page, pages=pages):
                    result = self.run_stack(page=page, pages=pages, tunable=True)
                    self.assertEqual(result.size, pages * page)
                    allocation_size = (pages + 3) * page
                    self.assertEqual(result.allocation_size, allocation_size)
                    self.assertGreaterEqual(1 << result.shift, allocation_size)
                    self.assertLess((1 << result.shift) // 2, allocation_size)
                    self.assertEqual(1 << result.shift, result.allocation_mask + 1)
                    self.assertLess(result.shift, 32)  # the actual reader's width

    def test_entire_usable_stack_stays_in_one_window_for_both_vm_directions(self):
        for backwards in (False, True):
            for page, pages in ((4096, 3), (4096, 4), (4096, 5), (4096, 13),
                                (4096, 16), (16384, 1), (16384, 4)):
                for skew in (0, 1, 9):
                    with self.subTest(backwards=backwards, page=page, pages=pages, skew=skew):
                        result = self.run_stack(page=page, pages=pages, tunable=True,
                                                backwards=backwards, skew=skew)
                        low = result.stack_base
                        high = low + result.size
                        self.assertEqual(low & result.mask, page)
                        self.assertEqual(high & result.mask, page + result.size)
                        for sp in range(low, high, 16):
                            if ce_rejects(sp, result.shift):
                                self.fail("actual allocated stack crossed the CE modulo boundary")

    def test_old_allocator_and_page_shift_reproduce_interior_false_rejection(self):
        old = self.run_stack(patched=False)
        interior = (old.stack_base + old.mask) & ~old.mask
        self.assertLess(old.stack_base, interior)
        self.assertLess(interior, old.stack_base + old.size)
        self.assertTrue(ce_rejects(interior, old.shift))
        new = self.run_stack()
        page_boundary = new.stack_base + 4096
        self.assertTrue(ce_rejects(page_boundary, 12))
        self.assertFalse(ce_rejects(page_boundary, new.shift))
        # A larger exported constant alone still rejects this old allocation;
        # the real allocator must move the stack into its larger window too.
        self.assertTrue(ce_rejects(interior, new.shift))
        same_depth = new.stack_base + (interior - old.stack_base)
        self.assertLess(same_depth, new.stack_base + new.size)
        self.assertFalse(ce_rejects(same_depth, new.shift))

    def test_guard_sizes_flags_and_real_free_range_are_preserved(self):
        for patched in (False, True):
            for pages in (1, 4, 7, 8, 16, 64):
                with self.subTest(patched=patched, pages=pages):
                    result = self.run_stack(patched=patched, pages=pages, tunable=True)
                    self.assertEqual((result.allocation_calls, result.free_calls), (1, 1))
                    self.assertEqual(result.allocation_flags, 1 | 2 | 4 | 8 | 16 | 32 | 64)
                    self.assertEqual(result.freed_flags, 2 | 4 | 8)
                    self.assertEqual(result.stack_base - result.allocation_start, 2 * 4096)
                    self.assertEqual(result.allocation_start + result.allocation_size -
                                     (result.stack_base + result.size), 4096)
                    self.assertEqual(result.freed_address, result.allocation_start)
                    self.assertEqual(result.freed_size, result.allocation_size)
                    self.assertEqual(result.freed_size, result.size + 3 * 4096)

    def test_allocation_and_collection_bodies_are_byte_identical(self):
        for name in ("roundup_pow2", "stack_alloc_internal", "stack_collect"):
            with self.subTest(function=name):
                self.assertEqual(function(self.sources[0], name), function(self.sources[1], name))

    def test_original_unaligned_size_panic_is_preserved(self):
        for loaded in self.libraries:
            observation = Observation()
            self.assertEqual(loaded.host_run(16385, 0, 4096, False, False, 0,
                                              ctypes.byref(observation)), 1)
            self.assertEqual(observation.allocation_calls, 0)


if __name__ == "__main__":
    unittest.main()
