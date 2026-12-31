#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Finite host contracts for the real NativeAdreno ring/submission sources.

This compiles the current production Ring.cpp, Submit.cpp and PM4 codec with
ordinary in-memory IOKit/VM callbacks. Only a temporary copy of Ring.h exposes
the existing fields for deterministic counter seeding; the production API has
no test setter. The one AArch64 dsb in the temporary Submit.cpp is replaced by
a host compiler barrier. These tests do not qualify CPU/GPU ordering, DMA,
hardware completion, a kernel build, Apple inputs or a QEMU/device run.

Only the repaired implementation is exercised. Exhaustion is reached by finite
state setup, never by executing an old revision or 2**32 live submissions.
"""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "drivers/Adreno650"
PM4 = ROOT / "drivers/AdrenoPM4"

IOTYPES = r'''
#ifndef TEST_IOTYPES_H
#define TEST_IOTYPES_H
#include <stdint.h>
typedef int32_t IOReturn;
/* Distinct host symbols, not a claim about the Darwin numeric ABI. */
enum {
    kIOReturnSuccess = 0, kIOReturnNoResources = -1,
    kIOReturnNotReady = -2, kIOReturnBadArgument = -3,
    kIOReturnBusy = -4, kIOReturnNoMemory = -5,
    kIOReturnIOError = -6, kIOReturnUnsupported = -7,
    kIOReturnTimeout = -8
};
#endif
'''

IOLIB = r'''
#ifndef TEST_IOLIB_H
#define TEST_IOLIB_H
#include "IOTypes.h"
#include <cassert>
#include <new>
struct IOLock { bool held = false; };
inline IOLock *IOLockAlloc() { return new (std::nothrow) IOLock; }
inline void IOLockFree(IOLock *p) { assert(p && !p->held); delete p; }
inline void IOLockLock(IOLock *p) { assert(p && !p->held); p->held = true; }
inline void IOLockUnlock(IOLock *p) { assert(p && p->held); p->held = false; }
#endif
'''

VM = r'''
#ifndef TEST_NATIVE_ADRENO_VM_H
#define TEST_NATIVE_ADRENO_VM_H
#include <IOKit/IOTypes.h>
#include <array>
#include <cassert>
#include <stddef.h>
#include <stdint.h>
enum : unsigned { ArmSmmu4KRead = 1 };
class NativeAdrenoVm {
public:
    uint64_t base = 0x400000;
    std::array<unsigned, 3> held{};
    unsigned hold_calls = 0, retire_calls = 0, publish_calls = 0;
    unsigned acquire_calls = 0;
    bool poisoned() const { return false; }
    IOReturn describe(uint64_t handle, uint64_t *iova, size_t *bytes,
                      unsigned *permissions) const {
        if (handle < 1 || handle > 2) return kIOReturnBadArgument;
        *iova = base + handle * 0x1000;
        *bytes = 4096;
        *permissions = ArmSmmu4KRead;
        return kIOReturnSuccess;
    }
    IOReturn holdJob(uint64_t handle) {
        assert(handle >= 1 && handle <= 2);
        ++held[handle]; ++hold_calls;
        return kIOReturnSuccess;
    }
    IOReturn retireJobAfterCompletion(uint64_t handle) {
        assert(handle >= 1 && handle <= 2 && held[handle] != 0);
        --held[handle]; ++retire_calls;
        return kIOReturnSuccess;
    }
    IOReturn publishMapped() { ++publish_calls; return kIOReturnSuccess; }
    IOReturn acquireImported() { ++acquire_calls; return kIOReturnSuccess; }
    bool writeCombinedTrusted() const { return false; }
    IOReturn reassertWriteCombined(uint32_t *reset) {
        *reset = 0; return kIOReturnUnsupported;
    }
    IOReturn auditRange(uint64_t, size_t, uint32_t *lines, uint32_t *dirty,
                       uint32_t *stale) {
        *lines = *dirty = *stale = 0; return kIOReturnUnsupported;
    }
    void distrustWriteCombined() {}
    IOReturn sampleWord(uint64_t, uint32_t *cached, uint32_t *uncached) const {
        *cached = *uncached = 0; return kIOReturnSuccess;
    }
    IOReturn peekWords(uint64_t, uint32_t *words, size_t count) const {
        for (size_t i = 0; i < count; ++i) words[i] = 0;
        return kIOReturnSuccess;
    }
    IOReturn peekWordsUncached(uint64_t at, uint32_t *words, size_t count) const {
        return peekWords(at, words, count);
    }
    IOReturn invalidateTlb() { return kIOReturnSuccess; }
    IOReturn faultState(uint32_t *words) const {
        for (size_t i = 0; i < 4; ++i) words[i] = 0;
        return kIOReturnSuccess;
    }
    uint64_t nextHandle() const { return 3; }
    uint64_t handleAt(uint64_t) const { return 0; }
};
#endif
'''

CPP = r'''
#include "NativeAdrenoRing.h"
#include "NativeAdrenoSubmit.h"
#include "AdrenoPM4.h"
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>

extern "C" {
extern volatile uint32_t native_adreno_ring_log[4][116];
extern volatile uint32_t native_adreno_ring_log_count;
extern volatile uint32_t native_adreno_wptr_fence[4];
extern volatile uint32_t native_adreno_ib_log_count;
uint64_t mach_absolute_time(void) {
    static uint64_t ticks = 0;
    return ++ticks;
}
}

static std::array<uint32_t, 469> ring_log_state()
{
    std::array<uint32_t, 469> out{};
    size_t at = 0;
    for (unsigned i = 0; i < 4; ++i)
        for (unsigned j = 0; j < 116; ++j)
            out[at++] = native_adreno_ring_log[i][j];
    out[at++] = native_adreno_ring_log_count;
    for (unsigned i = 0; i < 4; ++i) out[at++] = native_adreno_wptr_fence[i];
    assert(at == out.size());
    return out;
}

struct Fixture {
    NativeAdrenoRing ring;
    std::array<uint32_t, 2048> words{};
    std::array<uint32_t, 16> fence_words{};
    unsigned reads = 0, writes = 0, barriers = 0, publishes = 0, acquires = 0;
    uint32_t rptr = 0, wptr = 0;
    bool fail_wptr = false;
    uint64_t fence_iova;
    NativeAdrenoRingIo io{};
    NativeAdrenoRingCache cache{};

    static int read(void *cookie, uint32_t reg, uint32_t *value) {
        auto &f = *static_cast<Fixture *>(cookie);
        assert(reg == 0x806); ++f.reads; *value = f.rptr; return 0;
    }
    static int write(void *cookie, uint32_t reg, uint32_t value) {
        auto &f = *static_cast<Fixture *>(cookie);
        ++f.writes;
        if (reg == 0x807) {
            if (f.fail_wptr) return 1;
            f.wptr = value;
        }
        return 0;
    }
    static int barrier(void *cookie) {
        ++static_cast<Fixture *>(cookie)->barriers; return 0;
    }
    static int publish(void *cookie, const volatile uint32_t *, size_t) {
        ++static_cast<Fixture *>(cookie)->publishes; return 0;
    }
    static int acquire(void *cookie, volatile uint32_t *, size_t) {
        ++static_cast<Fixture *>(cookie)->acquires; return 0;
    }
    explicit Fixture(unsigned generation, uint64_t fence_iova = 0x300000)
        : fence_iova(fence_iova) {
        io.cookie = this; io.write32 = write; io.read32 = read; io.barrier = barrier;
        cache.cookie = this; cache.publish = publish; cache.acquire = acquire;
        assert(ring.setGeneration(generation) == kIOReturnSuccess);
        attach();
        clear_counts();
    }
    void attach() {
        assert(ring.attach(&io, &cache, words.data(), sizeof(words), 0x200000,
                           fence_words.data(), sizeof(fence_words), fence_iova)
               == kIOReturnSuccess);
    }
    void clear_counts() { reads = writes = barriers = publishes = acquires = 0; }
    void seed_completed(uint32_t value) {
        /* Test-only access in the copied header: no production setter. */
        ring.seqno_ = ring.completed_ = ring.submissions_ = value;
        fence_words[1] = value;
    }
    std::array<unsigned, 4> publication_counts() const {
        return {{reads, writes, barriers, publishes}};
    }
    std::array<uint32_t, 7> ring_state() const {
        return {{ring.next_, ring.rptr_shadow_, ring.seqno_, ring.completed_,
                 ring.submissions_, ring.context_, uint32_t(ring.reset_pending_)}};
    }
};

static uint32_t command()
{
    uint32_t word = 0;
    assert(AdrenoPM4Type7(0x10, 0, &word) == AdrenoPM4Success);
    return word;
}

static IOReturn issue(Fixture &f, bool framed, uint32_t *out)
{
    const uint32_t word = command();
    return framed ? f.ring.submitFramed(&word, 1, out)
                  : f.ring.submit(&word, 1, out);
}

static void check_last_timestamp_packet(const Fixture &f, uint32_t value)
{
    std::array<AdrenoPM4Packet, 64> packets{};
    size_t count = 0;
    assert(AdrenoPM4Plan(f.words.data(), f.ring.next_, packets.data(),
                         packets.size(), &count) == AdrenoPM4Success);
    unsigned matching_events = 0;
    for (size_t i = 0; i < count; ++i) {
        const auto &p = packets[i];
        if (p.type == 7 && p.identifier == 0x46 && p.payload_words == 4 &&
            (f.words[p.header_word + 1] & (1u << 31))) {
            const size_t at = p.header_word;
            assert(f.words[at + 2] == 0x300004 && f.words[at + 3] == 0);
            if (f.words[at + 4] == value) ++matching_events;
        }
    }
    assert(matching_events == 1);
}

static void exhausted_ring_is_unchanged(Fixture &f, bool framed)
{
    const auto words = f.words;
    const auto fence = f.fence_words;
    const auto state = f.ring_state();
    const auto counts = f.publication_counts();
    const auto logs = ring_log_state();
    const auto acquires = f.acquires;
    const auto wptr = f.wptr;
    uint32_t out = 0x12345678;
    assert(issue(f, framed, &out) == kIOReturnNoResources);
    assert(out == 0 && !f.ring.poisoned());
    assert(f.words == words && f.fence_words == fence);
    assert(f.ring_state() == state && f.publication_counts() == counts);
    assert(ring_log_state() == logs && f.acquires == acquires && f.wptr == wptr);
}

static void boundary(unsigned generation, bool framed)
{
    Fixture f(generation);
    f.seed_completed(UINT32_MAX - 2);
    uint32_t previous = 0, last = 0;
    assert(issue(f, framed, &previous) == kIOReturnSuccess);
    assert(previous == UINT32_MAX - 1);
    assert(issue(f, framed, &last) == kIOReturnSuccess);
    assert(last == UINT32_MAX && last != 0);
    assert(f.ring.lastSubmitted() == UINT32_MAX);
    assert(f.ring.submissions() == UINT32_MAX && f.ring.outstanding() == 2);
    assert(f.publishes == 2 && f.writes == 2 && f.barriers == 2);
    check_last_timestamp_packet(f, last);

    f.ring.requestContextReset();
    exhausted_ring_is_unchanged(f, false);
    exhausted_ring_is_unchanged(f, true);
    assert(f.ring.detach() == kIOReturnBusy);

    uint32_t observed = 0;
    f.fence_words[1] = previous;
    assert(f.ring.observeFence(previous, nullptr, 0, &observed)
           == NativeAdrenoRingFenceComplete && observed == previous);
    assert(f.ring.wait(previous, nullptr, 0, &observed)
           == NativeAdrenoRingFenceComplete);
    assert(f.ring.completedFence() == previous && f.ring.outstanding() == 1);
    assert(f.ring.observeFence(last, nullptr, 0, &observed)
           == NativeAdrenoRingFenceTimeout);
    assert(f.ring.wait(last, nullptr, 0, &observed) == NativeAdrenoRingFenceTimeout);
    assert(!f.ring.poisoned() && f.ring.outstanding() == 1);
    assert(f.ring.observeFence(0, nullptr, 0, &observed)
           == NativeAdrenoRingFenceArgument);
    assert(f.ring.wait(0, nullptr, 0, &observed) == NativeAdrenoRingFenceArgument);

    f.fence_words[1] = last;
    assert(f.ring.wait(last, nullptr, 0, &observed) == NativeAdrenoRingFenceComplete);
    assert(observed == last && f.ring.outstanding() == 0);
    assert(f.ring.observeFence(previous, nullptr, 0, &observed)
           == NativeAdrenoRingFenceComplete);
    assert(f.ring.detach() == kIOReturnSuccess);

    /* Ordinary fixture reattach, not proof of real GPU quiescence or reset. */
    f.attach();
    assert(issue(f, framed, &last) == kIOReturnSuccess && last == 1);
    f.fence_words[1] = last;
    assert(f.ring.wait(last, nullptr, 0, nullptr) == NativeAdrenoRingFenceComplete);
    assert(f.ring.detach() == kIOReturnSuccess);
}

static const NativeAdrenoSubmitBuffer buffers[] = {
    {1, 0x401000, 16}, {1, 0x401010, 16}, {2, 0x402000, 16}
};

static void held_references(unsigned generation)
{
    Fixture f(generation);
    f.seed_completed(UINT32_MAX - 2);
    NativeAdrenoVm vm;
    NativeAdrenoSubmit submit;
    assert(submit.attach(&vm, &f.ring) == kIOReturnSuccess);
    uint32_t previous = 0, last = 0, rejected = 7;
    assert(submit.submit(buffers, 3, 1, &previous) == kIOReturnSuccess);
    assert(submit.submit(buffers, 3, 1, &last) == kIOReturnSuccess);
    assert(previous == UINT32_MAX - 1 && last == UINT32_MAX);
    assert(vm.held[1] == 2 && vm.held[2] == 2 && submit.outstanding() == 2);

    const auto held = vm.held;
    const auto words = f.words;
    const auto ring_state = f.ring_state();
    const auto ring_counts = f.publication_counts();
    const auto ring_logs = ring_log_state();
    const auto vm_publishes = vm.publish_calls;
    const uint32_t ib_logs = native_adreno_ib_log_count;
    assert(submit.submit(buffers, 3, 1, &rejected) == kIOReturnNoResources);
    assert(rejected == 0 && !f.ring.poisoned() && !submit.poisoned());
    assert(vm.hold_calls == 6 && vm.retire_calls == 2 && vm.held == held);
    assert(submit.outstanding() == 2 && submit.stats().submissions == 2);
    assert(submit.stats().references_held == 6);
    assert(submit.stats().references_retired == 2);
    assert(submit.stats().poisoned_jobs == 0);
    assert(f.words == words && f.ring_state() == ring_state);
    assert(f.publication_counts() == ring_counts && ring_log_state() == ring_logs);
    /* The outer Submit path has already published VM data and an IB log.
     * Only the Ring's new-submission side effects are excluded. */
    assert(vm.publish_calls == vm_publishes + 1);
    assert(native_adreno_ib_log_count == ib_logs + 1);

    f.fence_words[1] = previous;
    assert(submit.wait(previous, nullptr, 0) == kIOReturnSuccess);
    assert(vm.held[1] == 1 && vm.held[2] == 1 && submit.outstanding() == 1);
    assert(submit.observeFence(previous, nullptr, 0) == kIOReturnSuccess);
    f.fence_words[1] = last;
    assert(submit.wait(last, nullptr, 0) == kIOReturnSuccess);
    assert(vm.held[1] == 0 && vm.held[2] == 0 && vm.retire_calls == 6);
    assert(submit.stats().completed == 2 && submit.outstanding() == 0);
    assert(submit.detach() == kIOReturnSuccess);
    assert(f.ring.detach() == kIOReturnSuccess);
}

static void automatic_retirement(unsigned generation)
{
    {
        Fixture f(generation);
        NativeAdrenoVm vm;
        NativeAdrenoSubmit submit;
        assert(submit.attach(&vm, &f.ring) == kIOReturnSuccess);
        uint32_t previous = 0, last = 0;
        assert(submit.submit(buffers, 3, 1, &previous) == kIOReturnSuccess);
        assert(submit.submit(buffers, 3, 1, &last) == kIOReturnSuccess);
        assert(previous == 1 && last == 2);
        const auto words = f.words;
        const auto counts = f.publication_counts();
        const auto logs = ring_log_state();

        /* Pending jobs retain all references, with one observation per job. */
        unsigned acquired = f.acquires;
        assert(submit.retireCompleted() == kIOReturnSuccess);
        assert(f.acquires == acquired + 2);
        assert(submit.outstanding() == 2 && submit.stats().completed == 0);
        assert(vm.held[1] == 2 && vm.held[2] == 2 && vm.retire_calls == 0);
        assert(f.ring.completedFence() == 0 && f.ring.outstanding() == 2);

        f.fence_words[1] = previous;
        acquired = f.acquires;
        assert(submit.retireCompleted() == kIOReturnSuccess);
        assert(f.acquires == acquired + 2);
        assert(submit.outstanding() == 1 && submit.stats().completed == 1);
        assert(vm.held[1] == 1 && vm.held[2] == 1 && vm.retire_calls == 2);
        assert(f.ring.completedFence() == previous && f.ring.outstanding() == 1);
        assert(submit.wait(previous, nullptr, 0) == kIOReturnSuccess);

        /* The pure observer must keep its existing non-accounting contract. */
        f.fence_words[1] = last;
        uint32_t observed = 0;
        assert(f.ring.observeFence(last, nullptr, 0, &observed)
               == NativeAdrenoRingFenceComplete && observed == last);
        assert(f.ring.completedFence() == previous);
        acquired = f.acquires;
        assert(submit.retireCompleted() == kIOReturnSuccess);
        assert(f.acquires == acquired + 1);
        assert(submit.outstanding() == 0 && submit.stats().completed == 2);
        assert(vm.held[1] == 0 && vm.held[2] == 0 && vm.retire_calls == 4);
        assert(f.ring.completedFence() == last && f.ring.outstanding() == 0);
        assert(f.ring.lastSubmitted() == last);
        assert(f.words == words && f.publication_counts() == counts);
        assert(ring_log_state() == logs && vm.publish_calls == 2);
        acquired = f.acquires;
        assert(submit.waitAll(nullptr, 0) == kIOReturnSuccess);
        assert(f.acquires == acquired);
        assert(submit.wait(last, nullptr, 0) == kIOReturnSuccess);
        assert(submit.detach() == kIOReturnSuccess);
        /* The fixture is quiescent; this does not prove physical quiescence. */
        assert(f.ring.detach() == kIOReturnSuccess);
    }

    {
        Fixture f(generation);
        NativeAdrenoVm vm;
        NativeAdrenoSubmit submit;
        assert(submit.attach(&vm, &f.ring) == kIOReturnSuccess);
        uint32_t previous = 0, last = 0;
        assert(submit.submit(buffers, 3, 1, &previous) == kIOReturnSuccess);
        assert(submit.submit(buffers, 3, 1, &last) == kIOReturnSuccess);
        const auto words = f.words;
        const auto counts = f.publication_counts();
        const auto logs = ring_log_state();
        const auto acquired = f.acquires;
        /* An unissued timestamp is never adopted as retirement progress. */
        f.fence_words[1] = last + 1;
        assert(submit.retireCompleted() == kIOReturnIOError);
        assert(f.acquires == acquired + 1);
        assert(submit.poisoned() && f.ring.poisoned());
        assert(submit.outstanding() == 2 && submit.stats().completed == 0);
        assert(vm.held[1] == 2 && vm.held[2] == 2 && vm.retire_calls == 0);
        assert(f.ring.completedFence() == 0 && f.ring.outstanding() == 2);
        assert(f.words == words && f.publication_counts() == counts);
        assert(ring_log_state() == logs && vm.publish_calls == 2);
        assert(submit.detach() == kIOReturnBusy);
        assert(f.ring.detach() == kIOReturnBusy);
    }

    {
        Fixture f(generation);
        f.seed_completed(UINT32_MAX - 1);
        NativeAdrenoVm vm;
        NativeAdrenoSubmit submit;
        assert(submit.attach(&vm, &f.ring) == kIOReturnSuccess);
        uint32_t last = 0, rejected = 7;
        assert(submit.submit(buffers, 3, 1, &last) == kIOReturnSuccess);
        assert(last == UINT32_MAX);
        f.fence_words[1] = last;
        const auto words = f.words;
        const auto counts = f.publication_counts();
        const auto logs = ring_log_state();
        /* A refused next submission first retires the verified last job.
         * It must not leave an empty Submit paired with stale ring accounting. */
        assert(submit.submit(buffers, 3, 1, &rejected) == kIOReturnNoResources);
        assert(rejected == 0 && !submit.poisoned() && !f.ring.poisoned());
        assert(submit.outstanding() == 0 && submit.stats().submissions == 1);
        assert(submit.stats().completed == 1);
        assert(submit.stats().references_held == 4);
        assert(submit.stats().references_retired == 4);
        assert(vm.held[1] == 0 && vm.held[2] == 0);
        assert(vm.hold_calls == 4 && vm.retire_calls == 4);
        assert(f.ring.completedFence() == last && f.ring.outstanding() == 0);
        assert(f.ring.lastSubmitted() == last);
        assert(f.words == words && f.publication_counts() == counts);
        assert(ring_log_state() == logs);
        /* Outer Submit publication still occurs before the ring's refusal. */
        assert(vm.publish_calls == 2);
        assert(submit.waitAll(nullptr, 0) == kIOReturnSuccess);
        assert(submit.detach() == kIOReturnSuccess);
        assert(f.ring.detach() == kIOReturnSuccess);
    }
}

static void uncertain_commit_retains_references(unsigned generation)
{
    Fixture f(generation);
    f.seed_completed(UINT32_MAX - 1);
    NativeAdrenoVm vm;
    NativeAdrenoSubmit submit;
    assert(submit.attach(&vm, &f.ring) == kIOReturnSuccess);
    f.fail_wptr = true;
    uint32_t out = 7;
    assert(submit.submit(buffers, 3, 1, &out) == kIOReturnIOError);
    assert(out == 0 && f.ring.poisoned() && submit.poisoned());
    assert(vm.held[1] == 1 && vm.held[2] == 1 && vm.retire_calls == 0);
    assert(submit.outstanding() == 1 && submit.stats().poisoned_jobs == 1);
    assert(submit.detach() == kIOReturnBusy && f.ring.detach() == kIOReturnBusy);
}

/* The 240-byte indirect buffer of a650-pm4's n2_job example, as submission 42. */
static void print_n2_ring()
{
    Fixture f(6, 0x20000);
    f.seed_completed(41);
    NativeAdrenoVm vm;
    vm.base = 0x23000;
    NativeAdrenoSubmit submit;
    assert(submit.attach(&vm, &f.ring) == kIOReturnSuccess);
    const NativeAdrenoSubmitBuffer buffer = {1, 0x24000, 240};
    uint32_t fence = 0;
    assert(submit.submit(&buffer, 1, 1, &fence) == kIOReturnSuccess && fence == 42);
    for (uint32_t i = 0; i < f.wptr; ++i)
        std::printf("%08x%c", f.words[i], i + 1 == f.wptr ? '\n' : ' ');
}

static void restart_after_reset(unsigned generation)
{
    Fixture f(generation);
    NativeAdrenoVm vm;
    NativeAdrenoSubmit submit;
    assert(submit.attach(&vm, &f.ring) == kIOReturnSuccess);
    uint32_t first = 0, stuck = 0, next = 0;
    assert(submit.submit(buffers, 3, 1, &first) == kIOReturnSuccess);
    assert(submit.submit(buffers, 3, 1, &stuck) == kIOReturnSuccess);
    /* The ring gave up meanwhile; the core was reset, so it reads 0. */
    f.fail_wptr = true;
    assert(submit.submit(buffers, 3, 1, &next) != kIOReturnSuccess && submit.poisoned());
    f.fail_wptr = false; f.rptr = 0;
    assert(f.ring.restart() == kIOReturnSuccess && f.wptr == 0);
    assert(submit.restart() == 3);
    assert(submit.outstanding() == 0 && vm.held[1] == 0 && vm.held[2] == 0);
    assert(submit.wait(stuck, nullptr, 0) == kIOReturnSuccess);
    assert(submit.submit(buffers, 3, 1, &next) == kIOReturnSuccess);
    assert(next == stuck + 1 && f.wptr == f.ring.next_);
    assert(submit.wait(next, nullptr, 0) == kIOReturnTimeout);
    f.fence_words[1] = next;
    assert(submit.wait(next, nullptr, 0) == kIOReturnSuccess);
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    if (std::strcmp(argv[1], "n2-ring") == 0) {
        print_n2_ring();
        return 0;
    }
    if (std::strcmp(argv[1], "boundary") == 0) {
        for (unsigned generation : {6u, 7u}) {
            boundary(generation, false);
            boundary(generation, true);
        }
    } else if (std::strcmp(argv[1], "references") == 0) {
        for (unsigned generation : {6u, 7u}) held_references(generation);
    } else if (std::strcmp(argv[1], "retirement") == 0) {
        for (unsigned generation : {6u, 7u}) {
            automatic_retirement(generation);
            restart_after_reset(generation);
        }
    } else if (std::strcmp(argv[1], "uncertain") == 0) {
        for (unsigned generation : {6u, 7u})
            uncertain_commit_retains_references(generation);
    } else {
        return 2;
    }
    std::puts("PASS: finite host fence contract; no device or memory-order claim");
    return 0;
}
'''


class NativeAdrenoFenceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        build_root = Path(os.environ.get("TB371FC_HOST_BUILD_DIR", tempfile.gettempdir()))
        build_root.mkdir(parents=True, exist_ok=True)
        cls.tmp = tempfile.TemporaryDirectory(prefix="native-adreno-fence-", dir=build_root)
        cls.addClassCleanup(cls.tmp.cleanup)
        path = Path(cls.tmp.name)
        (path / "IOKit").mkdir()
        (path / "IOKit/IOTypes.h").write_text(IOTYPES)
        (path / "IOKit/IOLib.h").write_text(IOLIB)
        (path / "NativeAdrenoVm.h").write_text(VM)

        header = (DRIVER / "NativeAdrenoRing.h").read_text()
        boundary = "class NativeAdrenoRing final {\n"
        if header.count(boundary) != 1:
            raise AssertionError("ambiguous test-only counter access boundary")
        (path / "NativeAdrenoRing.h").write_text(
            header.replace(boundary, boundary + "public: /* host fixture only */\n", 1)
        )
        (path / "NativeAdrenoRing.cpp").write_bytes(
            (DRIVER / "NativeAdrenoRing.cpp").read_bytes()
        )
        (path / "NativeAdrenoSubmit.h").write_bytes(
            (DRIVER / "NativeAdrenoSubmit.h").read_bytes()
        )
        submit = (DRIVER / "NativeAdrenoSubmit.cpp").read_text()
        barrier = '__asm__ volatile("dsb sy":::"memory");'
        if submit.count(barrier) != 1:
            raise AssertionError("unexpected AArch64 barrier set in host fixture")
        (path / "NativeAdrenoSubmit.cpp").write_text(
            submit.replace(barrier, '__asm__ volatile("":::"memory");', 1)
        )
        (path / "AdrenoPM4.h").write_bytes((PM4 / "AdrenoPM4.h").read_bytes())
        (path / "AdrenoPM4.cpp").write_bytes((PM4 / "AdrenoPM4.c").read_bytes())
        (path / "test.cpp").write_text(CPP)
        cls.binary = path / "test"
        # The inherited production sources use compact one-line if statements.
        # Disable only that style warning; assertions stay enabled even if the
        # surrounding environment defines NDEBUG or Python runs with -O.
        subprocess.run(
            shlex.split(os.environ.get("CXX", "c++")) + [
                "-std=c++17", "-O1", "-Wall", "-Wextra", "-Werror",
                "-Wno-misleading-indentation", "-UNDEBUG", "-I", str(path),
                str(path / "NativeAdrenoRing.cpp"),
                str(path / "NativeAdrenoSubmit.cpp"),
                str(path / "AdrenoPM4.cpp"), str(path / "test.cpp"),
                "-o", str(cls.binary),
            ], check=True, timeout=60
        )

    def test_last_nonzero_and_exhaustion_preserve_existing_fences(self):
        subprocess.run([str(self.binary), "boundary"], check=True, timeout=10)

    def test_exhaustion_releases_only_new_submission_references(self):
        subprocess.run([str(self.binary), "references"], check=True, timeout=10)

    def test_automatic_retirement_accounts_for_completed_fences(self):
        subprocess.run([str(self.binary), "retirement"], check=True, timeout=10)

    def test_uncertain_commit_still_retains_references(self):
        subprocess.run([str(self.binary), "uncertain"], check=True, timeout=10)

    def test_driver_writes_the_ring_of_the_n2_job(self):
        """a650-pm4's own tests compare its n2_job ring with the same line."""
        ring = subprocess.check_output([str(self.binary), "n2-ring"], text=True, timeout=10)
        vectors = (ROOT / "drivers/a650-pm4/tests/mesa_compute.txt").read_text()
        self.assertIn("ring-n2 " + ring, vectors.splitlines(keepends=True))


if __name__ == "__main__":
    unittest.main()
