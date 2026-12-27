// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace MetalFenceCheck {
constexpr size_t bytes = 65536;
constexpr uint8_t poison = 0xa5;

struct Copy {
    size_t src, dst, length;
    uint8_t seed;
    bool cpu;

    uint8_t input(size_t i) const { return uint8_t(i * 37 + (i >> 8) * 17 + seed); }

    // Recompute from the seed, so a write to the source cannot change the oracle.
    size_t mismatches(const uint8_t *source, const uint8_t *target, bool committed) const {
        size_t bad = 0;
        for (size_t i = 0; i < bytes; ++i) {
            const bool copied = committed && i >= dst && i - dst < length;
            bad += source[i] != input(i);
            bad += target[i] != (copied ? input(src + i - dst) : poison);
        }
        return bad;
    }
};

constexpr Copy cases[] = {
    {64, 128, 61440, 11, false},
    {68, 132, 61440, 97, false},
    {65, 131, 61439, 173, true},
};

struct Report {
    bool gpuCommands, deferredCpuCopy;
    uint64_t submissions, completions, fence;
    unsigned scheduled, completed;
    bool inOrder, statusOK;
    int32_t poll;
    size_t earlyWrites, wrong;

    // NativeMetal dispatches both handlers on a single serial callback queue.
    void onScheduled(bool ok) {
        ++scheduled;
        inOrder = !completed && ok;
    }

    void onCompleted(bool ok) {
        ++completed;
        inOrder &= scheduled == 1;
        statusOK = ok;
    }

    const char *failure(const Copy &copy, uint64_t previous) const {
        if (earlyWrites) return "buffer changed before commit";
        if (gpuCommands != !copy.cpu || deferredCpuCopy != copy.cpu) return "unexpected encoder path";
        if (scheduled != 1 || completed != 1 || !inOrder) return "callback sequence";
        if (!statusOK) return "command status or error";
        // A deferred CPU copy can also submit a trailing no-op. Never credit its fence as GPU work.
        if (!copy.cpu || submissions || completions || fence) {
            if (submissions != 1) return "submission count";
            if (!fence || fence > UINT32_MAX || fence <= previous) return "invalid or stale fence";
            if (completions != 1) return "retirement count";
            if (poll != 0) return "fence not retired at callback";
        }
        if (wrong) return "source, payload or guard mismatch";
        return nullptr;
    }
};
} // namespace MetalFenceCheck
