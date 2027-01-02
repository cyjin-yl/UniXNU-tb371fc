# SPDX-License-Identifier: BSD-2-Clause-Patent
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DISPLAY = ROOT / "package/Tb371fcDisplay"
sys.path.insert(0, str(ROOT / "scripts"))
from route_a_display_timing import scanout, windows


def timer_program():
    """Drive the gated callbacks with one replaceable timeout and a synthetic 120 Hz counter."""
    source = (DISPLAY / "MobileFramebuffer.cpp").read_text()

    def extract(begin, end):
        start = source.index(begin)
        return source[start:source.index(end, start)]

    return r"""
#include "MobileFramebufferDpuFlip.h"
#include <cassert>
#include <cstdio>

namespace host {
using uint64_t = unsigned long long; // Darwin IOLog argument
using OSObject = void;
struct IOSurface;
constexpr int kIOReturnSuccess = 0;
constexpr uint64_t second = 1000000000;
uint64_t now = second;
uint64_t mach_absolute_time() {return now;}
uint64_t mach_continuous_time() {return now;}
void absolutetime_to_nanoseconds(uint64_t t, uint64_t *ns) {*ns = t;}
void clock_interval_to_absolutetime_interval(unsigned ns, unsigned scale, uint64_t *t) {*t = ns * scale;}
void tb371fc_backlight_display(bool) {}
int32_t tb371fc_cursor_trace[128][4];
uint32_t tb371fc_cursor_traced;
#define IOLog printf
struct IOTimerEventSource {
    uint64_t deadline;
    int wakeAtTime(uint64_t t) {deadline = t; return kIOReturnSuccess;}
    int setTimeoutMS(unsigned ms) {return wakeAtTime(now + ms * 1000000ull);}
};
""" + extract("enum Field :", "// Fields of the swap") + extract("enum RequestField :", "class LateMetaClass") + r"""
struct Tb371fcMobileFramebuffer {
    void *family[0x2300 / sizeof(void *)];
    IOTimerEventSource *blank;
    uint32_t pointerSwap, overtaken;
    Tb371fcRect pointerAt;
    unsigned checks, completions, draws, syncs, reads;
    bool unblocked, rearmOnComplete;
    bool dpuRead32(void *, uint32_t, uint32_t *frames) {
        assert(load<uint32_t>(this, kPowerState));
        ++reads;
        *frames = uint32_t(now * 120 / second);
        return true;
    }
    void retirePreviousDpuSurface() {}
    bool check_swap_unblocked_gated(void *) {++checks; return unblocked;}
    void legacy_swap_complete(void *, bool) {
        assert(unblocked && load<void *>(this, kCurrentSwap));
        ++completions;
        store(this, kCurrentSwap, static_cast<void *>(nullptr));
        if (rearmOnComplete) swap_begin_gated();
    }
    unsigned present(unsigned layers) {
        ++draws;
        windowLayers.single = windowLayers.bgra = windowLayers.full = windowLayers.candidates = 1;
        windowLayers.candidateCopy.add(2000000, interval);
        now += 2000000;
        return layers;
    }
    void legacy_vsync(void *, uint64_t, uint64_t, uint64_t period) {
        assert(period == interval);
        ++syncs;
    }
""" + extract("    uint64_t interval, next;", "    // What a copied frame") + extract(
        "    void arm()", "    // Layer 0 by the GPU") + extract(
        "    void swap_begin_gated()", "    bool timing_enabled()").replace(" override", "") + r"""
    void power(unsigned target) {
        store(this, kPowerTarget, target);
        do_power_state_change_gated();
    }
    void fire(uint64_t delay = 0) {
        assert(blank->deadline > now);
        now = blank->deadline + delay;
        blank->deadline = 0;
        blankFired(this, blank);
    }
};

void run() {
    IOTimerEventSource timer{};
    Tb371fcMobileFramebuffer fb{};
    fb.blank = &timer;
    fb.interval = second / 60;
    fb.power(1);
    fb.fire();
    assert(!timer.deadline && !fb.reads); // Default 60 Hz, no idle measurement.

    fb.rateLimit = 144;
    fb.power(1);
    fb.fire();
    const auto phase = fb.next;
    for (unsigned i = 0; i < 40; ++i) {
        assert(timer.deadline == now + second / 2);
        fb.fire(i % 20 == 19 ? 500 : 0); // Carry fractional microseconds between windows.
        assert(fb.cadence.hz == (i ? 120u : 60u));
    }
    assert(fb.next == phase && !fb.draws && !fb.syncs && !fb.checks);

    void *request[0x1000 / sizeof(void *)]{};
    auto **head = &fb.family[kSwapQueue / sizeof(void *)];
    *head = request;
    store(request, kPrevious, head);
    store(request, kEnabledLayers, 1u);
    fb.swap_begin_gated();
    assert(timer.deadline == now + second / 120);
    fb.fire();
    const unsigned checks = fb.checks;
    assert(checks && *head == request);
    for (unsigned i = 0; i < 6; ++i) {
        assert(timer.deadline == now + second / 2);
        fb.fire();
        assert(fb.cadence.hz == 120);
    }
    assert(fb.checks == checks && !fb.completions && !fb.draws && !fb.syncs);
    fb.unblocked = fb.rearmOnComplete = true;
    fb.swap_begin_gated();
    assert(timer.deadline == now + second / 120);
    fb.fire();
    assert(!*head && fb.completions == 1 && fb.draws == 1);
    assert(timer.deadline == now - 2000000 + second / 120); // Reentrant family request wins.
    fb.fire();
    assert(timer.deadline == now + second / 2);

    store(&fb, kVsyncClients, static_cast<void *>(&fb));
    fb.fire();
    assert(!fb.syncs && timer.deadline == now + second / 120);
    fb.fire();
    assert(fb.syncs == 1 && timer.deadline == now + second / 120);
    for (unsigned i = 0; i < 1200; ++i) fb.fire();
    assert(fb.syncs == 1201 && fb.draws == 1);
    assert(!fb.windowLayers.single && !fb.windowLayers.candidateCopy.attempts);
    store(&fb, kVsyncClients, static_cast<void *>(nullptr));
    fb.fire();
    fb.fire(2 * second); // A real work-loop stall still invalidates the estimate.
    assert(fb.cadence.hz == 60);
    fb.fire();
    assert(fb.cadence.hz == 60);
    fb.fire();
    assert(fb.cadence.hz == 120);
    fb.power(0);
    fb.power(1);
    fb.fire();
    assert(fb.cadence.hz == 60 && fb.windowStart == now && !fb.windowSwaps && !fb.windowVsyncs);
    fb.power(0);
    fb.fire();
    assert(!timer.deadline && !fb.cadence.seeded);
}
}
int main() {host::run();}
"""


def window(count, valid=1, end=None):
    stamp = f"end {end} us, " if end is not None else ""
    return (f"[kernel] TB FB: window 10000000 us, {stamp}tick 144 Hz, counter {count} valid {valid}, "
            "720 swaps, 10 unchanged, 3 late, 4 over budget, present total 72000 us max 7012 us")


class DisplayTiming(unittest.TestCase):
    def test_frame_timer_and_idle_sampling(self):
        compiler = shutil.which("c++")
        if not compiler:
            self.skipTest("no C++ compiler")
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory, "timer")
            subprocess.run([compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(DISPLAY),
                            "-x", "c++", "-", "-o", str(program)], input=timer_program(), text=True, check=True)
            log = subprocess.check_output([program], text=True)
        rows = windows(log.splitlines())
        self.assertEqual([row["swaps"] for row in rows], [0, 0, 1])
        self.assertNotIn("layers", rows[0])
        self.assertEqual(rows[2]["layers"]["candidates"], 1)
        self.assertEqual(rows[2]["copies"]["candidate"],
                         dict(attempts=1, total_us=2000, over_budget=0, mean_us=2000))
        self.assertIsNone(rows[2]["copies"]["pointer"]["mean_us"])
        end = rows[2]["end_us"]
        self.assertEqual([line for line in log.splitlines() if line.startswith(("TB FB: layers", "TB FB: copy"))], [
            f"TB FB: layers end {end} us, single 1 multi 0 pointer 0, BGRA 1 RGhA 0 full 1 "
            "offset 0 badOffset 0 badLength 0 candidates 1",
            f"TB FB: copy end {end} us, attempts/us/over candidate 1/2000/0 RGhA 0/0/0 "
            "pointer 0/0/0 multi 0/0/0 other 0/0/0",
        ])
        self.assertEqual([row["frame_timer_fires"] for row in rows[:2]], [1, 0])
        self.assertEqual([row["vsync_dispatches"] for row in rows[:2]], [0, 0])
        self.assertGreater(rows[2]["vsync_dispatches"], 600)
        # Blocked request, completed swap, then its reentrant callback, all without clients.
        self.assertEqual(rows[2]["frame_timer_fires"] - rows[2]["vsync_dispatches"], 3)
        self.assertEqual(rows[1]["window_us"], 10_000_001)
        self.assertEqual(rows[1]["end_tick_hz"], 120)
        self.assertTrue(rows[1]["contiguous"])
        self.assertAlmostEqual(rows[1]["dpu_counter_hz"], 120, places=4)

    def test_wrap_reset_and_missing_sample(self):
        rows = windows([window(2**32 - 440), window(1000), window(1), window(2, 0), window(3), window(1203)])
        self.assertEqual([row["dpu_counter_hz"] for row in rows], [None, 144, None, None, None, 120])
        self.assertEqual(rows[1]["present_mean_us"], 100)
        self.assertEqual(rows[-1]["end_tick_hz"], 144)
        self.assertIsNone(rows[1]["vsync_dispatches"])
        self.assertIsNone(rows[1]["frame_timer_fires"])
        self.assertNotIn("changes_per_second", rows[1])
        self.assertEqual(rows[1]["swaps_per_second"], 72)
        self.assertNotIn("copies", rows[1])

    def test_layer_and_copy_samples_belong_to_one_window(self):
        header = window(1200, end=10_000_000)
        layers = ("TB FB: layers end 10000000 us, single 20 multi 700 pointer 700, BGRA 0 RGhA 720 "
                  "full 720 offset 0 badOffset 0 badLength 0 candidates 0")
        copies = ("TB FB: copy end 10000000 us, attempts/us/over candidate 0/0/0 RGhA 10/1000/0 "
                  "pointer 700/70000/4 multi 0/0/0 other 0/0/0")
        row, = windows([header, layers, "other device output", copies])
        self.assertEqual(row["copies"]["pointer"]["mean_us"], 100)
        self.assertEqual(row["copies"]["RGhA"]["attempts"], 10)
        for bad in ([layers], [header, copies], [header, layers], [header, layers, layers, copies],
                    [header, layers, copies, copies], [header, layers, window(0), copies],
                    [header, layers.replace("10000000", "10000001"), copies],
                    [header, layers.replace("candidates 0", "candidates 1"), copies],
                    [header, layers, copies.replace("10000000", "10000001")],
                    [header, layers, copies.replace("700/70000/4", "700/70000/5")],
                    [header, layers, copies.replace("10/1000", "11/1000")],
                    [header, layers, copies.replace("70000", "71001")],
                    [header, layers, copies[:-1]]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                windows(bad)

    def test_bad_log(self):
        for bad in ["noise", window(0)[:-5], window(0).replace("720 swaps", "2 swaps"),
                    window(0) + ", 720 fires 721 vsync", window(0) + ", 719 fires 0 vsync",
                    window(0) + ", 1200 fires", window(0) + ", 4294967296 fires 0 vsync",
                    window(0, end=""), window(0, end=9_999_999), window(0, end=2**64)]:
            with self.assertRaises(ValueError):
                windows([bad])

    def test_serial_gap_at_60_hz_cannot_look_like_120(self):
        rows = windows([window(600, end=10_000_000), window(1800, end=30_000_000),
                        window(2400, end=40_000_000), window(2400, end=40_000_000),
                        window(3000, end=10_000_000), window(3600, end=20_000_000)])
        self.assertEqual([r["contiguous"] for r in rows], [None, False, True, False, False, True])
        self.assertEqual([r["dpu_counter_hz"] for r in rows], [None, None, 60, None, None, 60])

    def test_timed_windows_wrap_invalid_and_legacy_boundaries(self):
        rows = windows([window(1), window(2**32 - 200, end=10_000_001), window(1000, end=20_000_001),
                        window(2200, 0, end=30_000_001), window(3400, end=40_000_001),
                        window(4600), window(5800)])
        self.assertEqual([r["contiguous"] for r in rows], [None, False, True, True, True, False, None])
        self.assertEqual([r["dpu_counter_hz"] for r in rows], [None, None, 120, None, None, None, 120])

    def test_fractional_panel_clock_and_counter_jump(self):
        rows = windows([window(0), window(1442), window(2885),
                        window(17_300).replace("10000000 us", "100000000 us")])
        self.assertEqual([row["dpu_counter_hz"] for row in rows], [None, 144.2, None, 144.15])

    def test_repeated_picture_on_fast_panel(self):
        data = [f"{round(i * 1e9 / 144)},{i//2}" for i in range(145)]
        out = scanout(["timestamp_ns,frame_id", *data])
        self.assertEqual(out["observed_scan_hz"], 144)
        self.assertEqual(out["changes_per_second"], 72)
        self.assertEqual(out["repeated_scans"], 72)
        self.assertAlmostEqual(out["change_interval_p99_ms"], 1000/72, places=5)
        self.assertIsNone(out["one_percent_low_fps"])

    def test_slowest_percent_uses_mean_duration_and_completed_frames(self):
        rows = ["timestamp_ns,frame_id", "0,0"]
        for i in range(1, 100):
            rows.append(f"{i * 5_000_000},{i}")
        self.assertIsNone(scanout(rows)["one_percent_low_fps"])
        rows.extend(["500000000,99", "505000000,100"])
        self.assertEqual(scanout(rows)["one_percent_low_fps"], 100)
        rows.extend(["510000000,100", "515000000,100", "520000000,101", "600000000,101"])
        report = scanout(rows)
        self.assertEqual(report["slowest_interval_count"], 2)
        self.assertEqual(report["one_percent_low_fps"], 80)
        self.assertEqual(report["trailing_hold_ms"], 80)
        self.assertAlmostEqual(report["changes_per_second"], 101 / 0.6)

    def test_static_or_broken_trace(self):
        out = scanout(["timestamp_ns,frame_id", "0,a", "10000000,a"])
        self.assertEqual(out["trailing_hold_ms"], 10)
        self.assertIsNone(out["change_interval_p99_ms"])
        for bad in ["0,b", "1,", "-1,b", "1,b,c"]:
            with self.assertRaises(ValueError):
                scanout(["timestamp_ns,frame_id", "0,a", bad])
