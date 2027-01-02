# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host replay of the mobile framebuffer's gated no-vsync counters."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

if __package__:
    from .test_route_a_display_timing import DISPLAY, timer_program, windows
else:
    from test_route_a_display_timing import DISPLAY, timer_program, windows


def latency_program():
    # Reuse the timer fixture and extracted driver methods. Give the fake event source
    # a measurable arm cost and a failure mode, and count all draws in each window.
    fixture = timer_program().split("void run() {")[0]
    fixture = fixture.replace("uint64_t mach_absolute_time() {return now;}", """
    unsigned clockReads;
    uint64_t mach_absolute_time() {++clockReads; return now;}""")
    fixture = fixture.replace("int wakeAtTime(uint64_t t) {deadline = t;", """
    uint64_t cost;
    bool fail;
    int wakeAtTime(uint64_t t) {
        if (fail) return -1;
        now += cost;
        deadline = t;""")
    fixture = fixture.replace("windowLayers.candidates = 1;", "windowLayers.candidates = windowSwaps + 1;")
    return fixture + r"""
struct Replay {
    IOTimerEventSource timer{};
    Tb371fcMobileFramebuffer fb{};
    void *request[0x1000 / sizeof(void *)]{};

    Replay() {
        fb.blank = &timer;
        fb.interval = second / 60;
        fb.rateLimit = 120;
        fb.power(1);
        fb.fire();
        fb.fire();
        fb.fire();
        assert(fb.cadence.hz == 120 && !fb.frameArmed);
        fb.resetWindow(now);
    }
    void queue() {
        auto **head = &fb.family[kSwapQueue / sizeof(void *)];
        assert(!*head);
        *head = request;
        store(request, kPrevious, head);
        store(request, kEnabledLayers, 1u);
        fb.swap_begin_gated();
    }
};

void notifications() {
    Replay replay;
    auto &fb = replay.fb;
    auto &timer = replay.timer;
    const auto &stats = fb.latency;
    fb.traceLatency = true;
    timer.cost = 16000;
    replay.queue();
    const auto due = timer.deadline;
    fb.swap_begin_gated();
    assert(stats.coalesced == 1 && timer.deadline == due && !fb.checks);
    assert(stats.arm.total == 16000 && stats.toDue.total == fb.interval - 16000);
    timer.cost = 0;
    fb.fire(125000);
    assert(stats.fires == 1 && stats.blocked == 1 && stats.timerLate.total == 125000);
    assert(fb.checks == 2 && !fb.completions && !fb.draws);
    fb.fire(); // 500 ms cadence poll during a fence wait
    assert(stats.fires == 1 && fb.checks == 2);
    fb.unblocked = true;
    fb.swap_begin_gated();
    assert(stats.blockedGap.total == second / 2 && stats.past == 1);
    fb.fire(50000);
    assert(fb.completions == 1 && fb.draws == 1 && stats.emptyGap.count == 0);
    now += 3000000;
    fb.swap_begin_gated();
    fb.fire();
    assert(stats.emptyGap.total == 3000000 && stats.empty == 1);
    store(&fb, kCurrentSwap, static_cast<void *>(replay.request));
    fb.swap_begin_gated();
    fb.fire();
    assert(stats.busy == 1 && fb.checks == 3 && fb.completions == 1);
    store(&fb, kCurrentSwap, static_cast<void *>(nullptr));
    timer.fail = true;
    fb.swap_begin_gated();
    assert(!fb.frameArmed && stats.failed == 1 && stats.arm.count == 4);
    timer.fail = false;
    const auto start = fb.windowStart;
    while (fb.windowStart == start) fb.fire();
    assert(!stats.begins && !stats.fires && !stats.waitingSince && !stats.timerLate.count);
}

void reentrant() {
    Replay replay;
    auto &fb = replay.fb;
    const auto &stats = fb.latency;
    fb.traceLatency = true;
    fb.rearmOnComplete = fb.unblocked = true;
    replay.queue();
    fb.fire();
    assert(stats.arm.count == 2 && fb.frameArmed && !stats.waitingSince);
    fb.fire();
    assert(stats.empty == 1 && stats.waitingSince);
    store(&fb, kVsyncClients, static_cast<void *>(&fb));
    fb.swap_begin_gated();
    fb.fire(100000);
    assert(fb.syncs == 1 && stats.begins == 2 && stats.fires == 2 && !stats.timerLate.count);
    assert(!stats.waitingSince && !stats.emptyGap.count);
    store(&fb, kVsyncClients, static_cast<void *>(nullptr));
    fb.fire();
    assert(stats.waitingSince);
    fb.power(0);
    fb.power(1);
    fb.fire();
    assert(!stats.begins && !stats.emptyGap.count && stats.fires == 1);
}

// In both replays 438 slots pass while a frame is outstanding. Place the
// same 6 ms either before a notification or between the due time and fire.
void peak(bool trace, bool delayedTimer) {
    Replay replay;
    auto &fb = replay.fb;
    fb.traceLatency = trace;
    fb.unblocked = true;
    const auto start = now;
    clockReads = 0;
    for (unsigned i = 0; i < 762; ++i) {
        if (i) now += 1000000; // After the 2 ms present.
        if (!delayedTimer && i && i <= 438) now += 6000000;
        replay.queue();
        uint64_t delay = delayedTimer && i < 438 ? 6000000 : 0;
        if (i == 761) delay = 69400; // This fire closes the window before the swap.
        fb.fire(delay);
    }
    assert(fb.windowStart == start + 10000069000ull);
    assert(fb.draws == 762 && fb.completions == 762 && fb.checks == 762 && !fb.syncs);
    assert(fb.windowSwaps == 1 && fb.latency.timerLate.total == (trace ? 69400u : 0u));
    assert(clockReads == 762 * (trace ? 7u : 4u));
}
}

int main(int argc, char **argv) {
    assert(argc == 2);
    if (!strcmp(argv[1], "notifications")) host::notifications();
    else if (!strcmp(argv[1], "reentrant")) host::reentrant();
    else host::peak(strcmp(argv[1], "off") != 0, !strcmp(argv[1], "timer"));
}
"""


class DisplayLatency(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which("c++")
        if not compiler:
            raise unittest.SkipTest("no C++ compiler")
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.program = Path(directory.name, "latency")
        subprocess.run([compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(DISPLAY),
                        "-x", "c++", "-", "-o", str(cls.program)], input=latency_program(), text=True, check=True)

    def test_notifications_and_delays(self):
        lines = subprocess.check_output([self.program, "notifications"], text=True, timeout=5).splitlines()
        row, = windows(lines)
        end = row["end_us"]
        self.assertIn(f"TB FB: latency end {end} us, noVsync begins 6 coalesced 1 failed 1 past 1 "
                      "fires 4 busy 1 empty 1 blocked 1", lines)
        self.assertIn(f"TB FB: delay end {end} us, count/total_us/max_us arm 4/16/16 toDue 4/28267/8333 "
                      "timerLate 2/175/125 emptyGap 3/3000/3000 blockedGap 1/500000/500000", lines)

    def test_reentrant_vsync_and_power(self):
        subprocess.run([self.program, "reentrant"], check=True, capture_output=True, timeout=5)

    def test_same_swap_rate_with_late_notifications_or_late_fires(self):
        off = subprocess.check_output([self.program, "off"], text=True, timeout=5).splitlines()
        for mode, expected in [
            ("notification", "timerLate 0/0/0 emptyGap 761/3389000/7000"),
            ("timer", "timerLate 438/2628000/6000 emptyGap 761/761000/1000"),
        ]:
            with self.subTest(mode=mode):
                lines = subprocess.check_output([self.program, mode], text=True, timeout=5).splitlines()
                self.assertEqual(off, lines[:-2])
                row, = windows(lines)
                self.assertAlmostEqual(row["swaps_per_second"], 76.10, places=2)
                self.assertEqual(row["frame_timer_fires"], 761)
                self.assertIn("begins 762 coalesced 0 failed 0 past 438 fires 761 busy 0 empty 0 blocked 0", lines[-2])
                self.assertIn(expected + " blockedGap 0/0/0", lines[-1])


if __name__ == "__main__":
    unittest.main()
