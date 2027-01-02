# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host replay of the mobile framebuffer's gated no-vsync counters."""
import json
import shutil
import subprocess
import sys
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
        self.assertEqual(row["latency"], dict(begins=6, coalesced=1, failed=1, past=1,
                                              fires=4, busy=1, empty=1, blocked=1))
        self.assertEqual(row["delays"]["timer_late"], dict(count=2, total_us=175, max_us=125, mean_us=87.5))
        self.assertEqual(row["delays"]["arm"]["mean_us"], 4)
        self.assertEqual(row["delays"]["to_due"]["max_us"], 8333)
        self.assertEqual(row["delays"]["blocked_gap"]["total_us"], 500000)

    def test_cli_preserves_existing_fields_and_rejects_a_lost_line(self):
        script = DISPLAY.parents[1] / "scripts/route_a_display_timing.py"
        log = self.program.parent / "serial.log"
        command = [sys.executable, str(script), str(log)]
        lines = subprocess.check_output([self.program, "timer"], text=True, timeout=5).splitlines()
        log.write_text("".join(f"[kernel] {line}\r\n" for line in lines))
        report = json.loads(subprocess.check_output(command, text=True, timeout=5))
        row, = report["windows"]
        self.assertIsNone(report["external_scanout"])
        self.assertEqual(row.pop("latency")["past"], 438)
        self.assertEqual(row.pop("delays")["timer_late"]["mean_us"], 6000)
        self.assertEqual([row], windows(lines[:-2]))
        log.write_text("\n".join(lines[:-1]))
        failed = subprocess.run(command, capture_output=True, text=True, timeout=5)
        self.assertEqual(failed.returncode, 2)
        self.assertIn("incomplete framebuffer latency", failed.stderr)
        self.assertFalse(failed.stdout)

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
                self.assertEqual(row["latency"]["begins"], 762)
                self.assertEqual(row["delays"]["empty_gap"]["total_us"], 761000 if mode == "timer" else 3389000)
                self.assertEqual(row["delays"]["timer_late"]["total_us"], 2628000 if mode == "timer" else 0)
                self.assertIsNone(row["delays"]["blocked_gap"]["mean_us"])


class LatencyRecords(unittest.TestCase):
    header = ("TB FB: window 10000000 us, end 20000000 us, tick 120 Hz, counter 2400 valid 1, "
              "2 swaps, 0 unchanged, 0 late, 0 over budget, present total 4000 us max 2000 us, 5 fires 1 vsync")
    counts = ("TB FB: latency end 20000000 us, noVsync begins 6 coalesced 1 failed 1 past 1 "
              "fires 4 busy 1 empty 1 blocked 1")
    delay = ("TB FB: delay end 20000000 us, count/total_us/max_us arm 4/3/0 toDue 4/28000/8333 "
             "timerLate 2/175/125 emptyGap 3/3000/3000 blockedGap 1/500000/500000")

    def test_legacy_and_mixed_client_windows_with_sub_microsecond_samples(self):
        legacy = self.header.split(", 5 fires")[0].replace("end 20000000 us, ", "")
        following = self.header.replace("20000000", "30000000").replace("2400", "3600")
        old, mixed, off = windows([legacy, self.header, self.counts, "unrelated message", self.delay, following])
        for row in old, off:
            self.assertNotIn("latency", row)
            self.assertNotIn("delays", row)
        self.assertEqual(off["dpu_counter_hz"], 120)
        self.assertEqual(mixed["latency"]["fires"], 4)
        self.assertEqual(mixed["delays"]["arm"], dict(count=4, total_us=3, max_us=0, mean_us=0.75))

    def test_no_swaps_and_a_timer_armed_in_the_previous_window(self):
        header = ("TB FB: window 10000000 us, end 20000000 us, tick 60 Hz, counter 0 valid 0, "
                  "0 swaps, 0 unchanged, 0 late, 0 over budget, present total 0 us max 0 us, 1 fires 0 vsync")
        counts = ("TB FB: latency end 20000000 us, noVsync begins 0 coalesced 0 failed 0 past 0 "
                  "fires 1 busy 0 empty 1 blocked 0")
        delay = ("TB FB: delay end 20000000 us, count/total_us/max_us arm 0/0/0 toDue 0/0/0 "
                 "timerLate 1/11000000/11000000 emptyGap 0/0/0 blockedGap 0/0/0")
        row, = windows([header, counts, delay])
        self.assertIsNone(row["delays"]["arm"]["mean_us"])
        self.assertEqual(row["delays"]["timer_late"]["max_us"], 11000000)

    def test_pair_requires_same_stamped_window_and_order(self):
        header, counts, delay = self.header, self.counts, self.delay
        other = header.replace("20000000", "30000000")
        for lines in ([counts], [delay], [header, counts], [header, delay, counts],
                      [header, counts, counts, delay], [header, counts, delay, delay],
                      [header, counts + counts, delay], [header, counts, delay + delay],
                      [header, counts, other, delay], [header, other, counts, delay],
                      [header.replace("end 20000000 us, ", ""), counts, delay],
                      [header.split(", 5 fires")[0], counts, delay],
                      [header, counts.replace("20000000", "20000001"), delay],
                      [header, counts, delay.replace("20000000", "20000001")],
                      [header, counts[:-1], delay], [header, counts, delay.rsplit("/", 1)[0]]):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                windows(lines)

    def test_impossible_counts_and_time_totals(self):
        for before, after in [
            ("begins 6", "begins 4294967296"), ("coalesced 1", "coalesced 6"), ("failed 1", "failed 0"),
            ("fires 4", "fires 6"), ("empty 1", "empty 2"), ("past 1", "past 5"),
            ("arm 4/3/0", "arm 4/4/0"), ("arm 4/3/0", "arm 4/9500000/3000000"),
            ("toDue 4", "toDue 3"), ("timerLate 2", "timerLate 5"),
            ("175/125", "175/176"), ("175/125", "18446744073709552/18446744073709552"),
            ("3/3000/3000", "0/3/0"), ("3/3000/3000", "4/3000/3000"),
            ("500000/500000", "10000000/10000000"), ("500000/500000", "500000/400000"),
        ]:
            with self.subTest(after=after), self.assertRaises(ValueError):
                windows([self.header, self.counts.replace(before, after), self.delay.replace(before, after)])


if __name__ == "__main__":
    unittest.main()
