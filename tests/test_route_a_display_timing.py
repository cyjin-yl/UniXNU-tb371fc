# SPDX-License-Identifier: BSD-2-Clause-Patent
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from route_a_display_timing import scanout, windows


def window(count, valid=1):
    return (f"[kernel] TB FB: window 10000000 us, tick 144 Hz, counter {count} valid {valid}, "
            "720 swaps, 10 unchanged, 3 late, 4 over budget, present total 72000 us max 7012 us")


class DisplayTiming(unittest.TestCase):
    def test_wrap_reset_and_missing_sample(self):
        rows = windows([window(2**32 - 440), window(1000), window(1), window(2, 0), window(3), window(1203)])
        self.assertEqual([row["dpu_counter_hz"] for row in rows], [None, 144, None, None, None, 120])
        self.assertEqual(rows[1]["present_mean_us"], 100)
        self.assertEqual(rows[-1]["end_tick_hz"], 144)
        self.assertNotIn("changes_per_second", rows[1])

    def test_bad_log(self):
        for bad in ["noise", window(0)[:-5], window(0).replace("720 swaps", "2 swaps")]:
            with self.assertRaises(ValueError):
                windows([bad])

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
