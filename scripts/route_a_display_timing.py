# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Report framebuffer windows and an independent trace of visible frame IDs."""
import argparse
import csv
import json
from pathlib import Path
import re

# TB371FC's nominal 144 Hz mode uses two DSC links. The 375.888 MHz
# aggregate pixel clock gives 144.151 Hz at 636 clocks per link per line.
DSI_CLOCK_HZ = 375_888_000
FASTEST_FRAME_CLOCKS = 2 * 636 * 2050
MAX_US = (2**64 - 1) // 1000

WINDOW = re.compile(
    r"TB FB: window (\d+) us, (?:end (\d+) us, )?tick (\d+) Hz, counter (\d+) valid ([01]), "
    r"(\d+) swaps, (\d+) unchanged, (\d+) late, (\d+) over budget, "
    r"present total (\d+) us max (\d+) us\b(?:, (\d+) fires (\d+) vsync\b|(?!,))"
)
LAYERS = re.compile(
    r"TB FB: layers end (?P<end>\d+) us, single (?P<single>\d+) multi (?P<multi>\d+) "
    r"pointer (?P<pointer>\d+), BGRA (?P<BGRA>\d+) RGhA (?P<RGhA>\d+) full (?P<full>\d+) "
    r"offset (?P<offset>\d+) badOffset (?P<bad_offset>\d+) badLength (?P<bad_length>\d+) "
    r"candidates (?P<candidates>\d+)\b"
)
COPY_CLASSES = ("candidate", "RGhA", "pointer", "multi", "other")
COPY = re.compile(
    r"TB FB: copy end (\d+) us, attempts/us/over"
    + "".join(fr" {name} (\d+)/(\d+)/(\d+)" for name in COPY_CLASSES) + r"\b"
)
LATENCY = re.compile(
    r"TB FB: latency end (?P<end>\d+) us, noVsync begins (?P<begins>\d+) coalesced (?P<coalesced>\d+) "
    r"failed (?P<failed>\d+) past (?P<past>\d+) fires (?P<fires>\d+) busy (?P<busy>\d+) "
    r"empty (?P<empty>\d+) blocked (?P<blocked>\d+)\s*$"
)
DELAY_FIELDS = {"arm": "arm", "toDue": "to_due", "timerLate": "timer_late",
                "emptyGap": "empty_gap", "blockedGap": "blocked_gap"}
DELAY = re.compile(
    r"TB FB: delay end (\d+) us, count/total_us/max_us"
    + "".join(fr" {name} (\d+)/(\d+)/(\d+)" for name in DELAY_FIELDS) + r"\s*$"
)


def attach_layers(row, line):
    match = LAYERS.search(line)
    if not match or "layers" in row or int(match["end"]) != row["end_us"]:
        raise ValueError("missing, duplicate or mismatched framebuffer layer data")
    layers = {key: int(value) for key, value in match.groupdict().items() if key != "end"}
    swaps = row["swaps"]
    if (not swaps or max(layers.values()) > swaps or layers["single"] + layers["multi"] > swaps
            or layers["BGRA"] + layers["RGhA"] > swaps
            or layers["bad_offset"] + layers["bad_length"] > swaps
            or layers["candidates"] > min(layers["single"], layers["BGRA"], layers["full"])):
        raise ValueError("inconsistent framebuffer layer counts")
    row["layers"] = layers


def attach_copies(row, line):
    match = COPY.search(line)
    if not match or "layers" not in row or "copies" in row or int(match[1]) != row["end_us"]:
        raise ValueError("missing, duplicate or mismatched framebuffer copy data")
    layers = row["layers"]
    limits = (layers["candidates"], min(layers["single"], layers["RGhA"]),
              layers["pointer"], layers["multi"], row["swaps"])
    numbers = iter(map(int, match.groups()[1:]))
    costs = {}
    for name, limit in zip(COPY_CLASSES, limits):
        attempts, total, over = next(numbers), next(numbers), next(numbers)
        if over > attempts or attempts > limit or (not attempts and total):
            raise ValueError("inconsistent framebuffer copy counts")
        costs[name] = dict(attempts=attempts, total_us=total, over_budget=over,
                           mean_us=total / attempts if attempts else None)
    if (sum(cost["attempts"] for cost in costs.values()) > row["swaps"] - row["unchanged"]
            or sum(cost["over_budget"] for cost in costs.values()) > row["over_budget"]
            or sum(cost["total_us"] for cost in costs.values()) > row["present_total_us"]):
        raise ValueError("copy costs exceed framebuffer window")
    row["copies"] = costs


def attach_latency(row, line):
    match = LATENCY.search(line)
    if not match or "latency" in row or int(match["end"]) != row["end_us"]:
        raise ValueError("missing, duplicate or mismatched framebuffer latency data")
    counts = {key: int(value) for key, value in match.groupdict().items() if key != "end"}
    fires = counts["fires"]
    without_swap = counts["busy"] + counts["empty"] + counts["blocked"]
    # Client presence is sampled on entry, vsync dispatches after completion callbacks.
    # Bound both outcomes by their respective totals across all clients.
    if (max(counts.values()) >= 2**32 or not (counts["begins"] or fires)
            or counts["coalesced"] + counts["failed"] > counts["begins"]
            or row["frame_timer_fires"] is None or without_swap > row["frame_timer_fires"] - row["swaps"]
            or not 0 <= fires - without_swap <= row["swaps"]):
        raise ValueError("inconsistent framebuffer latency counts")
    row["latency"] = counts


def attach_delays(row, line):
    match = DELAY.search(line)
    if not match or "latency" not in row or "delays" in row or int(match[1]) != row["end_us"]:
        raise ValueError("missing, duplicate or mismatched framebuffer delay data")
    numbers = iter(map(int, match.groups()[1:]))
    delays = {}
    for name in DELAY_FIELDS.values():
        count, total, peak = next(numbers), next(numbers), next(numbers)
        # The driver truncates the sum and the peak independently to whole microseconds.
        if (count >= 2**32 or peak > total or total > MAX_US or (not count and total)
                or (count and total >= count * (peak + 1))):
            raise ValueError(f"inconsistent framebuffer {name} delay")
        delays[name] = dict(count=count, total_us=total, max_us=peak, mean_us=total / count if count else None)
    counts = row["latency"]
    # A begin and its fire can fall in different windows. A failed arm can still end a gap.
    attempts = counts["begins"] - counts["coalesced"]
    gaps = delays["empty_gap"]["count"] + delays["blocked_gap"]["count"]
    gap_us = delays["empty_gap"]["total_us"] + delays["blocked_gap"]["total_us"]
    if (delays["arm"]["count"] != attempts - counts["failed"]
            or delays["to_due"]["count"] != delays["arm"]["count"]
            or delays["timer_late"]["count"] > counts["fires"]
            or not counts["past"] <= gaps <= min(attempts, counts["fires"])
            or gap_us + delays["arm"]["total_us"] > row["window_us"]):
        raise ValueError("framebuffer delays disagree with latency counts or window")
    row["delays"] = delays


ATTACH = {"layers": attach_layers, "copy end": attach_copies, "latency": attach_latency, "delay": attach_delays}
DETAIL = re.compile(r"TB FB: (" + "|".join(ATTACH) + r")\b")


def windows(lines):
    result = []
    previous = None
    for line in lines:
        detail = DETAIL.search(line)
        if detail:
            if not result:
                raise ValueError("orphan framebuffer statistics")
            if line.count("TB FB: ") != 1:
                raise ValueError("multiple framebuffer records on one line")
            ATTACH[detail[1]](result[-1], line)
            continue
        if "TB FB: window " not in line:
            continue
        match = WINDOW.search(line)
        if not match:
            raise ValueError("incomplete framebuffer window")
        us, end, tick, count, valid, swaps, same, late, over, total, maximum, fires, dispatches = (
            int(value) if value is not None else None for value in match.groups())
        if (us < 10_000_000 or count >= 2**32 or tick not in (60, 90, 120, 144)
                or (end is not None and not us <= end <= MAX_US)
                or max(same, late, over) > swaps or maximum > total or (not swaps and total)
                or (fires is not None and (fires >= 2**32 or max(swaps, dispatches) > fires))):
            raise ValueError("inconsistent framebuffer window")
        # Only legacy pairs have to rely on a continuous serial capture.
        contiguous = None
        if result and (end is not None or result[-1]["end_us"] is not None):
            contiguous = end is not None and end - us == result[-1]["end_us"]
        hz = None
        if previous is not None and valid and contiguous is not False:
            delta = (count - previous) % 2**32
            # Allow one scan at the boundary. Using 144 exactly would reject
            # valid 1442-count windows and every sufficiently long sample.
            if delta and (delta - 1) * FASTEST_FRAME_CLOCKS * 1_000_000 <= DSI_CLOCK_HZ * us:
                hz = delta * 1_000_000 / us
        previous = count if valid else None
        result.append(dict(window_us=us, end_us=end, contiguous=contiguous, end_tick_hz=tick, dpu_counter_hz=hz,
                           frame_timer_fires=fires, vsync_dispatches=dispatches,
                           swaps=swaps, swaps_per_second=swaps * 1_000_000 / us,
                           unchanged=same, late=late, over_budget=over, present_total_us=total,
                           present_mean_us=total / swaps if swaps else None, present_max_us=maximum))
    if not result:
        raise ValueError("no framebuffer windows")
    if any("layers" in row and "copies" not in row for row in result):
        raise ValueError("incomplete framebuffer copy statistics")
    if any("latency" in row and "delays" not in row for row in result):
        raise ValueError("incomplete framebuffer latency statistics")
    return result


def scanout(lines):
    """One externally observed frame ID per scan. Never infer motion from swaps."""
    rows = csv.reader(lines, strict=True)
    if next(rows, None) != ["timestamp_ns", "frame_id"]:
        raise ValueError("expected timestamp_ns,frame_id")
    first = last = changed = last_id = None
    intervals = []
    scans = 0
    for row in rows:
        if len(row) != 2 or not row[0].isdecimal() or not row[1].strip():
            raise ValueError("invalid scanout sample")
        now = int(row[0])
        if first is None:
            first = changed = now
        elif now <= last:
            raise ValueError("scan times must increase")
        elif row[1] != last_id:
            intervals.append(now - changed)
            changed = now
        last, last_id = now, row[1]
        scans += 1
    if scans < 2:
        raise ValueError("need at least two scan samples")
    intervals.sort()

    def percentile(p):
        return intervals[(len(intervals) * p - 1) // 100] / 1e6 if intervals else None

    # A trailing hold is still in progress. Count it in elapsed time and
    # report it separately, since its full duration is unknown.
    slow_count = (len(intervals) + 99) // 100 if len(intervals) >= 100 else 0
    low_fps = slow_count * 1e9 / sum(intervals[-slow_count:]) if slow_count else None
    return dict(scans=scans, duration_ns=last - first, observed_scan_hz=(scans - 1) * 1e9 / (last - first),
                changes=len(intervals), changes_per_second=len(intervals) * 1e9 / (last - first),
                repeated_scans=scans - 1 - len(intervals), trailing_hold_ms=(last - changed) / 1e6,
                change_interval_p50_ms=percentile(50), change_interval_p95_ms=percentile(95),
                change_interval_p99_ms=percentile(99), one_percent_low_fps=low_fps,
                slowest_interval_count=slow_count)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--scanout", type=Path)
    args = parser.parse_args()
    try:
        with args.log.open(errors="replace") as stream:
            report = dict(windows=windows(stream), external_scanout=None)
        if args.scanout:
            with args.scanout.open(newline="") as stream:
                report["external_scanout"] = scanout(stream)
    except (ValueError, OSError, csv.Error) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))
