#!/usr/bin/env python3
"""Host-only fake-window regression for the default-off TB371FC SQE probe."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HEADER = ROOT / "package/Tb371fcGpu/GpuSqeProbe.h"
PROBE = ROOT / "package/Tb371fcGpu/GpuProbe.cpp"
RING = ROOT / "drivers/Adreno650/NativeAdrenoRing.cpp"
DOC = ROOT / "docs/ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md"

CPP = r'''
#include "GpuSqeProbe.h"
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>

struct FakeGate {
    bool held = false;
    bool lock() { if (held) return false; held = true; return true; }
    void unlock() { assert(held); held = false; }
    bool try_lock() { return lock(); }
};

struct FakeWindow {
    std::array<uint32_t, 0x1000> regs{};
    std::array<uint32_t, Tb371fcSqeDump::kStatWords> stat{};
    std::array<std::array<uint32_t, Tb371fcSqeDump::kDbgWords>, 8> dbg{};
    uint32_t stat_selector = 0, dbg_selector = 0;
    bool submit_during_read = false;
    FakeGate *gate = nullptr;

    uint32_t read32(uint32_t reg) {
        if (reg == 0x909) {
            if (submit_during_read && gate && gate->try_lock()) {
                /* A CP_RB_WPTR commit won the race and the SQE advanced to stat[0x2b]. */
                stat_selector = 0x2b;
                regs[0x807] = regs[0x806] + 4;
                gate->unlock();
            }
            return stat[stat_selector++];
        }
        if (reg == 0x911) {
            const uint32_t section = dbg_selector >> 12, offset = dbg_selector & 0xfff;
            ++dbg_selector;
            return offset < dbg[section].size() ? dbg[section][offset] : 0;
        }
        return regs[reg];
    }
    void write32(uint32_t reg, uint32_t value) {
        regs[reg] = value;
        if (reg == 0x908) stat_selector = value;
        if (reg == 0x910) dbg_selector = value;
    }
};

int main() {
    static_assert(!tb371fcSqeInitDumpEnabled(9), "mode 9 must not advertise the second dump");
    static_assert(tb371fcSqeInitDumpEnabled(10), "mode 10 must provide the second dump");
    static_assert(!tb371fcSqeLiveSampleEnabled(10), "mode 10 must not advertise live samples");
    static_assert(tb371fcSqeLiveSampleEnabled(11), "mode 11 must provide live samples");

    /* Old-bug reproducer: without the probe gate the fake submit changes the
     * auto-increment selector before the first DATA read and stat[0x2b] leaks out. */
    {
        FakeGate gate;
        FakeWindow window;
        window.gate = &gate;
        window.regs[0x806] = window.regs[0x807] = 0x40;
        window.regs[0x210] = 1;
        window.stat[0x2a] = 0x2a2a2a2a;
        window.stat[0x2b] = 0x2b2b2b2b;
        window.submit_during_read = true;
        Tb371fcSqeProbe<FakeWindow, FakeGate> probe(window, gate);
        const auto sample = probe.sample();
        assert(sample.valid);
        assert(sample.stat2a == 0x2a2a2a2a);
        assert(sample.before == sample.after);
        assert(!gate.held);
    }

    /* Live rows carry PC and both sides of every pointer/status observation. */
    {
        FakeGate gate;
        FakeWindow window;
        window.regs[0x806] = window.regs[0x807] = 0x80;
        window.regs[0x210] = 1;
        window.stat[0] = 0x12345678;
        window.stat[0x2a] = 0x00040000;
        Tb371fcSqeProbe<FakeWindow, FakeGate> probe(window, gate);
        const auto sample = probe.sample();
        assert(sample.valid && sample.pc == 0x12345678);
        assert(sample.before.rptr == 0x80 && sample.after.rptr == 0x80);
        assert(sample.before.wptr == 0x80 && sample.after.wptr == 0x80);
        assert(sample.before.rbbm == 1 && sample.after.rbbm == 1);
    }

    /* A unique RPTR/IB1 match identifies the control mirror; 0x03b then
     * produces a real time series rather than a single cpinit value. */
    {
        FakeGate gate;
        FakeWindow window;
        window.regs[0x806] = window.regs[0x807] = 0x100;
        window.regs[0x210] = 1;
        window.regs[0x928] = 0x20004000;
        window.regs[0x929] = 0;
        window.stat[0x32] = 0x32323232;
        auto &control = window.dbg[7];
        control[1] = 0x100;
        control[0x10] = 0x20004000;
        control[0x11] = 0;
        control[0x3b] = 1;
        Tb371fcSqeProbe<FakeWindow, FakeGate> probe(window, gate);
        const auto dump = probe.dump(true);
        assert(dump.valid && dump.ucode && dump.control_section == 5);
        assert(dump.stat[0x32] == 0x32323232);
        auto first = probe.sample();
        control[0x3b] = 3;
        auto second = probe.sample();
        control[0x3b] = 0;
        auto third = probe.sample();
        assert(first.control_valid && first.ctrl3b == 1);
        assert(second.control_valid && second.ctrl3b == 3);
        assert(third.control_valid && third.ctrl3b == 0);
        window.regs[0x807] = window.regs[0x806] + 4;
        const auto busy = probe.sample();
        assert(!busy.idle && busy.control_mapped && !busy.control_valid);
    }

    /* No unique match is reported as unmapped, never as proof of unreadability. */
    {
        FakeGate gate;
        FakeWindow window;
        window.regs[0x806] = window.regs[0x807] = 0x100;
        window.regs[0x210] = 1;
        Tb371fcSqeProbe<FakeWindow, FakeGate> probe(window, gate);
        const auto dump = probe.dump(true);
        const auto sample = probe.sample();
        assert(dump.valid && dump.control_section == -1);
        assert(sample.valid && !sample.control_valid);
    }

    std::puts("PASS: SQE fake-window competition, live fields, mode contract and 0x03b series");
}
'''


class SqeProbeTest(unittest.TestCase):
    def test_fake_window_and_integration(self):
        build_root = Path(os.environ.get("TB371FC_HOST_BUILD_DIR", tempfile.gettempdir()))
        build_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="tb371fc-sqe-", dir=build_root) as tmp:
            tmp = Path(tmp)
            source = tmp / "sqe_probe_test.cpp"
            binary = tmp / "sqe_probe_test"
            source.write_text(CPP)
            for standard in ("c++14", "c++17"):
                subprocess.run([
                    os.environ.get("CXX", "c++"), f"-std={standard}", "-Wall", "-Wextra", "-Werror",
                    "-I", str(HEADER.parent), str(source), "-o", str(binary),
                ], check=True)
                subprocess.run([str(binary)], check=True)

        probe = PROBE.read_text()
        ring = RING.read_text()
        doc = DOC.read_text()
        self.assertIn("if (tb371fcSqeInitDumpEnabled(gMode)) sqeDump(\"init\", false);", probe)
        self.assertIn("if (tb371fcSqeLiveSampleEnabled(gMode) && gSqeTrace", probe)
        self.assertNotIn("lastStat", probe)
        self.assertIn("pc %08x rptr %x>%x wptr %x>%x rbbm %08x>%08x ctrl3b", probe)
        self.assertIn("uint32_t(d.ib1 >> 32),\n          uint32_t(d.ib1)", probe)
        self.assertIn("if(!lockIndexedAccess())return kIOReturnNotReady;", ring)
        self.assertIn("unlockIndexedAccess();return kIOReturnSuccess;", ring)
        self.assertIn("模式 9 不承诺第二次转储或 live 采样", doc)
        self.assertNotIn("记为 A650 上不可读", doc)
        self.assertIn("ctrl3b unmapped", doc)


if __name__ == "__main__":
    unittest.main()
