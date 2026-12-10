// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef TB371FC_GPU_SQE_PROBE_H
#define TB371FC_GPU_SQE_PROBE_H

#include <stdint.h>

/* The mode contract for the default-off tb371fc-gpu-sqe=1 probe. Mode 9 has the
 * cpinit full dump, mode 10 adds the post-IRQ full STAT dump, and mode 11 adds live samples. */
constexpr bool tb371fcSqeInitDumpEnabled(unsigned mode) { return mode >= 10; }
constexpr bool tb371fcSqeLiveSampleEnabled(unsigned mode) { return mode >= 11; }

struct Tb371fcSqeState {
    uint32_t rptr = 0, wptr = 0, rbbm = 0;
    bool operator==(const Tb371fcSqeState &other) const {
        return rptr == other.rptr && wptr == other.wptr && rbbm == other.rbbm;
    }
};

struct Tb371fcSqeSample {
    Tb371fcSqeState before, after;
    uint32_t stat2a = 0, pc = 0, ctrl3b = 0;
    bool idle = false, stable = false, valid = false, control_mapped = false, control_valid = false;
};

struct Tb371fcSqeDump {
    static constexpr unsigned kStatWords = 0x33;
    static constexpr unsigned kDbgSections = 6;
    static constexpr unsigned kDbgWords = 0x80;
    static constexpr uint32_t section(unsigned index) {
        return index == 0 ? 1 : index == 1 ? 2 : index == 2 ? 3 : index == 3 ? 5 : index == 4 ? 6 : 7;
    }

    Tb371fcSqeState before, after;
    uint64_t ib1 = 0;
    uint32_t stat[kStatWords]{};
    uint32_t dbg[kDbgSections][kDbgWords]{};
    bool idle = false, stable = false, valid = false, ucode = false, control_mapped = false;
    int control_section = -1;
};

/* Window implements read32(register)/write32(register, value). Gate implements
 * lock()/unlock(); it must be the same gate used by every CP_RB_WPTR commit.
 * Keeping the whole idle check and indexed access in one gate scope is what
 * prevents a submission from advancing the SQE's shared auto-increment index. */
template <typename Window, typename Gate>
class Tb371fcSqeProbe final {
    Window &window_;
    Gate &gate_;
    int control_section_ = -1;

    static constexpr uint32_t kRptr = 0x806, kWptr = 0x807, kRbbm = 0x210;
    static constexpr uint32_t kStatAddr = 0x908, kStatData = 0x909;
    static constexpr uint32_t kDbgAddr = 0x910, kDbgData = 0x911;
    static constexpr uint32_t kIb1Lo = 0x928, kIb1Hi = 0x929;

    Tb371fcSqeState state() {
        Tb371fcSqeState s;
        s.rptr = window_.read32(kRptr);
        s.wptr = window_.read32(kWptr);
        s.rbbm = window_.read32(kRbbm);
        return s;
    }
    static bool idle(const Tb371fcSqeState &s) {
        return s.rptr == s.wptr && !(s.rbbm & ~1u);
    }
    void recognizeControl(const Tb371fcSqeDump &dump) {
        int found = -1;
        for (unsigned section = 0; section < Tb371fcSqeDump::kDbgSections; ++section) {
            const uint32_t *words = dump.dbg[section];
            if (words[1] != dump.before.rptr || words[0x10] != uint32_t(dump.ib1) ||
                words[0x11] != uint32_t(dump.ib1 >> 32)) continue;
            if (found >= 0) { found = -1; break; }
            found = int(section);
        }
        if (found >= 0) control_section_ = found;
    }

public:
    Tb371fcSqeProbe(Window &window, Gate &gate) : window_(window), gate_(gate) {}

    Tb371fcSqeSample sample() {
        Tb371fcSqeSample sample;
        sample.control_mapped = control_section_ >= 0;
        if (!gate_.lock()) return sample;
        sample.before = state();
        sample.idle = idle(sample.before);
        if (sample.idle) {
            window_.write32(kStatAddr, 0x2a);
            sample.stat2a = window_.read32(kStatData);
            window_.write32(kStatAddr, 0);
            sample.pc = window_.read32(kStatData);
            if (control_section_ >= 0) {
                window_.write32(kDbgAddr, Tb371fcSqeDump::section(control_section_) * 0x1000 + 0x3b);
                sample.ctrl3b = window_.read32(kDbgData);
                sample.control_valid = true;
            }
        }
        sample.after = state();
        sample.stable = sample.before == sample.after;
        sample.valid = sample.idle && sample.stable;
        gate_.unlock();
        return sample;
    }

    Tb371fcSqeDump dump(bool ucode) {
        Tb371fcSqeDump dump;
        dump.control_mapped = control_section_ >= 0;
        if (!gate_.lock()) return dump;
        dump.before = state();
        dump.idle = idle(dump.before);
        if (dump.idle) {
            dump.ib1 = window_.read32(kIb1Lo) | uint64_t(window_.read32(kIb1Hi)) << 32;
            window_.write32(kStatAddr, 0);
            for (unsigned i = 0; i < Tb371fcSqeDump::kStatWords; ++i) dump.stat[i] = window_.read32(kStatData);
            if (ucode) {
                dump.ucode = true;
                for (unsigned section = 0; section < Tb371fcSqeDump::kDbgSections; ++section) {
                    window_.write32(kDbgAddr, Tb371fcSqeDump::section(section) * 0x1000);
                    for (unsigned i = 0; i < Tb371fcSqeDump::kDbgWords; ++i)
                        dump.dbg[section][i] = window_.read32(kDbgData);
                }
            }
        }
        dump.after = state();
        dump.stable = dump.before == dump.after;
        dump.valid = dump.idle && dump.stable;
        if (dump.valid && ucode) {
            control_section_ = -1;
            recognizeControl(dump);
            dump.control_section = control_section_;
            dump.control_mapped = control_section_ >= 0;
        }
        gate_.unlock();
        return dump;
    }
};

#endif
