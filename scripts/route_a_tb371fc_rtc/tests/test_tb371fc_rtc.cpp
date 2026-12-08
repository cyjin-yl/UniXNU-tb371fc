/* SPDX-License-Identifier: MIT. Host test suite for the real TB371FC SPMI RTC TU. */
#define XNU_ROUTE_A_TB371FC_RTC 1
#define ROUTE_A_TB371FC_RTC_HOST_TEST 1
#include "../source/route_a_tb371fc_rtc.cpp"
#include <cstdarg>
#include <cstdio>
#include <functional>
#include <iostream>

Tb371fcHostState host;
static HostNode nodes[] = {{0}, {1}, {2}, {3}};
static IOService resources;
static IOService existing;
static const vm_offset_t kVirtBaseStep = 0x100000;

static void require(bool condition, const char *message) {
    if (!condition) throw std::runtime_error(message);
}

void *IOService::operator new(size_t size) noexcept {
    ++host.allocations;
    if (host.failAlloc) return nullptr;
    void *value = std::malloc(size);
    if (value) host.objects.push_back(static_cast<IOService *>(value));
    return value;
}
void IOService::operator delete(void *value) noexcept {
    auto it = std::find(host.objects.begin(), host.objects.end(), value);
    if (it != host.objects.end()) host.objects.erase(it);
    std::free(value);
}
bool IOService::attach(IOService *provider) {
    require(provider == &resources && initialized, "attach lifecycle");
    ++host.attaches;
    attached = !host.failAttach;
    return attached;
}
void IOService::detach(IOService *provider) {
    require(provider == &resources && attached, "detach lifecycle");
    ++host.detaches;
    attached = false;
}
bool IOService::start(IOService *provider) {
    require(provider == &resources && attached, "start lifecycle");
    ++host.starts;
    started = !host.failStart;
    return started;
}
void IOService::registerService(unsigned options) {
    require(started && options == kIOServiceSynchronous && host.published == this,
        "registered backend must be initialized and published");
    ++host.registrations;
}
IOService *IOService::getResourceService() { return host.resources ? &resources : nullptr; }
void IOService::publishResource(const char *key, IOService *value) {
    require(std::strcmp(key, "IORTC") == 0 && value && value->started,
        "only real started backend may be published");
    clock_sec_t seconds = 0;
    clock_usec_t fraction = 99;
    require(RouteATb371fcRTCGetUTC(&seconds, &fraction) && fraction == 0,
        "UTC must work before publication can wake IOKitInitializeTime");
    host.publicationSeconds = seconds;
    ++host.publications;
    if (host.checkNestedInit) host.nestedState = RouteATb371fcRTCInitialize();
    if (!host.failPublish) host.published = value;
}

int SecureDTLookupEntry(DTEntry parent, const char *path, DTEntry *out) {
    require(parent == nullptr, "absolute DT lookup");
    if (std::strcmp(path, "/") == 0 && !host.missingRoot) *out = &nodes[0];
    else if (std::strcmp(path, "/arm-io") == 0 && !host.missingBus) *out = &nodes[1];
    else if (std::strcmp(path, "/arm-io/spmi-pmic-arb@c440000") == 0 && !host.missingSpmi) *out = &nodes[2];
    else if (std::strcmp(path, "/arm-io/spmi-pmic-arb@c440000/pm8150-rtc@6000") == 0 && !host.missingRtc) *out = &nodes[3];
    else return -1;
    return kSuccess;
}
int SecureDTGetProperty(DTEntry node, const char *key, const void **out, unsigned int *size) {
    require(node && node->index < 4, "valid DT entry");
    auto &properties = host.properties[node->index];
    auto it = properties.find(key);
    if (it == properties.end()) return -1;
    *out = it->second.data();
    *size = static_cast<unsigned int>(it->second.size());
    return kSuccess;
}

OSPtr<IOMemoryDescriptor> IOMemoryDescriptor::withPhysicalAddress(
    uint64_t physical, size_t size, unsigned direction) {
    require(direction == kIODirectionInOut && size >= 0x1000 && (size & 0xfff) == 0,
        "page-aligned R/W physical descriptor");
    int idx = static_cast<int>(host.descriptorCreates++);
    if (host.failDescriptorAt == idx) return OSPtr<IOMemoryDescriptor>();
    ++host.liveDescriptors;
    return OSPtr<IOMemoryDescriptor>(new IOMemoryDescriptor(physical, size));
}
void IOMemoryDescriptor::release() {
    require(references > 0, "descriptor ownership");
    ++host.descriptorReleases;
    if (--references == 0) { --host.liveDescriptors; delete this; }
}
OSPtr<IOMemoryMap> IOMemoryDescriptor::map(unsigned options) {
    require(options == kIOMapInhibitCache && host.liveDescriptors > 0,
        "inhibit-cache kernel mapping with live descriptor");
    int idx = static_cast<int>(host.maps++);
    if (host.failMapAt == idx) return OSPtr<IOMemoryMap>();
    unsigned ridx = static_cast<unsigned>(host.regions.size());
    vm_offset_t va = (host.zeroMapAddressAt == idx) ? 0 : (kVirtBaseStep * (ridx + 1));
    vm_size_t len = (host.shortMapAt == idx) ? (length - 1) : length;
    host.regions.push_back({ physical, length, va, true });
    ++host.liveMaps;
    return OSPtr<IOMemoryMap>(new IOMemoryMap(this, ridx, va, len));
}
void IOMemoryMap::release() {
    require(host.liveMaps > 0 && host.liveDescriptors > 0, "map owns live descriptor");
    require(regionIndex < host.regions.size() && host.regions[regionIndex].active, "active map");
    host.regions[regionIndex].active = false;
    ++host.unmaps;
    --host.liveMaps;
    descriptor->release();
    delete this;
}

static const MappedRegion &findActiveRegion(vm_offset_t base, uint32_t offset) {
    for (const auto &r : host.regions) {
        if (r.active && r.virtual_base == base) {
            require(offset + 4 <= r.length && (offset & 3) == 0, "32-bit in-bounds MMIO");
            return r;
        }
    }
    throw std::runtime_error("MMIO on inactive or unknown mapping");
}

static bool pm8150ReadByte(uint32_t ppid, uint8_t reg, uint8_t *out) {
    if (ppid == 0x060) {
        if (reg == 0x46) { *out = host.rtcCtrl; return true; }
        if (reg >= 0x40 && reg <= 0x43) { *out = host.rtcWriteRegs[reg - 0x40]; return true; }
        if (reg >= 0x48 && reg <= 0x4b) {
            *out = static_cast<uint8_t>(host.rtcSeconds >> (8 * (reg - 0x48)));
            return true;
        }
        return false;
    }
    if (ppid == 0x061) {
        if (reg == 0x46) { *out = host.alarmCtrl; return true; }
        if (reg == 0x15 || reg == 0x16) { *out = host.alarmIrqEnabled; return true; }
        if (reg == 0x18) { *out = host.alarmIrqLatched; return true; }
        return false;
    }
    return false;
}

static bool pm8150WriteByte(uint32_t ppid, uint8_t reg, uint8_t val) {
    if (ppid == 0x060) {
        if (reg == 0x46) {
            host.rtcCtrl = val & 0x80U;
            return true;
        }
        if (reg >= 0x40 && reg <= 0x43) {
            /* Faithful to qemu-tb371fc qcom-pm8150-usb.c & Linux rtc-pm8xxx.c:
             * writes to 0x40..0x43 are ignored while RTC_CTRL[7] is enabled,
             * and byte 0x40 commits the 32-bit value. */
            if ((host.rtcCtrl & 0x80U) == 0) {
                host.rtcWriteRegs[reg - 0x40] = val;
                if (reg == 0x40 && !host.ignoreCommit) {
                    uint32_t committed =
                        static_cast<uint32_t>(host.rtcWriteRegs[0]) |
                        (static_cast<uint32_t>(host.rtcWriteRegs[1]) << 8) |
                        (static_cast<uint32_t>(host.rtcWriteRegs[2]) << 16) |
                        (static_cast<uint32_t>(host.rtcWriteRegs[3]) << 24);
                    host.rtcSeconds = committed + (host.tickAtCommit ? 1U : 0U);
                }
            }
            return true;
        }
        return false;
    }
    if (ppid == 0x061) {
        if (reg == 0x46) { host.alarmCtrl = val & 0x80U; return true; }
        if (reg == 0x48) { if (val & 1U) host.alarmIrqRaw = 0; return true; }
        if (reg == 0x14) { host.alarmIrqLatched &= static_cast<uint8_t>(~(val & 2U)); return true; }
        if (reg == 0x16) { host.alarmIrqEnabled &= static_cast<uint8_t>(~(val & 2U)); return true; }
        return false;
    }
    return false;
}

static uint32_t lookupPpid(uint32_t apid) {
    if (apid >= host.arbApids) return 0;
    return (host.arbMap[apid] >> 8) & 0xfffU;
}

uint32_t route_a_tb371fc_rtc_read32(vm_offset_t base, uint32_t offset) {
    const MappedRegion &r = findActiveRegion(base, offset);
    uint64_t pa = r.physical + offset;

    if (pa >= kSpmiCorePA && pa < kSpmiCorePA + kSpmiCoreSize) {
        uint32_t off = static_cast<uint32_t>(pa - kSpmiCorePA);
        if (off == 0x00) return host.arbVersion;
        if (off == 0x04) return host.arbApids;
        if (off >= 0x900 && off < 0x900 + 512 * 4) return host.arbMap[(off - 0x900) / 4];
        throw std::runtime_error("unexpected SPMI core read");
    }
    if (pa >= kSpmiCnfgPA && pa < kSpmiCnfgPA + kSpmiCnfgSize) {
        uint32_t off = static_cast<uint32_t>(pa - kSpmiCnfgPA);
        if (off >= 0x700 && off < 0x700 + 512 * 4) return host.arbOwner[(off - 0x700) / 4];
        throw std::runtime_error("unexpected SPMI cnfg read");
    }
    if (pa >= kSpmiObsrvrPA && pa < kSpmiObsrvrPA + kSpmiObsrvrSize) {
        uint64_t chKey = pa & ~UINT64_C(0x7f);
        uint32_t reg = static_cast<uint32_t>(pa & 0x7f);
        auto &ch = host.channels[chKey];
        if (reg == kArbStatusReg) {
            if (host.forcePollTimeout) return 0;
            if (ch.pollsRemaining > 0) { --ch.pollsRemaining; return 0; }
            return ch.status;
        }
        if (reg == kArbRdata0Reg) return ch.rdata[0];
        if (reg == kArbRdata1Reg) return ch.rdata[1];
        throw std::runtime_error("unexpected SPMI obsrvr read");
    }
    if (pa >= kSpmiChnlsPA && pa < kSpmiChnlsPA + kSpmiChnlsSize) {
        uint64_t chKey = pa & ~UINT64_C(0xffff);
        uint32_t reg = static_cast<uint32_t>(pa & 0xffff);
        auto &ch = host.channels[chKey];
        if (reg == kArbStatusReg) {
            if (host.forcePollTimeout) return 0;
            if (ch.pollsRemaining > 0) { --ch.pollsRemaining; return 0; }
            return ch.status;
        }
        throw std::runtime_error("unexpected SPMI chnls read");
    }
    throw std::runtime_error("read outside SPMI apertures");
}

void route_a_tb371fc_rtc_write32(vm_offset_t base, uint32_t offset, uint32_t value) {
    const MappedRegion &r = findActiveRegion(base, offset);
    uint64_t pa = r.physical + offset;

    if (pa >= kSpmiObsrvrPA && pa < kSpmiObsrvrPA + kSpmiObsrvrSize) {
        uint64_t chKey = pa & ~UINT64_C(0x7f);
        uint32_t reg = static_cast<uint32_t>(pa & 0x7f);
        uint32_t rel = static_cast<uint32_t>(pa - kSpmiObsrvrPA);
        uint32_t ee = rel / kArbObsEeStride;
        uint32_t apid = (rel % kArbObsEeStride) / kArbObsApidStride;
        require(reg == kArbCmdReg && ee == 0, "observer only accepts CMD on EE0");
        uint32_t opcode = value >> 27;
        uint8_t regOff = static_cast<uint8_t>((value >> 4) & 0xffU);
        uint8_t len = static_cast<uint8_t>((value & 7U) + 1U);
        require(opcode == kArbExtReadL && (value & ~0xf8000ff7U) == 0, "valid EXT_READL cmd");
        auto &ch = host.channels[chKey];
        ch.pollsRemaining = host.spmiBusyPolls;
        ch.rdata[0] = ch.rdata[1] = 0;

        int txIndex = host.readTxCount++;
        if (host.forceReadStatus != 0) {
            ch.status = host.forceReadStatus;
            return;
        }
        if (host.failReadAtTx == txIndex) {
            ch.status = kArbStatusDone | 2U; /* FAILURE */
            return;
        }
        uint32_t ppid = lookupPpid(apid);
        uint8_t buf[8] = { 0 };
        bool ok = ppid != 0;
        for (uint8_t i = 0; ok && i < len; ++i) {
            ok = pm8150ReadByte(ppid, static_cast<uint8_t>(regOff + i), &buf[i]);
        }
        if (ppid == 0x060 && regOff == 0x48 && len == 4) {
            if (host.rolloverBounceOnFirstRead) {
                /* First read returns pre-rollover 0x...ff; second read returns +1, then stabilizes. */
                host.rolloverBounceOnFirstRead = false;
                uint32_t pre = host.rtcSeconds;
                for (int i = 0; i < 4; ++i) buf[i] = static_cast<uint8_t>(pre >> (8 * i));
                ++host.rtcSeconds;
            } else if (host.tickOnSecondRead) {
                host.tickOnSecondRead = false;
                ++host.rtcSeconds;
            }
        }
        if (!ok) {
            ch.status = kArbStatusDone | 2U;
            return;
        }
        ch.rdata[0] = static_cast<uint32_t>(buf[0]) | (static_cast<uint32_t>(buf[1]) << 8) |
                      (static_cast<uint32_t>(buf[2]) << 16) | (static_cast<uint32_t>(buf[3]) << 24);
        ch.rdata[1] = static_cast<uint32_t>(buf[4]) | (static_cast<uint32_t>(buf[5]) << 8) |
                      (static_cast<uint32_t>(buf[6]) << 16) | (static_cast<uint32_t>(buf[7]) << 24);
        ch.status = kArbStatusDone;
        SpmiTxRecord rec{false, apid, regOff, len, {}};
        std::memcpy(rec.data, buf, 8);
        host.spmiLog.push_back(rec);
        return;
    }

    if (pa >= kSpmiChnlsPA && pa < kSpmiChnlsPA + kSpmiChnlsSize) {
        uint64_t chKey = pa & ~UINT64_C(0xffff);
        uint32_t reg = static_cast<uint32_t>(pa & 0xffff);
        uint32_t apid = static_cast<uint32_t>((pa - kSpmiChnlsPA) / kArbChnlStride);
        auto &ch = host.channels[chKey];
        if (reg == kArbWdata0Reg) { ch.wdata[0] = value; return; }
        if (reg == kArbWdata1Reg) { ch.wdata[1] = value; return; }
        require(reg == kArbCmdReg, "chnls only accepts WDATA0/WDATA1/CMD");
        uint32_t opcode = value >> 27;
        uint8_t regOff = static_cast<uint8_t>((value >> 4) & 0xffU);
        uint8_t len = static_cast<uint8_t>((value & 7U) + 1U);
        require(opcode == kArbExtWriteL && (value & ~0xf8000ff7U) == 0, "valid EXT_WRITEL cmd");
        ch.pollsRemaining = host.spmiBusyPolls;

        int txIndex = host.writeTxCount++;
        if (host.forceWriteStatus != 0) {
            ch.status = host.forceWriteStatus;
            return;
        }
        if (host.failWriteAtTx == txIndex) {
            ch.status = kArbStatusDone | 2U;
            return;
        }
        if (apid >= host.arbApids || host.arbOwner[apid] != 0) {
            ch.status = kArbStatusDone | 4U; /* DENIED */
            return;
        }
        uint32_t ppid = lookupPpid(apid);
        uint8_t buf[8] = { 0 };
        for (uint8_t i = 0; i < 4; ++i) {
            buf[i] = static_cast<uint8_t>(ch.wdata[0] >> (8 * i));
            buf[i + 4] = static_cast<uint8_t>(ch.wdata[1] >> (8 * i));
        }
        bool ok = ppid != 0;
        for (uint8_t i = 0; ok && i < len; ++i) {
            ok = pm8150WriteByte(ppid, static_cast<uint8_t>(regOff + i), buf[i]);
        }
        ch.status = ok ? kArbStatusDone : (kArbStatusDone | 2U);
        if (ok) {
            SpmiTxRecord rec{true, apid, regOff, len, {}};
            std::memcpy(rec.data, buf, 8);
            host.spmiLog.push_back(rec);
        }
        return;
    }
    throw std::runtime_error("write outside SPMI channels");
}

void IOLog(const char *format, ...) {
    char text[256];
    va_list ap;
    va_start(ap, format);
    std::vsnprintf(text, sizeof(text), format, ap);
    va_end(ap);
    host.logs.emplace_back(text);
}

static void setPropBytes(unsigned node, const char *key, const void *data, size_t len) {
    const auto *p = static_cast<const unsigned char *>(data);
    host.properties[node][key] = std::vector<unsigned char>(p, p + len);
}

static void setU32Prop(unsigned node, const char *key, uint32_t v) {
    unsigned char b[4] = {
        static_cast<unsigned char>(v),
        static_cast<unsigned char>(v >> 8),
        static_cast<unsigned char>(v >> 16),
        static_cast<unsigned char>(v >> 24),
    };
    setPropBytes(node, key, b, 4);
}

static void setU64VecProp(unsigned node, const char *key, std::initializer_list<uint64_t> vals) {
    std::vector<unsigned char> buf;
    for (uint64_t v : vals) {
        for (unsigned i = 0; i < 8; ++i) buf.push_back(static_cast<unsigned char>(v >> (8 * i)));
    }
    host.properties[node][key] = std::move(buf);
}

static void resetFixture() {
    if (tb371fc_rtc_obs_map) { tb371fc_rtc_obs_map->release(); tb371fc_rtc_obs_map = nullptr; }
    if (tb371fc_rtc_chnl_map) { tb371fc_rtc_chnl_map->release(); tb371fc_rtc_chnl_map = nullptr; }
    while (!host.objects.empty()) delete host.objects.back();
    host = Tb371fcHostState{};
    route_a_tb371fc_rtc_state = RA_TB371FC_RTC_NOT_ATTEMPTED;
    route_a_tb371fc_rtc_last_error = RA_TB371FC_RTC_ERROR_NONE;
    route_a_tb371fc_rtc_apid = 0xffffffffU;
    route_a_tb371fc_rtc_alarm_apid = 0xffffffffU;
    route_a_tb371fc_rtc_initial_seconds = 0;
    route_a_tb371fc_rtc_publication_count = 0;
    route_a_tb371fc_rtc_obs_mmio = 0;
    route_a_tb371fc_rtc_chnl_mmio = 0;
    tb371fc_rtc_ready = 0;
    tb371fc_rtc_backend = nullptr;
    tb371fc_rtc_obs_channel_offset = 0;

    static const char rootCompat[] = "K114cAP\0lenovo,tb371fc\0qcom,sm8250";
    static const char busType[] = "qcom,sm8250";
    static const char spmiCompat[] = "qcom,spmi-pmic-arb";
    static const char rtcCompat[] = "qcom,pm8941-rtc\0qcom,pm8150-rtc";

    setPropBytes(0, "compatible", rootCompat, sizeof(rootCompat));
    setPropBytes(1, "device_type", busType, sizeof(busType));
    setU64VecProp(1, "ranges", { 0, kSocBase, kSocSpan });
    setPropBytes(2, "compatible", spmiCompat, sizeof(spmiCompat));
    setU32Prop(2, "qcom,ee", 0);
    setU64VecProp(2, "reg", {
        kSpmiCorePA - kSocBase, kSpmiCoreSize,
        kSpmiChnlsPA - kSocBase, kSpmiChnlsSize,
        kSpmiObsrvrPA - kSocBase, kSpmiObsrvrSize,
        kSpmiCnfgPA - kSocBase, kSpmiCnfgSize,
    });
    setPropBytes(3, "compatible", rtcCompat, sizeof(rtcCompat));
    setU32Prop(3, "spmi-sid", 0);
    setU64VecProp(3, "reg", { 0x6000, 0x100, 0x6100, 0x100 });

    /* Match qemu-tb371fc qcom-spmi-pmic-arb.c reference APID table: APID 6 = 0x060, APID 7 = 0x061. */
    host.arbMap[0] = (0x001U << 8);
    host.arbMap[6] = (0x060U << 8);
    host.arbMap[7] = (0x061U << 8) | (1U << 24);
    host.arbOwner[6] = 0;
    host.arbOwner[7] = 0;
}

static void checkLeaksOnFailure() {
    require(host.liveMaps == 0 && host.liveDescriptors == 0, "all mappings/descriptors released on failure");
    require(host.objects.empty(), "all IOService instances released on failure");
    require(host.published == nullptr, "IORTC not published on failure");
    require(route_a_tb371fc_rtc_publication_count == 0, "publication count remains 0 on failure");
}

int main() {
    unsigned passed = 0;
    auto test = [&](const char *name, const std::function<void()> &fn) {
        resetFixture();
        try {
            fn();
            ++passed;
        } catch (const std::exception &e) {
            std::cerr << "FAIL [" << name << "]: " << e.what() << "\n";
            std::exit(1);
        }
    };

    test("01_full_init_get_set_lifecycle", [] {
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_READY, "init ready");
        require(route_a_tb371fc_rtc_state == RA_TB371FC_RTC_READY, "state ready");
        require(route_a_tb371fc_rtc_apid == 6 && route_a_tb371fc_rtc_alarm_apid == 7, "discovered APIDs");
        require(route_a_tb371fc_rtc_initial_seconds == 1796736000U, "initial seconds");
        require(route_a_tb371fc_rtc_publication_count == 1, "published once");
        require(host.publicationSeconds == 1796736000U, "getter worked inside publishResource");
        require(host.alarmCtrl == 0 && host.alarmIrqRaw == 0 &&
                host.alarmIrqEnabled == 0 && host.alarmIrqLatched == 0,
                "alarm disabled, cleared and masked");
        /* Transient core, cnfg, and alarm mappings unmapped; only runtime obs + chnl remain live. */
        require(host.liveMaps == 2 && host.liveDescriptors == 2, "only 2 runtime page mappings retained");
        require(host.unmaps == 3 && host.maps == 5, "transient discovery/alarm mappings unmapped");

        clock_sec_t s = 0;
        clock_usec_t u = 123;
        require(RouteATb371fcRTCGetUTC(&s, &u) && s == 1796736000U && u == 0, "live UTC read");

        /* Test PM8150 commit protocol: halt -> write 0x41..0x43 -> commit 0x40 -> re-enable. */
        require(RouteATb371fcRTCSetUTC(1800001234ULL, 500000U), "set UTC routed");
        require(route_a_tb371fc_rtc_last_error == RA_TB371FC_RTC_ERROR_NONE, "set UTC succeeded");
        require(host.rtcSeconds == 1800001234U && host.rtcCtrl == 0x80U, "hardware committed & re-enabled");
        require(RouteATb371fcRTCGetUTC(&s, &u) && s == 1800001234U && u == 0, "updated UTC readback");
    });

    test("02_high_apid_cross_page_observer_mapping", [] {
        /* Place RTC at APID 200 (obsrvr offset 200 * 0x80 = 0x6400 -> page +0x6000, in-page +0x400). */
        host.arbMap[6] = 0;
        host.arbMap[7] = 0;
        host.arbMap[200] = (0x060U << 8);
        host.arbMap[315] = (0x061U << 8) | (1U << 24);
        host.arbOwner[200] = 0;
        host.arbOwner[315] = 0;
        host.rtcSeconds = 0; /* Epoch zero is valid! */
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_READY, "high APID init");
        require(route_a_tb371fc_rtc_apid == 200 && route_a_tb371fc_rtc_alarm_apid == 315, "high APIDs");
        require(route_a_tb371fc_rtc_initial_seconds == 0, "epoch zero valid");
        clock_sec_t s = 99;
        clock_usec_t u = 99;
        require(RouteATb371fcRTCGetUTC(&s, &u) && s == 0 && u == 0, "epoch zero read");
    });

    test("03_write_sequence_order_strictly_halt_upper_lsb_enable", [] {
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_READY, "init");
        host.spmiLog.clear();
        require(RouteATb371fcRTCSetUTC(0x11223344ULL, 0), "set");
        require(route_a_tb371fc_rtc_last_error == RA_TB371FC_RTC_ERROR_NONE, "no error");
        /* Expected writes: 0x46=0x00, 0x41=[0x33,0x22,0x11], 0x40=[0x44], 0x46=0x80 */
        std::vector<SpmiTxRecord> writes;
        for (const auto &r : host.spmiLog) if (r.is_write) writes.push_back(r);
        require(writes.size() == 4, "exact 4 SPMI write transactions");
        require(writes[0].reg_offset == 0x46 && writes[0].len == 1 && writes[0].data[0] == 0x00, "1: halt");
        require(writes[1].reg_offset == 0x41 && writes[1].len == 3 &&
                writes[1].data[0] == 0x33 && writes[1].data[1] == 0x22 && writes[1].data[2] == 0x11,
                "2: upper 3 bytes");
        require(writes[2].reg_offset == 0x40 && writes[2].len == 1 && writes[2].data[0] == 0x44, "3: lsb commit");
        require(writes[3].reg_offset == 0x46 && writes[3].len == 1 && writes[3].data[0] == 0x80, "4: re-enable");
    });

    test("04_set_utc_wrap_32bit_boundary_and_next_second", [] {
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_READY, "init");
        host.tickAtCommit = true;
        require(RouteATb371fcRTCSetUTC(0xffffffffULL, 999999U), "set max u32 with tick wrap");
        require(route_a_tb371fc_rtc_last_error == RA_TB371FC_RTC_ERROR_NONE, "wrap to 0 accepted");
        require(host.rtcSeconds == 0U, "32-bit wrapped to 0");
    });

    test("05_rollover_safe_double_read_handles_tick_and_low_byte_ff_wrap", [] {
        host.rtcSeconds = 0x100000ffU;
        host.rolloverBounceOnFirstRead = true;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_READY, "init with ff rollover");
        require(route_a_tb371fc_rtc_initial_seconds == 0x10000100U, "stabilized after ff rollover");

        host.rtcSeconds = 0x20000010U;
        host.tickOnSecondRead = true;
        clock_sec_t s = 0; clock_usec_t u = 1;
        require(RouteATb371fcRTCGetUTC(&s, &u) && s == 0x20000011U && u == 0, "clean tick tolerated");
    });

    test("06_reject_unrelated_board_and_missing_nodes", [] {
        static const char virtCompat[] = "arm,virt";
        setPropBytes(0, "compatible", virtCompat, sizeof(virtCompat));
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_NOT_THIS_BOARD, "reject wrong board");
        checkLeaksOnFailure();

        resetFixture();
        host.missingRoot = true;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_NOT_THIS_BOARD, "missing root");
        checkLeaksOnFailure();

        resetFixture();
        host.missingBus = true;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_BAD_DEVICE_TREE, "missing arm-io");
        checkLeaksOnFailure();

        resetFixture();
        host.missingSpmi = true;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_NO_DEVICE, "missing spmi");
        checkLeaksOnFailure();

        resetFixture();
        host.missingRtc = true;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_NO_DEVICE, "missing rtc child");
        checkLeaksOnFailure();
    });

    test("07_reject_malformed_adt_properties", [] {
        /* Bad compatible without trailing NUL */
        const char badCompat[] = { 'l','e','n','o','v','o',',','t','b','3','7','1','f','c' };
        setPropBytes(0, "compatible", badCompat, sizeof(badCompat));
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_NOT_THIS_BOARD, "unterminated compat");

        resetFixture();
        setU64VecProp(1, "ranges", { 0, 0x08000000ULL, 0x04000000ULL });
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_BAD_DEVICE_TREE, "wrong ranges");

        resetFixture();
        setU32Prop(2, "qcom,ee", 1);
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_BAD_DEVICE_TREE, "wrong EE");

        resetFixture();
        setU64VecProp(2, "reg", { kSpmiCorePA - kSocBase, kSpmiCoreSize }); /* truncated 1 aperture */
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_BAD_DEVICE_TREE, "truncated reg");

        resetFixture();
        setU32Prop(3, "spmi-sid", 2);
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_BAD_DEVICE_TREE, "wrong SID");

        resetFixture();
        setU64VecProp(3, "reg", { 0x6000, 0x100, 0x6200, 0x100 });
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_BAD_DEVICE_TREE, "wrong alarm base");
    });

    test("08_reject_arbiter_version_duplicate_missing_ownership", [] {
        host.arbVersion = 0x20000000U;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_BAD_ARBITER, "wrong version");
        checkLeaksOnFailure();

        resetFixture();
        host.arbApids = 513U;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_BAD_ARBITER, "apids out of bounds");
        checkLeaksOnFailure();

        resetFixture();
        host.arbMap[20] = (0x060U << 8); /* duplicate PPID 0x060 */
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_BAD_ARBITER, "duplicate RTC PPID");
        checkLeaksOnFailure();

        resetFixture();
        host.arbMap[6] = 0; /* missing RTC PPID */
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_APID_NOT_FOUND, "missing RTC APID");
        checkLeaksOnFailure();

        resetFixture();
        host.arbMap[7] = 0; /* missing alarm PPID */
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_APID_NOT_FOUND, "missing alarm APID");
        checkLeaksOnFailure();

        resetFixture();
        host.arbOwner[6] = 1; /* owned by TZ/MODEM EE1 */
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_OWNERSHIP_MISMATCH, "RTC ownership mismatch");
        checkLeaksOnFailure();

        resetFixture();
        host.arbOwner[7] = 2;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_OWNERSHIP_MISMATCH, "alarm ownership mismatch");
        checkLeaksOnFailure();
    });

    test("09_fail_closed_when_rtc_disabled_or_spmi_fails", [] {
        host.rtcCtrl = 0x00U;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_DISABLED, "fail closed when disabled");
        checkLeaksOnFailure();

        resetFixture();
        host.forceReadStatus = kArbStatusDone | 2U;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_SPMI_IO_FAILED, "SPMI read failure");
        checkLeaksOnFailure();

        resetFixture();
        host.forcePollTimeout = true;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_SPMI_IO_FAILED, "SPMI poll timeout");
        checkLeaksOnFailure();

        resetFixture();
        host.failWriteAtTx = 2; /* alarm mask write fails */
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_SPMI_IO_FAILED, "alarm write failure");
        checkLeaksOnFailure();
    });

    test("10_mapping_and_ioservice_failure_cleanup", [] {
        for (int i = 0; i < 5; ++i) {
            resetFixture();
            host.failDescriptorAt = i;
            require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_MAP_FAILED, "fail descriptor");
            checkLeaksOnFailure();

            resetFixture();
            host.failMapAt = i;
            require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_MAP_FAILED, "fail map");
            checkLeaksOnFailure();

            resetFixture();
            host.zeroMapAddressAt = i;
            require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_MAP_FAILED, "zero VA");
            checkLeaksOnFailure();

            resetFixture();
            host.shortMapAt = i;
            require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_MAP_FAILED, "short map");
            checkLeaksOnFailure();
        }

        resetFixture(); host.resources = false;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_NO_RESOURCES, "no resources");
        checkLeaksOnFailure();

        resetFixture(); host.published = &existing;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_EXISTING_RESOURCE, "existing IORTC");
        require(host.published == &existing && host.liveMaps == 0, "preserve existing IORTC");

        resetFixture(); host.failAlloc = true;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_CREATE_FAILED, "alloc fail");
        checkLeaksOnFailure();

        resetFixture(); host.failInit = true;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_CREATE_FAILED, "init fail");
        checkLeaksOnFailure();

        resetFixture(); host.failProperty = true;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_CREATE_FAILED, "prop fail");
        checkLeaksOnFailure();

        resetFixture(); host.failAttach = true;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_ATTACH_FAILED, "attach fail");
        checkLeaksOnFailure();

        resetFixture(); host.failStart = true;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_START_FAILED, "start fail");
        checkLeaksOnFailure();
    });

    test("11_reentrancy_and_publish_failure_retention", [] {
        host.checkNestedInit = true;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_READY, "outer ready");
        require(host.nestedState == RA_TB371FC_RTC_INITIALIZING, "nested saw initializing");
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_READY, "second call idempotent");
        require(host.publications == 1 && host.maps == 5, "no duplicate map or publish");

        resetFixture();
        host.failPublish = true;
        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_PUBLISH_FAILED, "publish failed");
        require(host.published == nullptr && host.liveMaps == 2, "retains working maps for concurrent readers");
        clock_sec_t s = 0; clock_usec_t u = 1;
        require(RouteATb371fcRTCGetUTC(&s, &u) && s == 1796736000U && u == 0, "reader remains valid");
    });

    test("12_runtime_getter_and_setter_validation_errors", [] {
        clock_sec_t s = 0; clock_usec_t u = 0;
        require(!RouteATb371fcRTCGetUTC(&s, &u) &&
                route_a_tb371fc_rtc_last_error == RA_TB371FC_RTC_ERROR_NOT_READY, "get before init");
        require(!RouteATb371fcRTCSetUTC(100, 0) &&
                route_a_tb371fc_rtc_last_error == RA_TB371FC_RTC_ERROR_NOT_READY, "set before init");

        require(RouteATb371fcRTCInitialize() == RA_TB371FC_RTC_READY, "init");
        require(!RouteATb371fcRTCGetUTC(nullptr, &u) &&
                route_a_tb371fc_rtc_last_error == RA_TB371FC_RTC_ERROR_ARGUMENT, "null secs");
        require(!RouteATb371fcRTCGetUTC(&s, nullptr) &&
                route_a_tb371fc_rtc_last_error == RA_TB371FC_RTC_ERROR_ARGUMENT, "null usecs");

        /* Out-of-range fraction and seconds are consumed (true) with error recorded and zero SPMI writes. */
        host.spmiLog.clear();
        require(RouteATb371fcRTCSetUTC(100, 1000000U) &&
                route_a_tb371fc_rtc_last_error == RA_TB371FC_RTC_ERROR_ARGUMENT, "bad usecs");
        require(RouteATb371fcRTCSetUTC(0x100000000ULL, 0) &&
                route_a_tb371fc_rtc_last_error == RA_TB371FC_RTC_ERROR_SECONDS_RANGE, "overflow secs");
        require(host.spmiLog.empty(), "rejected setter performed no hardware writes");

        /* Readback mismatch */
        host.ignoreCommit = true;
        require(RouteATb371fcRTCSetUTC(123456789ULL, 0) &&
                route_a_tb371fc_rtc_last_error == RA_TB371FC_RTC_ERROR_WRITE_READBACK, "readback mismatch");
        host.ignoreCommit = false;

        /* Runtime SPMI failure */
        host.forceReadStatus = kArbStatusDone | 8U; /* DROPPED */
        require(!RouteATb371fcRTCGetUTC(&s, &u) &&
                route_a_tb371fc_rtc_last_error == RA_TB371FC_RTC_ERROR_SPMI_IO, "runtime read error");
    });

    resetFixture();
    std::cout << "{\"passed\": " << passed << ", \"scope\": \"host_unit_tests_not_guest_boot\"}\n";
    return 0;
}
