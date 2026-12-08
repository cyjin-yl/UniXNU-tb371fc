/*
 * Copyright (c) 2026 Route A contributors.
 * SPDX-License-Identifier: MIT
 *
 * UTC clock backend for the Lenovo TB371FC / SM8250 PM8150 SPMI RTC
 * (PPID 0x060 RTC_RW, PPID 0x061 RTC_ALARM behind Qualcomm SPMI PMIC
 * Arbiter v5).
 *
 * Publishes an initialized IOService as the IORTC resource only after strict
 * ADT validation, SPMI v5 arbiter discovery, ownership checks, RTC enable
 * verification, alarm masking/clearing, and an initial rollover-safe UTC
 * counter read succeed. Does not shorten XNU's 30-second IORTC wait, does
 * not fabricate time if the hardware RTC is disabled, and does not implement
 * alarm interrupts.
 */
#if defined(XNU_ROUTE_A_TB371FC_RTC) && XNU_ROUTE_A_TB371FC_RTC

#if defined(ROUTE_A_TB371FC_RTC_HOST_TEST)
#include "tb371fc_rtc_xnu_shim.h"
#else
#ifndef IOKIT_ENABLE_SHARED_PTR
#define IOKIT_ENABLE_SHARED_PTR 1
#endif
#include <IOKit/IOService.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <pexpert/device_tree.h>
#endif

enum RouteATb371fcRtcInitState {
    RA_TB371FC_RTC_NOT_ATTEMPTED = 0,
    RA_TB371FC_RTC_INITIALIZING = 1,
    RA_TB371FC_RTC_READY = 2,
    RA_TB371FC_RTC_NOT_THIS_BOARD = 3,
    RA_TB371FC_RTC_NO_DEVICE = 4,
    RA_TB371FC_RTC_BAD_DEVICE_TREE = 5,
    RA_TB371FC_RTC_NO_RESOURCES = 6,
    RA_TB371FC_RTC_EXISTING_RESOURCE = 7,
    RA_TB371FC_RTC_MAP_FAILED = 8,
    RA_TB371FC_RTC_BAD_ARBITER = 9,
    RA_TB371FC_RTC_APID_NOT_FOUND = 10,
    RA_TB371FC_RTC_OWNERSHIP_MISMATCH = 11,
    RA_TB371FC_RTC_SPMI_IO_FAILED = 12,
    RA_TB371FC_RTC_DISABLED = 13,
    RA_TB371FC_RTC_CREATE_FAILED = 14,
    RA_TB371FC_RTC_ATTACH_FAILED = 15,
    RA_TB371FC_RTC_START_FAILED = 16,
    RA_TB371FC_RTC_PUBLISH_FAILED = 17,
};

enum RouteATb371fcRtcError {
    RA_TB371FC_RTC_ERROR_NONE = 0,
    RA_TB371FC_RTC_ERROR_NOT_READY = 1,
    RA_TB371FC_RTC_ERROR_ARGUMENT = 2,
    RA_TB371FC_RTC_ERROR_SECONDS_RANGE = 3,
    RA_TB371FC_RTC_ERROR_SPMI_IO = 4,
    RA_TB371FC_RTC_ERROR_WRITE_READBACK = 5,
};

extern "C" {
volatile uint32_t route_a_tb371fc_rtc_state = RA_TB371FC_RTC_NOT_ATTEMPTED;
volatile uint32_t route_a_tb371fc_rtc_last_error = RA_TB371FC_RTC_ERROR_NONE;
volatile uint32_t route_a_tb371fc_rtc_apid = 0xffffffffU;
volatile uint32_t route_a_tb371fc_rtc_alarm_apid = 0xffffffffU;
volatile uint32_t route_a_tb371fc_rtc_initial_seconds = 0;
volatile uint32_t route_a_tb371fc_rtc_publication_count = 0;
volatile vm_offset_t route_a_tb371fc_rtc_obs_mmio = 0;
volatile vm_offset_t route_a_tb371fc_rtc_chnl_mmio = 0;
}

/* SM8250 / TB371FC SPMI PMIC Arbiter v5 fixed board contract. */
static const uint64_t kSocBase = 0x00100000ULL;
static const uint64_t kSocSpan = 0x17f00000ULL;
static const uint64_t kSpmiCorePA = 0x0c440000ULL;
static const uint64_t kSpmiCoreSize = 0x1100ULL;
static const uint64_t kSpmiChnlsPA = 0x0c600000ULL;
static const uint64_t kSpmiChnlsSize = 0x2000000ULL;
static const uint64_t kSpmiObsrvrPA = 0x0e600000ULL;
static const uint64_t kSpmiObsrvrSize = 0x100000ULL;
static const uint64_t kSpmiCnfgPA = 0x0c40a000ULL;
static const uint64_t kSpmiCnfgSize = 0x26000ULL;
static const uint32_t kSpmiAppsEE = 0U;

static const vm_size_t kPageSize = 0x1000;
static const vm_size_t kCoreMapSize = 0x2000;

/* SPMI PMIC Arbiter v5 registers and opcodes. */
static const uint32_t kArbVersionOffset = 0x000U;
static const uint32_t kArbVersionV5 = 0x50000000U;
static const uint32_t kArbApidsOffset = 0x004U;
static const uint32_t kArbMaxApids = 512U;
static const uint32_t kArbMapBase = 0x900U;
static const uint32_t kArbOwnerBase = 0x700U;
static const uint32_t kArbChnlStride = 0x10000U;
static const uint32_t kArbObsEeStride = 0x10000U;
static const uint32_t kArbObsApidStride = 0x80U;

static const uint32_t kArbCmdReg = 0x00U;
static const uint32_t kArbStatusReg = 0x08U;
static const uint32_t kArbWdata0Reg = 0x10U;
static const uint32_t kArbWdata1Reg = 0x14U;
static const uint32_t kArbRdata0Reg = 0x18U;
static const uint32_t kArbRdata1Reg = 0x1cU;

static const uint32_t kArbStatusDone = 1U;
static const uint32_t kArbExtWriteL = 0U;
static const uint32_t kArbExtReadL = 1U;
static const uint32_t kSpmiPollLimit = 65536U;

/* PM8150 RTC_RW (PPID 0x060) & RTC_ALARM (PPID 0x061) registers. */
static const uint64_t kPm8150RtcRwBase = 0x6000ULL;
static const uint64_t kPm8150RtcAlarmBase = 0x6100ULL;
static const uint64_t kPm8150RtcSpan = 0x100ULL;
static const uint32_t kPm8150RtcPpid = 0x060U;
static const uint32_t kPm8150AlarmPpid = 0x061U;

static const uint8_t kRtcWriteData = 0x40U;
static const uint8_t kRtcCtrl = 0x46U;
static const uint8_t kRtcCtrlEnable = 0x80U;
static const uint8_t kRtcReadData = 0x48U;
static const uint8_t kAlarmIrqLatchedClr = 0x14U;
static const uint8_t kAlarmIrqEnClr = 0x16U;
static const uint8_t kAlarmCtrl = 0x46U;
static const uint8_t kAlarmClear = 0x48U;
static const uint8_t kAlarmIrqBit = 0x02U;

static uint32_t tb371fc_rtc_ready;
static IOService *tb371fc_rtc_backend;
static IOMemoryMap *tb371fc_rtc_obs_map;
static IOMemoryMap *tb371fc_rtc_chnl_map;
static uint32_t tb371fc_rtc_obs_channel_offset;

#if !defined(ROUTE_A_TB371FC_RTC_HOST_TEST)
static uint32_t
route_a_tb371fc_rtc_read32(vm_offset_t base, uint32_t offset)
{
    __asm__ volatile("dmb sy" ::: "memory");
    uint32_t value = *(volatile uint32_t *)(base + offset);
    __asm__ volatile("dmb sy" ::: "memory");
    return value;
}

static void
route_a_tb371fc_rtc_write32(vm_offset_t base, uint32_t offset, uint32_t value)
{
    __asm__ volatile("dmb sy" ::: "memory");
    *(volatile uint32_t *)(base + offset) = value;
    __asm__ volatile("dmb sy" ::: "memory");
}
#endif

static bool
tb371fc_prop_equals(DTEntry entry, const char *name,
    const char *expected, unsigned int expected_size)
{
    const void *value = NULL;
    unsigned int size = 0;
    if (SecureDTGetProperty(entry, name, &value, &size) != kSuccess ||
        value == NULL || size != expected_size) {
        return false;
    }
    const unsigned char *bytes = (const unsigned char *)value;
    for (unsigned int i = 0; i < size; ++i) {
        if (bytes[i] != (unsigned char)expected[i]) {
            return false;
        }
    }
    return true;
}

static bool
tb371fc_prop_strlist_contains(DTEntry entry, const char *name,
    const char *needle, unsigned int needle_len)
{
    const void *value = NULL;
    unsigned int size = 0;
    if (SecureDTGetProperty(entry, name, &value, &size) != kSuccess ||
        value == NULL || size == 0) {
        return false;
    }
    const unsigned char *bytes = (const unsigned char *)value;
    if (bytes[size - 1] != 0) {
        return false;
    }
    unsigned int pos = 0;
    while (pos < size) {
        unsigned int end = pos;
        while (end < size && bytes[end] != 0) {
            ++end;
        }
        if (end - pos == needle_len) {
            bool match = true;
            for (unsigned int i = 0; i < needle_len; ++i) {
                if (bytes[pos + i] != (unsigned char)needle[i]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                return true;
            }
        }
        pos = end + 1;
    }
    return false;
}

static uint32_t
tb371fc_read_le32(const unsigned char *bytes)
{
    return (uint32_t)bytes[0] |
           ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) |
           ((uint32_t)bytes[3] << 24);
}

static uint64_t
tb371fc_read_le64(const unsigned char *bytes)
{
    uint64_t value = 0;
    for (unsigned int i = 0; i < 8; ++i) {
        value |= (uint64_t)bytes[i] << (8 * i);
    }
    return value;
}

static bool
tb371fc_resolve_spmi_apertures(DTEntry bus, DTEntry spmi, uint32_t *out_ee)
{
    const void *ranges = NULL;
    const void *reg = NULL;
    const void *ee_raw = NULL;
    unsigned int ranges_size = 0, reg_size = 0, ee_size = 0;
    if (SecureDTGetProperty(bus, "ranges", &ranges, &ranges_size) != kSuccess ||
        SecureDTGetProperty(spmi, "reg", &reg, &reg_size) != kSuccess ||
        SecureDTGetProperty(spmi, "qcom,ee", &ee_raw, &ee_size) != kSuccess ||
        ranges == NULL || reg == NULL || ee_raw == NULL ||
        ranges_size != 24 || reg_size != 64 || ee_size != 4) {
        return false;
    }
    const unsigned char *w = (const unsigned char *)ranges;
    uint64_t child = tb371fc_read_le64(w);
    uint64_t parent = tb371fc_read_le64(w + 8);
    uint64_t span = tb371fc_read_le64(w + 16);
    if (child != 0 || parent != kSocBase || span != kSocSpan) {
        return false;
    }
    uint32_t ee = tb371fc_read_le32((const unsigned char *)ee_raw);
    if (ee != kSpmiAppsEE) {
        return false;
    }
    static const struct {
        uint64_t pa;
        uint64_t size;
    } expected[4] = {
        { kSpmiCorePA, kSpmiCoreSize },
        { kSpmiChnlsPA, kSpmiChnlsSize },
        { kSpmiObsrvrPA, kSpmiObsrvrSize },
        { kSpmiCnfgPA, kSpmiCnfgSize },
    };
    const unsigned char *r = (const unsigned char *)reg;
    for (unsigned int i = 0; i < 4; ++i) {
        uint64_t addr = tb371fc_read_le64(r + i * 16);
        uint64_t sz = tb371fc_read_le64(r + i * 16 + 8);
        if (addr < child || sz == 0 || sz > span) {
            return false;
        }
        uint64_t disp = addr - child;
        if (disp > span - sz || parent > 0xffffffffffffffffULL - disp) {
            return false;
        }
        uint64_t resolved = parent + disp;
        if (resolved != expected[i].pa || sz != expected[i].size) {
            return false;
        }
    }
    *out_ee = ee;
    return true;
}

static bool
tb371fc_validate_rtc_child(DTEntry rtc, uint32_t *out_rtc_ppid,
    uint32_t *out_alarm_ppid)
{
    static const char compat[] = "qcom,pm8941-rtc\0qcom,pm8150-rtc";
    const void *sid_raw = NULL;
    const void *reg_raw = NULL;
    unsigned int sid_size = 0, reg_size = 0;
    if (!tb371fc_prop_equals(rtc, "compatible", compat, sizeof(compat)) ||
        SecureDTGetProperty(rtc, "spmi-sid", &sid_raw, &sid_size) != kSuccess ||
        SecureDTGetProperty(rtc, "reg", &reg_raw, &reg_size) != kSuccess ||
        sid_raw == NULL || reg_raw == NULL ||
        sid_size != 4 || reg_size != 32) {
        return false;
    }
    uint32_t sid = tb371fc_read_le32((const unsigned char *)sid_raw);
    const unsigned char *r = (const unsigned char *)reg_raw;
    uint64_t rw_base = tb371fc_read_le64(r);
    uint64_t rw_span = tb371fc_read_le64(r + 8);
    uint64_t alarm_base = tb371fc_read_le64(r + 16);
    uint64_t alarm_span = tb371fc_read_le64(r + 24);
    if (sid != 0 ||
        rw_base != kPm8150RtcRwBase || rw_span != kPm8150RtcSpan ||
        alarm_base != kPm8150RtcAlarmBase || alarm_span != kPm8150RtcSpan) {
        return false;
    }
    *out_rtc_ppid = (sid << 8) | (uint32_t)(rw_base >> 8);
    *out_alarm_ppid = (sid << 8) | (uint32_t)(alarm_base >> 8);
    return *out_rtc_ppid == kPm8150RtcPpid && *out_alarm_ppid == kPm8150AlarmPpid;
}

static OSPtr<IOMemoryMap>
tb371fc_map_window(uint64_t physical, vm_size_t length)
{
    auto desc = IOMemoryDescriptor::withPhysicalAddress(
        physical, length, kIODirectionInOut);
    if (!desc) {
        return OSPtr<IOMemoryMap>();
    }
    auto mapping = desc->map(kIOMapInhibitCache);
    if (!mapping || mapping->getVirtualAddress() == 0 ||
        mapping->getLength() != length) {
        return OSPtr<IOMemoryMap>();
    }
    return mapping;
}

static bool
tb371fc_spmi_read_bytes(vm_offset_t obs_base, uint32_t ch_off,
    uint8_t reg_off, uint8_t *out, uint8_t len)
{
    if (len == 0 || len > 8 || (uint32_t)reg_off + len > 256U) {
        return false;
    }
    uint32_t cmd = (kArbExtReadL << 27) |
                   ((uint32_t)reg_off << 4) |
                   ((uint32_t)(len - 1U) & 7U);
    route_a_tb371fc_rtc_write32(obs_base, ch_off + kArbCmdReg, cmd);

    uint32_t status = 0;
    for (uint32_t i = 0; i < kSpmiPollLimit; ++i) {
        status = route_a_tb371fc_rtc_read32(obs_base, ch_off + kArbStatusReg);
        if ((status & kArbStatusDone) != 0) {
            break;
        }
    }
    if (status != kArbStatusDone) {
        return false;
    }
    uint32_t r0 = route_a_tb371fc_rtc_read32(obs_base, ch_off + kArbRdata0Reg);
    uint32_t r1 = (len > 4) ?
        route_a_tb371fc_rtc_read32(obs_base, ch_off + kArbRdata1Reg) : 0U;
    for (uint8_t i = 0; i < len; ++i) {
        out[i] = (i < 4) ? (uint8_t)(r0 >> (8 * i)) :
                           (uint8_t)(r1 >> (8 * (i - 4)));
    }
    return true;
}

static bool
tb371fc_spmi_write_bytes(vm_offset_t chnl_base,
    uint8_t reg_off, const uint8_t *data, uint8_t len)
{
    if (len == 0 || len > 8 || (uint32_t)reg_off + len > 256U) {
        return false;
    }
    uint32_t w0 = 0, w1 = 0;
    for (uint8_t i = 0; i < len; ++i) {
        if (i < 4) {
            w0 |= (uint32_t)data[i] << (8 * i);
        } else {
            w1 |= (uint32_t)data[i] << (8 * (i - 4));
        }
    }
    route_a_tb371fc_rtc_write32(chnl_base, kArbWdata0Reg, w0);
    if (len > 4) {
        route_a_tb371fc_rtc_write32(chnl_base, kArbWdata1Reg, w1);
    }
    uint32_t cmd = (kArbExtWriteL << 27) |
                   ((uint32_t)reg_off << 4) |
                   ((uint32_t)(len - 1U) & 7U);
    route_a_tb371fc_rtc_write32(chnl_base, kArbCmdReg, cmd);

    uint32_t status = 0;
    for (uint32_t i = 0; i < kSpmiPollLimit; ++i) {
        status = route_a_tb371fc_rtc_read32(chnl_base, kArbStatusReg);
        if ((status & kArbStatusDone) != 0) {
            break;
        }
    }
    return status == kArbStatusDone;
}

/* Rollover-safe read matching Linux rtc-pm8xxx.c double-read contract. */
static bool
tb371fc_rtc_read_seconds_raw(vm_offset_t obs_base, uint32_t ch_off,
    uint32_t *out_seconds)
{
    uint8_t first[4] = { 0 };
    uint8_t second[4] = { 0 };
    for (unsigned int attempt = 0; attempt < 4; ++attempt) {
        if (!tb371fc_spmi_read_bytes(obs_base, ch_off, kRtcReadData, first, 4) ||
            !tb371fc_spmi_read_bytes(obs_base, ch_off, kRtcReadData, second, 4)) {
            return false;
        }
        uint32_t v1 = tb371fc_read_le32(first);
        uint32_t v2 = tb371fc_read_le32(second);
        if (v1 == v2) {
            *out_seconds = v2;
            return true;
        }
        /* Tolerate a clean single-second boundary tick without low-byte wrap ambiguity. */
        if (v2 == (uint32_t)(v1 + 1U) && first[0] != 0xffU) {
            *out_seconds = v2;
            return true;
        }
    }
    return false;
}

static int
tb371fc_rtc_finish(uint32_t state)
{
    __atomic_store_n(&route_a_tb371fc_rtc_state, state, __ATOMIC_RELEASE);
    if (state != RA_TB371FC_RTC_READY &&
        state != RA_TB371FC_RTC_NOT_THIS_BOARD &&
        state != RA_TB371FC_RTC_EXISTING_RESOURCE) {
        IOLog("RouteA TB371FC PM8150 RTC: initialization status %u\n", state);
    }
    return (int)state;
}

extern "C" int
RouteATb371fcRTCInitialize(void)
{
    uint32_t expected = RA_TB371FC_RTC_NOT_ATTEMPTED;
    if (!__atomic_compare_exchange_n(&route_a_tb371fc_rtc_state, &expected,
        RA_TB371FC_RTC_INITIALIZING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return (int)expected;
    }

    DTEntry root = NULL;
    DTEntry arm_io = NULL;
    DTEntry spmi = NULL;
    DTEntry rtc = NULL;
    static const char board_compat[] = "lenovo,tb371fc";
    static const char bus_type[] = "qcom,sm8250";
    static const char spmi_compat[] = "qcom,spmi-pmic-arb";

    if (SecureDTLookupEntry(NULL, "/", &root) != kSuccess ||
        !tb371fc_prop_strlist_contains(root, "compatible",
            board_compat, sizeof(board_compat) - 1)) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_NOT_THIS_BOARD);
    }
    if (SecureDTLookupEntry(NULL, "/arm-io", &arm_io) != kSuccess ||
        !tb371fc_prop_equals(arm_io, "device_type", bus_type, sizeof(bus_type))) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_BAD_DEVICE_TREE);
    }
    if (SecureDTLookupEntry(NULL, "/arm-io/spmi-pmic-arb@c440000", &spmi) != kSuccess ||
        SecureDTLookupEntry(NULL, "/arm-io/spmi-pmic-arb@c440000/pm8150-rtc@6000", &rtc) != kSuccess) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_NO_DEVICE);
    }

    uint32_t ee = 0;
    uint32_t rtc_ppid = 0, alarm_ppid = 0;
    if (!tb371fc_prop_equals(spmi, "compatible", spmi_compat, sizeof(spmi_compat)) ||
        !tb371fc_resolve_spmi_apertures(arm_io, spmi, &ee) ||
        !tb371fc_validate_rtc_child(rtc, &rtc_ppid, &alarm_ppid)) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_BAD_DEVICE_TREE);
    }

    IOService *resources = IOService::getResourceService();
    if (resources == NULL) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_NO_RESOURCES);
    }
    if (resources->getProperty("IORTC") != NULL) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_EXISTING_RESOURCE);
    }

    /* Transient discovery mappings: core (8 KiB) + cnfg (4 KiB), auto-unmapped on return. */
    auto core_map = tb371fc_map_window(kSpmiCorePA, kCoreMapSize);
    auto cnfg_map = tb371fc_map_window(kSpmiCnfgPA, kPageSize);
    if (!core_map || !cnfg_map) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_MAP_FAILED);
    }
    vm_offset_t core_va = core_map->getVirtualAddress();
    vm_offset_t cnfg_va = cnfg_map->getVirtualAddress();

    uint32_t version = route_a_tb371fc_rtc_read32(core_va, kArbVersionOffset);
    uint32_t apids = route_a_tb371fc_rtc_read32(core_va, kArbApidsOffset);
    if (version != kArbVersionV5 || apids == 0 || apids > kArbMaxApids) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_BAD_ARBITER);
    }

    uint32_t rtc_apid = 0xffffffffU;
    uint32_t alarm_apid = 0xffffffffU;
    for (uint32_t apid = 0; apid < apids; ++apid) {
        uint32_t entry = route_a_tb371fc_rtc_read32(core_va, kArbMapBase + apid * 4U);
        uint32_t ppid = (entry >> 8) & 0xfffU;
        if (ppid == rtc_ppid) {
            if (rtc_apid != 0xffffffffU) {
                return tb371fc_rtc_finish(RA_TB371FC_RTC_BAD_ARBITER);
            }
            rtc_apid = apid;
        } else if (ppid == alarm_ppid) {
            if (alarm_apid != 0xffffffffU) {
                return tb371fc_rtc_finish(RA_TB371FC_RTC_BAD_ARBITER);
            }
            alarm_apid = apid;
        }
    }
    if (rtc_apid == 0xffffffffU || alarm_apid == 0xffffffffU) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_APID_NOT_FOUND);
    }

    uint32_t rtc_owner = route_a_tb371fc_rtc_read32(cnfg_va, kArbOwnerBase + rtc_apid * 4U);
    uint32_t alarm_owner = route_a_tb371fc_rtc_read32(cnfg_va, kArbOwnerBase + alarm_apid * 4U);
    if (rtc_owner != ee || alarm_owner != ee) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_OWNERSHIP_MISMATCH);
    }

    /* Minimal page-scoped mappings for runtime RTC observer/write channels + transient alarm write channel. */
    uint64_t obs_byte_offset = (uint64_t)ee * kArbObsEeStride +
                               (uint64_t)rtc_apid * kArbObsApidStride;
    uint64_t obs_page_pa = kSpmiObsrvrPA + (obs_byte_offset & ~(uint64_t)(kPageSize - 1));
    uint32_t obs_in_page = (uint32_t)(obs_byte_offset & (kPageSize - 1));
    uint64_t rtc_chnl_pa = kSpmiChnlsPA + (uint64_t)rtc_apid * kArbChnlStride;
    uint64_t alarm_chnl_pa = kSpmiChnlsPA + (uint64_t)alarm_apid * kArbChnlStride;

    auto obs_map = tb371fc_map_window(obs_page_pa, kPageSize);
    auto chnl_map = tb371fc_map_window(rtc_chnl_pa, kPageSize);
    auto alarm_map = tb371fc_map_window(alarm_chnl_pa, kPageSize);
    if (!obs_map || !chnl_map || !alarm_map) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_MAP_FAILED);
    }
    vm_offset_t obs_va = obs_map->getVirtualAddress();
    vm_offset_t chnl_va = chnl_map->getVirtualAddress();
    vm_offset_t alarm_va = alarm_map->getVirtualAddress();

    /* Fail closed if hardware RTC is not already running; never invent an epoch. */
    uint8_t ctrl = 0;
    if (!tb371fc_spmi_read_bytes(obs_va, obs_in_page, kRtcCtrl, &ctrl, 1)) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_SPMI_IO_FAILED);
    }
    if ((ctrl & kRtcCtrlEnable) == 0) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_DISABLED);
    }

    /* Validate live counter read before creating IOService. */
    uint32_t initial_secs = 0;
    if (!tb371fc_rtc_read_seconds_raw(obs_va, obs_in_page, &initial_secs)) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_SPMI_IO_FAILED);
    }

    IOService *backend = new IOService;
    if (backend == NULL || !backend->init() ||
        !backend->setProperty("SPMIArbiterPhysicalAddress", kSpmiCorePA, 64) ||
        !backend->setProperty("PM8150RTCPPid", (uint64_t)rtc_ppid, 64) ||
        !backend->setProperty("PM8150RTCApid", (uint64_t)rtc_apid, 64) ||
        !backend->setProperty("RTCResolutionNanoseconds", (uint64_t)1000000000ULL, 64)) {
        if (backend != NULL) {
            backend->release();
        }
        return tb371fc_rtc_finish(RA_TB371FC_RTC_CREATE_FAILED);
    }
    backend->setName("RouteA TB371FC PM8150 SPMI RTC");
    if (!backend->attach(resources)) {
        backend->release();
        return tb371fc_rtc_finish(RA_TB371FC_RTC_ATTACH_FAILED);
    }
    if (!backend->start(resources)) {
        backend->detach(resources);
        backend->release();
        return tb371fc_rtc_finish(RA_TB371FC_RTC_START_FAILED);
    }

    /* UTC-only backend owns no alarm interrupt handler: disable & clear alarm. */
    uint8_t zero = 0x00U;
    uint8_t one = 0x01U;
    uint8_t irq_bit = kAlarmIrqBit;
    if (!tb371fc_spmi_write_bytes(alarm_va, kAlarmCtrl, &zero, 1) ||
        !tb371fc_spmi_write_bytes(alarm_va, kAlarmClear, &one, 1) ||
        !tb371fc_spmi_write_bytes(alarm_va, kAlarmIrqEnClr, &irq_bit, 1) ||
        !tb371fc_spmi_write_bytes(alarm_va, kAlarmIrqLatchedClr, &irq_bit, 1)) {
        backend->detach(resources);
        backend->release();
        return tb371fc_rtc_finish(RA_TB371FC_RTC_SPMI_IO_FAILED);
    }

    route_a_tb371fc_rtc_apid = rtc_apid;
    route_a_tb371fc_rtc_alarm_apid = alarm_apid;
    route_a_tb371fc_rtc_initial_seconds = initial_secs;
    route_a_tb371fc_rtc_obs_mmio = obs_va;
    route_a_tb371fc_rtc_chnl_mmio = chnl_va;
    tb371fc_rtc_obs_channel_offset = obs_in_page;
    tb371fc_rtc_backend = backend;
    tb371fc_rtc_obs_map = obs_map.detach();
    tb371fc_rtc_chnl_map = chnl_map.detach();
    __atomic_store_n(&tb371fc_rtc_ready, 1, __ATOMIC_RELEASE);

    /* Publication may immediately wake IOKitInitializeTime calendar readers. */
    IOService::publishResource("IORTC", backend);
    if (resources->getProperty("IORTC") != backend) {
        return tb371fc_rtc_finish(RA_TB371FC_RTC_PUBLISH_FAILED);
    }
    ++route_a_tb371fc_rtc_publication_count;
    backend->registerService(kIOServiceSynchronous);
    return tb371fc_rtc_finish(RA_TB371FC_RTC_READY);
}

extern "C" bool
RouteATb371fcRTCGetUTC(clock_sec_t *secs, clock_usec_t *usecs)
{
    if (!__atomic_load_n(&tb371fc_rtc_ready, __ATOMIC_ACQUIRE)) {
        route_a_tb371fc_rtc_last_error = RA_TB371FC_RTC_ERROR_NOT_READY;
        return false;
    }
    if (secs == NULL || usecs == NULL) {
        route_a_tb371fc_rtc_last_error = RA_TB371FC_RTC_ERROR_ARGUMENT;
        return false;
    }
    uint32_t current = 0;
    if (!tb371fc_rtc_read_seconds_raw(route_a_tb371fc_rtc_obs_mmio,
            tb371fc_rtc_obs_channel_offset, &current)) {
        route_a_tb371fc_rtc_last_error = RA_TB371FC_RTC_ERROR_SPMI_IO;
        return false;
    }
    *secs = current;
    *usecs = 0; /* PM8150 RTC_READ_DATA has whole-second resolution. */
    route_a_tb371fc_rtc_last_error = RA_TB371FC_RTC_ERROR_NONE;
    return true;
}

extern "C" bool
RouteATb371fcRTCSetUTC(clock_sec_t secs, clock_usec_t usecs)
{
    if (!__atomic_load_n(&tb371fc_rtc_ready, __ATOMIC_ACQUIRE)) {
        route_a_tb371fc_rtc_last_error = RA_TB371FC_RTC_ERROR_NOT_READY;
        return false;
    }
    if (usecs >= 1000000U) {
        route_a_tb371fc_rtc_last_error = RA_TB371FC_RTC_ERROR_ARGUMENT;
        IOLog("RouteA TB371FC PM8150 RTC: invalid UTC fraction\n");
        return true;
    }
    if (secs > 0xffffffffULL) {
        route_a_tb371fc_rtc_last_error = RA_TB371FC_RTC_ERROR_SECONDS_RANGE;
        IOLog("RouteA TB371FC PM8150 RTC: UTC seconds out of 32-bit hardware range\n");
        return true;
    }
    uint32_t target = (uint32_t)secs;
    uint8_t disable = 0x00U;
    uint8_t enable = kRtcCtrlEnable;
    uint8_t upper[3] = {
        (uint8_t)(target >> 8),
        (uint8_t)(target >> 16),
        (uint8_t)(target >> 24),
    };
    uint8_t lsb = (uint8_t)(target & 0xffU);

    /*
     * Qualcomm PM8xxx/PM8150 RTC programming contract (Linux rtc-pm8xxx.c and
     * qemu-tb371fc qcom-pm8150-usb.c):
     * 1. Clear RTC_CTRL[7] to halt counter before updating RTC_WRITE_DATA.
     * 2. Write upper bytes 0x41..0x43 first, then commit via byte 0x40 last.
     * 3. Re-enable RTC_CTRL[7].
     */
    vm_offset_t chnl = route_a_tb371fc_rtc_chnl_mmio;
    if (!tb371fc_spmi_write_bytes(chnl, kRtcCtrl, &disable, 1)) {
        route_a_tb371fc_rtc_last_error = RA_TB371FC_RTC_ERROR_SPMI_IO;
        return true;
    }
    bool write_ok = tb371fc_spmi_write_bytes(chnl, kRtcWriteData + 1U, upper, 3) &&
                    tb371fc_spmi_write_bytes(chnl, kRtcWriteData, &lsb, 1);
    bool reenable_ok = tb371fc_spmi_write_bytes(chnl, kRtcCtrl, &enable, 1);
    if (!write_ok || !reenable_ok) {
        route_a_tb371fc_rtc_last_error = RA_TB371FC_RTC_ERROR_SPMI_IO;
        return true;
    }

    uint32_t readback = 0;
    if (!tb371fc_rtc_read_seconds_raw(route_a_tb371fc_rtc_obs_mmio,
            tb371fc_rtc_obs_channel_offset, &readback)) {
        route_a_tb371fc_rtc_last_error = RA_TB371FC_RTC_ERROR_SPMI_IO;
        return true;
    }
    if (readback != target && readback != (uint32_t)(target + 1U)) {
        route_a_tb371fc_rtc_last_error = RA_TB371FC_RTC_ERROR_WRITE_READBACK;
        IOLog("RouteA TB371FC PM8150 RTC: write readback mismatch\n");
        return true;
    }
    route_a_tb371fc_rtc_last_error = RA_TB371FC_RTC_ERROR_NONE;
    return true;
}

#endif /* XNU_ROUTE_A_TB371FC_RTC */
