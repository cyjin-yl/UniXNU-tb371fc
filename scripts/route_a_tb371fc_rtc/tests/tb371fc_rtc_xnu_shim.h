/* SPDX-License-Identifier: MIT -- host boundary doubles for the TB371FC SPMI RTC TU. */
#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <new>
#include <stdexcept>
#include <string>
#include <vector>

using clock_sec_t = uint64_t;
using clock_usec_t = uint32_t;
using vm_offset_t = uintptr_t;
using vm_size_t = size_t;
struct HostNode { unsigned index; };
using DTEntry = const HostNode *;
constexpr int kSuccess = 0;
constexpr unsigned kIOServiceSynchronous = 0x00000002;
constexpr unsigned kIODirectionInOut = 3;
constexpr unsigned kIOMapInhibitCache = 0x00000100;
class IOService;

struct MappedRegion {
    uint64_t physical;
    vm_size_t length;
    vm_offset_t virtual_base;
    bool active;
};

struct SpmiTxRecord {
    bool is_write;
    uint32_t apid;
    uint8_t reg_offset;
    uint8_t len;
    uint8_t data[8];
};

struct Tb371fcHostState {
    /* 0 = /, 1 = /arm-io, 2 = /arm-io/spmi-pmic-arb@c440000, 3 = .../pm8150-rtc@6000 */
    std::map<std::string, std::vector<unsigned char>> properties[4];
    bool missingRoot = false, missingBus = false, missingSpmi = false, missingRtc = false;
    bool resources = true;
    int failDescriptorAt = -1;
    int failMapAt = -1;
    int zeroMapAddressAt = -1;
    int shortMapAt = -1;
    bool failAlloc = false, failInit = false, failProperty = false;
    bool failAttach = false, failStart = false, failPublish = false;
    bool checkNestedInit = false;

    /* SPMI PMIC Arbiter v5 model state */
    uint32_t arbVersion = 0x50000000U;
    uint32_t arbApids = 512U;
    std::array<uint32_t, 512> arbMap{};
    std::array<uint32_t, 512> arbOwner{};
    uint32_t spmiBusyPolls = 2; /* Nonzero poll cycles before ARB_DONE */
    uint32_t forceReadStatus = 0;  /* 0 = normal ARB_DONE */
    uint32_t forceWriteStatus = 0; /* 0 = normal ARB_DONE */
    int failWriteAtTx = -1;
    int failReadAtTx = -1;
    bool forcePollTimeout = false;

    /* PM8150 RTC (PPID 0x060) & ALARM (PPID 0x061) model state */
    uint8_t rtcCtrl = 0x80U;
    uint8_t rtcWriteRegs[4] = { 0, 0, 0, 0 };
    uint32_t rtcSeconds = 1796736000U;
    bool tickOnSecondRead = false;
    bool rolloverBounceOnFirstRead = false;
    bool ignoreCommit = false;
    bool tickAtCommit = false;
    uint8_t alarmCtrl = 0x80U;
    uint8_t alarmIrqEnabled = 0x02U;
    uint8_t alarmIrqLatched = 0x02U;
    uint8_t alarmIrqRaw = 0x02U;

    /* Live bookkeeping & diagnostics */
    unsigned descriptorCreates = 0, descriptorReleases = 0;
    unsigned liveDescriptors = 0, maps = 0, unmaps = 0, liveMaps = 0;
    unsigned allocations = 0, releases = 0;
    unsigned attaches = 0, detaches = 0, starts = 0, publications = 0, registrations = 0;
    uint64_t publicationSeconds = 0;
    int nestedState = -1;
    int readTxCount = 0;
    int writeTxCount = 0;
    std::vector<MappedRegion> regions;
    std::vector<SpmiTxRecord> spmiLog;
    std::vector<IOService *> objects;
    std::vector<std::string> logs;
    IOService *published = nullptr;

    /* Active SPMI channel scratch registers (per mapped virtual base). */
    struct ChannelRegs {
        uint32_t wdata[2] = { 0, 0 };
        uint32_t rdata[2] = { 0, 0 };
        uint32_t status = 0;
        uint32_t pollsRemaining = 0;
    };
    std::map<uint64_t, ChannelRegs> channels;
};

extern Tb371fcHostState host;

template<class T> class OSPtr {
    T *value;
public:
    explicit OSPtr(T *p = nullptr) : value(p) {}
    OSPtr(OSPtr &&other) noexcept : value(other.detach()) {}
    OSPtr(const OSPtr &) = delete;
    OSPtr &operator=(const OSPtr &) = delete;
    ~OSPtr() { if (value) value->release(); }
    explicit operator bool() const { return value != nullptr; }
    T *operator->() const { return value; }
    T *detach() { T *p = value; value = nullptr; return p; }
};

class IOMemoryMap;
class IOMemoryDescriptor {
    unsigned references = 1;
public:
    uint64_t physical;
    vm_size_t length;
    IOMemoryDescriptor(uint64_t p, vm_size_t l) : physical(p), length(l) {}
    static OSPtr<IOMemoryDescriptor> withPhysicalAddress(uint64_t, vm_size_t, unsigned);
    OSPtr<IOMemoryMap> map(unsigned);
    void retain() { ++references; }
    void release();
};

class IOMemoryMap {
    IOMemoryDescriptor *descriptor;
    unsigned regionIndex;
    vm_offset_t vaddr;
    vm_size_t length;
public:
    IOMemoryMap(IOMemoryDescriptor *d, unsigned idx, vm_offset_t va, vm_size_t len)
        : descriptor(d), regionIndex(idx), vaddr(va), length(len) { d->retain(); }
    vm_offset_t getVirtualAddress() const { return vaddr; }
    vm_size_t getLength() const { return length; }
    void release();
};

class IOService {
public:
    bool initialized = false, attached = false, started = false;
    std::string name;
    std::map<std::string, uint64_t> metadata;
    static void *operator new(size_t size) noexcept;
    static void operator delete(void *value) noexcept;
    bool init() { initialized = !host.failInit; return initialized; }
    bool setProperty(const char *key, uint64_t value, unsigned bits) {
        if (bits != 64) throw std::runtime_error("metadata width");
        if (host.failProperty) return false;
        metadata[key] = value;
        return true;
    }
    void setName(const char *value) { name = value; }
    bool attach(IOService *provider);
    void detach(IOService *provider);
    bool start(IOService *provider);
    void release() { ++host.releases; delete this; }
    IOService *getProperty(const char *key) {
        if (std::strcmp(key, "IORTC") != 0) throw std::runtime_error("resource key");
        return host.published;
    }
    void registerService(unsigned options);
    static IOService *getResourceService();
    static void publishResource(const char *key, IOService *value);
};

int SecureDTLookupEntry(DTEntry, const char *, DTEntry *);
int SecureDTGetProperty(DTEntry, const char *, const void **, unsigned int *);
uint32_t route_a_tb371fc_rtc_read32(vm_offset_t, uint32_t);
void route_a_tb371fc_rtc_write32(vm_offset_t, uint32_t, uint32_t);
void IOLog(const char *, ...);
