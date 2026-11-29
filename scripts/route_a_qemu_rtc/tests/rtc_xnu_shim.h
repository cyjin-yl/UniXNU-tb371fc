/* SPDX-License-Identifier: MIT -- host boundary doubles for the real RTC TU. */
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
struct HostOp { bool write; uint32_t offset; uint32_t value; };
struct HostState {
    std::map<std::string, std::vector<unsigned char>> properties[3];
    bool missingRoot = false, missingBus = false, missingDevice = false;
    bool resources = true, failMap = false, failAlloc = false, failInit = false;
    bool failDescriptor = false, zeroMapAddress = false, shortMap = false;
    bool failProperty = false, failAttach = false, failStart = false, failPublish = false;
    bool ignoreLoad = false, tickAtLoad = false, checkNestedInit = false;
    unsigned maps = 0, unmaps = 0, allocations = 0, releases = 0;
    unsigned descriptorCreates = 0, descriptorReleases = 0;
    unsigned liveDescriptors = 0, liveMaps = 0;
    unsigned attaches = 0, detaches = 0, starts = 0, publications = 0, registrations = 0;
    uint64_t mappedPhysical = 0, mappedSize = 0, publicationSeconds = 0;
    int nestedState = -1;
    std::array<uint32_t, 1024> registers{};
    std::vector<HostOp> operations;
    std::vector<IOService *> objects;
    std::vector<std::string> logs;
    IOService *published = nullptr;
};
extern HostState host;

/* Boundary double for the documented owning OSPtr result, not a replacement
 * implementation of XNU's smart pointer. Its counters expose lifetime errors. */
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
    static OSPtr<IOMemoryDescriptor> withPhysicalAddress(uint64_t, size_t, unsigned);
    OSPtr<IOMemoryMap> map(unsigned);
    void retain() { ++references; }
    void release();
};
class IOMemoryMap {
    IOMemoryDescriptor *descriptor;
public:
    explicit IOMemoryMap(IOMemoryDescriptor *d) : descriptor(d) { d->retain(); }
    vm_offset_t getVirtualAddress() const;
    size_t getLength() const { return host.shortMap ? 0xfff : 0x1000; }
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
uint32_t route_a_rtc_read32(vm_offset_t, uint32_t);
void route_a_rtc_write32(vm_offset_t, uint32_t, uint32_t);
void IOLog(const char *, ...);
