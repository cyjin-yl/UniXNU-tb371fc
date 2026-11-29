/* SPDX-License-Identifier: MIT. Tests exercise the production translation unit. */
#define XNU_ROUTE_A_QEMU_RTC 1
#define ROUTE_A_RTC_HOST_TEST 1
#include "../source/route_a_qemu_rtc.cpp"
#include <cstdarg>
#include <cstdio>
#include <functional>
#include <iostream>

HostState host;
static HostNode nodes[] = {{0}, {1}, {2}};
static IOService resources;
static IOService existing;
static const vm_offset_t mappedAddress = 0x100000;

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
    require(RouteAQemuRTCGetUTC(&seconds, &fraction) && fraction == 0,
        "UTC must work before publication can wake its consumer");
    host.publicationSeconds = seconds;
    ++host.publications;
    if (host.checkNestedInit) host.nestedState = RouteAQemuRTCInitialize();
    if (!host.failPublish) host.published = value;
}
int SecureDTLookupEntry(DTEntry parent, const char *path, DTEntry *out) {
    require(parent == nullptr, "absolute DT lookup");
    if (std::strcmp(path, "/") == 0 && !host.missingRoot) *out = &nodes[0];
    else if (std::strcmp(path, "/arm-io") == 0 && !host.missingBus) *out = &nodes[1];
    else if (std::strcmp(path, "/arm-io/rtc@1010000") == 0 && !host.missingDevice) *out = &nodes[2];
    else return -1;
    return kSuccess;
}
int SecureDTGetProperty(DTEntry node, const char *key, const void **out, unsigned int *size) {
    require(node && node->index < 3, "valid DT entry");
    auto &properties = host.properties[node->index];
    auto it = properties.find(key);
    if (it == properties.end()) return -1;
    *out = it->second.data();
    *size = static_cast<unsigned int>(it->second.size());
    return kSuccess;
}
OSPtr<IOMemoryDescriptor> IOMemoryDescriptor::withPhysicalAddress(uint64_t physical, size_t size, unsigned direction) {
    require(physical == 0x09010000 && size == 0x1000 && direction == 3,
        "exact physical descriptor and read/write direction");
    ++host.descriptorCreates; host.mappedPhysical = physical; host.mappedSize = size;
    if (host.failDescriptor) return OSPtr<IOMemoryDescriptor>();
    ++host.liveDescriptors;
    return OSPtr<IOMemoryDescriptor>(new IOMemoryDescriptor);
}
void IOMemoryDescriptor::release() {
    require(references > 0, "descriptor ownership");
    ++host.descriptorReleases;
    if (--references == 0) { --host.liveDescriptors; delete this; }
}
OSPtr<IOMemoryMap> IOMemoryDescriptor::map(unsigned options) {
    require(options == 0x100 && host.liveDescriptors == 1,
        "real kernel mapping with inhibited cache");
    ++host.maps;
    if (host.failMap) return OSPtr<IOMemoryMap>();
    ++host.liveMaps;
    return OSPtr<IOMemoryMap>(new IOMemoryMap(this));
}
vm_offset_t IOMemoryMap::getVirtualAddress() const {
    return host.zeroMapAddress ? 0 : mappedAddress;
}
void IOMemoryMap::release() {
    require(host.liveMaps == 1 && host.liveDescriptors == 1, "map owns live descriptor");
    ++host.unmaps; --host.liveMaps;
    descriptor->release(); delete this;
}
uint32_t route_a_rtc_read32(vm_offset_t base, uint32_t offset) {
    require(host.liveMaps == 1 && host.liveDescriptors == 1, "read owns mapping and descriptor");
    require(base == mappedAddress && offset < 0x1000 && (offset & 3) == 0, "32-bit MMIO read");
    require(offset == 0 || offset == 0x0c || offset >= 0xfe0, "only documented read registers");
    uint32_t value = host.registers[offset / 4];
    host.operations.push_back({false, offset, value});
    return value;
}
void route_a_rtc_write32(vm_offset_t base, uint32_t offset, uint32_t value) {
    require(host.liveMaps == 1 && host.liveDescriptors == 1, "write owns mapping and descriptor");
    require(base == mappedAddress && offset < 0x1000 && (offset & 3) == 0, "32-bit MMIO write");
    require(offset == 8 || offset == 0x10 || offset == 0x1c, "only documented write registers");
    host.operations.push_back({true, offset, value});
    host.registers[offset / 4] = value;
    if (offset == 8 && !host.ignoreLoad) host.registers[0] = value + (host.tickAtLoad ? 1U : 0U);
    if (offset == 0x10) host.registers[4] = value & 1U;
    if (offset == 0x1c) host.registers[0x14 / 4] &= ~value;
}
void IOLog(const char *format, ...) {
    char text[256]; va_list ap; va_start(ap, format); std::vsnprintf(text, sizeof(text), format, ap); va_end(ap);
    host.logs.emplace_back(text);
}

static void stringProperty(unsigned node, const char *key, const char *value, size_t size) {
    host.properties[node][key] = std::vector<unsigned char>(value, value + size);
}
static void le64PropertyField(unsigned node, const char *key, unsigned offset, uint64_t value) {
    auto &bytes = host.properties[node][key];
    require(offset + 8 <= bytes.size(), "test property field bounds");
    for (unsigned i = 0; i < 8; ++i) bytes[offset + i] = static_cast<unsigned char>(value >> (8 * i));
}
static void reset() {
    if (rtc_memory_map) { rtc_memory_map->release(); rtc_memory_map = nullptr; }
    while (!host.objects.empty()) delete host.objects.back();
    host = HostState{};
    route_a_qemu_rtc_state = RA_RTC_NOT_ATTEMPTED;
    route_a_qemu_rtc_last_error = RA_RTC_ERROR_NONE;
    route_a_qemu_rtc_initial_seconds = route_a_qemu_rtc_publication_count = 0;
    route_a_qemu_rtc_mmio = 0; rtc_backend_ready = 0; rtc_backend = nullptr;
    static const char model[] = "route-a-qemu-entry-fixture";
    static const char bus[] = "qemu-virt";
    static const char compatible[] = "arm,pl031\0arm,primecell";
    stringProperty(0, "model", model, sizeof(model));
    stringProperty(1, "device_type", bus, sizeof(bus));
    stringProperty(2, "compatible", compatible, sizeof(compatible));
    host.properties[2]["reg"] = std::vector<unsigned char>(16, 0);
    host.properties[1]["ranges"] = std::vector<unsigned char>(24, 0);
    le64PropertyField(2, "reg", 0, 0x01010000);
    le64PropertyField(2, "reg", 8, 0x1000);
    le64PropertyField(1, "ranges", 8, 0x08000000);
    le64PropertyField(1, "ranges", 16, 0x04000000);
    const uint32_t ids[] = {0x31, 0x10, 0x14, 0, 0x0d, 0xf0, 0x05, 0xb1};
    for (unsigned i = 0; i < 8; ++i) host.registers[0xfe0 / 4 + i] = ids[i];
    host.registers[0x0c / 4] = 1;
    host.registers[0x10 / 4] = 1;
    host.registers[0x14 / 4] = 1;
    host.registers[0] = 1795938000;
}
static size_t writes() {
    return std::count_if(host.operations.begin(), host.operations.end(), [](HostOp op) { return op.write; });
}
static void ready() { require(RouteAQemuRTCInitialize() == RA_RTC_READY, "RTC initialization"); }
static void notPublished() { require(!host.published && host.publications == 0, "failed backend must not publish"); }

int main() {
    std::vector<std::string> passed;
    auto test = [&](const std::string &name, const std::function<void()> &body) {
        reset(); body();
        require(host.liveMaps == (rtc_memory_map ? 1U : 0U) &&
            host.liveDescriptors == (rtc_memory_map ? 1U : 0U),
            "only live kernel backend may retain map and descriptor");
        passed.push_back(name);
    };
    try {
        test("unrelated platform is unchanged", [] {
            host.properties[0]["model"][0] = 'X';
            require(RouteAQemuRTCInitialize() == RA_RTC_NOT_THIS_FIXTURE && host.maps == 0, "unrelated platform"); notPublished();
        });
        test("unterminated model rejected", [] {
            host.properties[0]["model"].pop_back();
            require(RouteAQemuRTCInitialize() == RA_RTC_NOT_THIS_FIXTURE && !host.maps, "model length");
        });
        test("wrong arm-io type rejected", [] {
            host.properties[1]["device_type"][0] = 'X';
            require(RouteAQemuRTCInitialize() == RA_RTC_BAD_DEVICE_TREE && !host.maps, "bus type");
        });
        test("missing RTC preserves original wait", [] {
            host.missingDevice = true;
            require(RouteAQemuRTCInitialize() == RA_RTC_NO_DEVICE && !host.maps, "missing device"); notPublished();
        });
        test("inexact compatible rejected", [] {
            host.properties[2]["compatible"].pop_back();
            require(RouteAQemuRTCInitialize() == RA_RTC_BAD_DEVICE_TREE && !host.maps, "compatible terminator");
        });
        for (unsigned index : {0U, 7U, 8U, 15U}) test("wrong reg field byte " + std::to_string(index), [=] {
            host.properties[2]["reg"][index] ^= 1;
            require(RouteAQemuRTCInitialize() == RA_RTC_BAD_DEVICE_TREE && !host.maps, "exact physical reg");
        });
        test("truncated reg rejected", [] {
            host.properties[2]["reg"].pop_back();
            require(RouteAQemuRTCInitialize() == RA_RTC_BAD_DEVICE_TREE && !host.maps, "reg length");
        });
        test("missing parent ranges rejected", [] {
            host.properties[1].erase("ranges");
            require(RouteAQemuRTCInitialize() == RA_RTC_BAD_DEVICE_TREE && !host.maps, "ranges required");
        });
        test("truncated parent ranges rejected", [] {
            host.properties[1]["ranges"].pop_back();
            require(RouteAQemuRTCInitialize() == RA_RTC_BAD_DEVICE_TREE && !host.maps, "ranges length");
        });
        test("absolute reg on child bus rejected", [] {
            le64PropertyField(2, "reg", 0, 0x09010000);
            require(RouteAQemuRTCInitialize() == RA_RTC_BAD_DEVICE_TREE && !host.maps, "child bus offset");
        });
        test("parent address addition overflow rejected", [] {
            le64PropertyField(1, "ranges", 8, 0xffffffffffffffffULL);
            require(RouteAQemuRTCInitialize() == RA_RTC_BAD_DEVICE_TREE && !host.maps, "PA overflow");
        });
        test("child address subtraction underflow rejected", [] {
            le64PropertyField(1, "ranges", 0, 0x02000000);
            require(RouteAQemuRTCInitialize() == RA_RTC_BAD_DEVICE_TREE && !host.maps, "bus offset underflow");
        });
        test("region must fit entirely inside parent window", [] {
            le64PropertyField(1, "ranges", 16, 0x01010fff);
            require(RouteAQemuRTCInitialize() == RA_RTC_BAD_DEVICE_TREE && !host.maps, "last byte outside window");
        });
        test("alternate window mapping same PA is not this fixture", [] {
            le64PropertyField(1, "ranges", 8, 0x09000000);
            le64PropertyField(2, "reg", 0, 0x00010000);
            require(RouteAQemuRTCInitialize() == RA_RTC_BAD_DEVICE_TREE && !host.maps, "strict original bus window");
        });
        test("existing IORTC preserved", [] {
            host.published = &existing;
            require(RouteAQemuRTCInitialize() == RA_RTC_EXISTING_RESOURCE && !host.maps && !host.publications && host.published == &existing, "resource preservation");
        });
        test("missing IOResources reported", [] {
            host.resources = false;
            require(RouteAQemuRTCInitialize() == RA_RTC_NO_RESOURCES && !host.maps, "resource prerequisite"); notPublished();
        });
        test("mapping failure reported", [] {
            host.failMap = true;
            require(RouteAQemuRTCInitialize() == RA_RTC_MAP_FAILED && host.maps == 1 && !host.unmaps && host.operations.empty(), "map failure"); notPublished();
        });
        test("descriptor allocation failure preserves missing RTC", [] {
            host.failDescriptor = true;
            require(RouteAQemuRTCInitialize() == RA_RTC_MAP_FAILED &&
                host.descriptorCreates == 1 && !host.maps && host.operations.empty(), "descriptor failure");
            notPublished();
        });
        test("zero mapping address is rejected and released", [] {
            host.zeroMapAddress = true;
            require(RouteAQemuRTCInitialize() == RA_RTC_MAP_FAILED &&
                host.unmaps == 1 && host.operations.empty(), "zero map address");
            notPublished();
        });
        test("short mapping cannot authorize register reads", [] {
            host.shortMap = true;
            require(RouteAQemuRTCInitialize() == RA_RTC_MAP_FAILED &&
                host.unmaps == 1 && host.operations.empty(), "short map");
            notPublished();
        });
        for (unsigned index = 0; index < 8; ++index) test("identity word " + std::to_string(index) + " rejected", [=] {
            host.registers[0xfe0 / 4 + index] |= 0x100;
            require(RouteAQemuRTCInitialize() == RA_RTC_ID_MISMATCH && host.unmaps == 1 && !writes(), "full ID word match"); notPublished();
        });
        test("disabled or wrong control rejected", [] {
            host.registers[0x0c / 4] = 0;
            require(RouteAQemuRTCInitialize() == RA_RTC_ID_MISMATCH && host.unmaps == 1 && !writes(), "CR match"); notPublished();
        });
        for (unsigned mode = 0; mode < 3; ++mode) test("creation failure " + std::to_string(mode), [=] {
            host.failAlloc = mode == 0; host.failInit = mode == 1; host.failProperty = mode == 2;
            require(RouteAQemuRTCInitialize() == RA_RTC_CREATE_FAILED && host.unmaps == 1 && !writes() && host.objects.empty(), "create cleanup"); notPublished();
        });
        test("attach failure cleans mapping and object", [] {
            host.failAttach = true;
            require(RouteAQemuRTCInitialize() == RA_RTC_ATTACH_FAILED && host.unmaps == 1 && host.objects.empty() && !writes(), "attach cleanup"); notPublished();
        });
        test("start failure detaches and cleans", [] {
            host.failStart = true;
            require(RouteAQemuRTCInitialize() == RA_RTC_START_FAILED && host.unmaps == 1 && host.detaches == 1 && host.objects.empty() && !writes(), "start cleanup"); notPublished();
        });
        test("live UTC exists before IORTC publication", [] {
            ready();
            require(host.publicationSeconds == 1795938000 && route_a_qemu_rtc_initial_seconds == 1795938000 && host.published == rtc_backend && host.registrations == 1, "real UTC publication");
            require(writes() == 2 && host.registers[4] == 0 && host.registers[5] == 0 && host.registers[0] == 1795938000, "mask and clear only, no RTC load");
            require(rtc_backend->metadata["RTCPhysicalAddress"] == 0x09010000 && rtc_backend->metadata["RTCResolutionNanoseconds"] == 1000000000, "backend metadata");
        });
        test("epoch zero is a valid RTC value", [] {
            host.registers[0] = 0; ready(); require(host.publicationSeconds == 0, "epoch zero accepted");
        });
        test("getter reads changing hardware and zero extends", [] {
            ready(); host.registers[0] = 0xffffffffU; clock_sec_t seconds = 0; clock_usec_t fraction = 1;
            require(RouteAQemuRTCGetUTC(&seconds, &fraction) && seconds == 0xffffffffULL && fraction == 0, "u32 UTC read");
            host.registers[0] = 12345; require(RouteAQemuRTCGetUTC(&seconds, &fraction) && seconds == 12345, "live read not cached");
        });
        test("setter loads actual RTC with whole second resolution", [] {
            ready(); auto before = writes();
            require(RouteAQemuRTCSetUTC(1800000000, 999999) && route_a_qemu_rtc_last_error == RA_RTC_ERROR_NONE && host.registers[0] == 1800000000 && writes() == before + 1, "real LR write");
            require(host.operations[host.operations.size() - 2].offset == 8, "load register");
        });
        test("u32 wrap and one second readback boundary", [] {
            ready(); host.tickAtLoad = true;
            require(RouteAQemuRTCSetUTC(0xffffffffULL, 0) && !route_a_qemu_rtc_last_error && host.registers[0] == 0, "one second wrap");
        });
        test("out of range seconds are not truncated", [] {
            ready(); auto before = host.operations.size();
            require(RouteAQemuRTCSetUTC(0x100000000ULL, 0) && route_a_qemu_rtc_last_error == RA_RTC_ERROR_SECONDS_RANGE && host.operations.size() == before, "range rejection");
            require(RouteAQemuRTCSetUTC(static_cast<clock_sec_t>(-1), 0) && route_a_qemu_rtc_last_error == RA_RTC_ERROR_SECONDS_RANGE && host.operations.size() == before, "negative represented as unsigned rejection");
        });
        test("invalid fraction causes no hardware write", [] {
            ready(); auto before = host.operations.size();
            require(RouteAQemuRTCSetUTC(100, 1000000) && route_a_qemu_rtc_last_error == RA_RTC_ERROR_ARGUMENT && host.operations.size() == before, "fraction rejection");
        });
        test("failed hardware load remains an observable error", [] {
            ready(); host.ignoreLoad = true;
            require(RouteAQemuRTCSetUTC(100, 0) && route_a_qemu_rtc_last_error == RA_RTC_ERROR_WRITE_READBACK && host.registers[0] == 1795938000, "readback mismatch preserved");
        });
        test("inactive backend delegates to original PE path", [] {
            clock_sec_t seconds = 9; clock_usec_t fraction = 8;
            require(!RouteAQemuRTCGetUTC(&seconds, &fraction) && seconds == 9 && fraction == 8 && !RouteAQemuRTCSetUTC(10, 0) && host.operations.empty(), "inactive routing");
        });
        test("invalid output pointer rejected before MMIO", [] {
            ready(); auto before = host.operations.size(); clock_usec_t fraction = 9;
            require(!RouteAQemuRTCGetUTC(nullptr, &fraction) && route_a_qemu_rtc_last_error == RA_RTC_ERROR_ARGUMENT && host.operations.size() == before, "null output");
        });
        test("successful init is idempotent", [] {
            ready(); auto ops = host.operations.size();
            require(RouteAQemuRTCInitialize() == RA_RTC_READY && host.maps == 1 && host.publications == 1 && host.operations.size() == ops, "no repeated mapping/publication");
        });
        test("failed init is preserved without retry", [] {
            host.failMap = true;
            require(RouteAQemuRTCInitialize() == RA_RTC_MAP_FAILED && RouteAQemuRTCInitialize() == RA_RTC_MAP_FAILED && host.maps == 1, "failure not hidden by retry");
        });
        test("publication reentry cannot initialize twice", [] {
            host.checkNestedInit = true; ready();
            require(host.nestedState == RA_RTC_INITIALIZING && host.maps == 1 && host.publications == 1, "reentry CAS");
        });
        test("publication failure preserves missing resource and working backend", [] {
            host.failPublish = true;
            require(RouteAQemuRTCInitialize() == RA_RTC_PUBLISH_FAILED && !host.published && !host.unmaps && !host.registrations && host.objects.size() == 1, "publication failure remains missing");
            clock_sec_t seconds = 0; clock_usec_t fraction = 1;
            require(RouteAQemuRTCGetUTC(&seconds, &fraction) && seconds == 1795938000 && fraction == 0, "already live backend lifetime");
            require(RouteAQemuRTCInitialize() == RA_RTC_PUBLISH_FAILED && host.publications == 1, "no hidden publication retry");
        });
    } catch (const std::exception &error) {
        std::cerr << "failure after " << passed.size() << " groups: " << error.what() << '\n';
        return 1;
    }
    std::cout << "{\"passed\":true,\"groups\":" << passed.size() << ",\"tests\":[";
    for (size_t i = 0; i < passed.size(); ++i) std::cout << (i ? "," : "") << '"' << passed[i] << '"';
    std::cout << "],\"guest_executed\":false}\n";
    reset();
    return 0;
}
