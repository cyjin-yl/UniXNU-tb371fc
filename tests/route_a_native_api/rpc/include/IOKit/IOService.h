#ifndef XNU_RPC_TEST_TYPES_H
#define XNU_RPC_TEST_TYPES_H
#include <cstdint>
#include <cstring>

using kern_return_t = int32_t;
constexpr kern_return_t kIOReturnSuccess = 0;
constexpr kern_return_t kIOReturnIPCError = static_cast<int32_t>(0xe00002bfU);
constexpr kern_return_t kIOReturnBadArgument = static_cast<int32_t>(0xe00002c2U);
constexpr int32_t kIORPCVersion190615 = 0x4da2b68c;
constexpr uint8_t MACH_MSG_PORT_DESCRIPTOR = 0;
constexpr uint8_t MACH_MSG_OOL_DESCRIPTOR = 1;
constexpr uint8_t MACH_MSG_VIRTUAL_COPY = 1;
using OSObjectRef = uintptr_t;

#pragma pack(push, 4)
struct mach_msg_header_t {
    uint32_t msgh_bits, msgh_size;
    uint64_t msgh_remote_port, msgh_local_port;
    uint32_t msgh_voucher_port;
    int32_t msgh_id;
};
struct IORPCMessageMach {
    mach_msg_header_t msgh;
    struct { uint32_t msgh_descriptor_count; } msgh_body;
};
struct mach_msg_port_descriptor_t {
    uint64_t name;
    uint32_t pad1;
    uint16_t pad2;
    uint8_t disposition, type;
};
struct mach_msg_ool_descriptor_t {
    void *address;
    uint8_t deallocate, copy, pad1, type;
    uint32_t size;
};
#pragma pack(pop)
struct mach_msg_max_trailer_t { uint32_t words[17]; };
struct IORPCMessage { uint64_t msgid, flags, objectRefs; };
struct IORPC {
    IORPCMessageMach *message, *reply;
    uint32_t sendSize, replySize;
    IORPCMessage *kernelContent;
};

class OSMetaClassBase {
public:
    virtual ~OSMetaClassBase() = default;
    kern_return_t Invoke(IORPC rpc);
};
using OSDispatchMethod = kern_return_t (*)(OSMetaClassBase *, IORPC);
class OSObject : public OSMetaClassBase {
public:
    unsigned release_count = 0;
    void release() { ++release_count; }
};
class OSString : public OSObject {};
class OSDictionary : public OSObject {};
class IOService : public OSObject {
public:
    kern_return_t CallPlatformFunction(OSString *, bool, OSDictionary *,
                                      OSDictionary **, OSDispatchMethod = nullptr);
};
#define OSDynamicCast(type, object) dynamic_cast<type *>(object)
#endif
