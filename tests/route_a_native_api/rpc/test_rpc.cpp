#include <cassert>
#include <iostream>
#include "IOServiceRPC27.cpp"

static IOService service;
static OSString function_name, wrong_type;
static OSDictionary parameters, returned_dictionary, untouched;
static OSObject *reply_object;
static kern_return_t transport_status;
static int malformed_field;
static unsigned calls, super_calls;
static bool expected_wait;

template<typename T>
static T wire_value(const void *bytes, size_t offset)
{
    T value;
    std::memcpy(&value, static_cast<const uint8_t *>(bytes) + offset, sizeof(value));
    return value;
}

static kern_return_t respond(OSMetaClassBase *target, IORPC rpc)
{
    ++calls;
    assert(target == &service);
    assert(rpc.sendSize == 140 && rpc.replySize == 152);
    const void *request = rpc.message;
    // Offsets and literals below are independent of the C++ member declarations:
    // they come from the reviewed 24A446 request construction.
    assert(wire_value<uint32_t>(request, 4) == 140);
    assert(wire_value<uint32_t>(request, 28) == 0x4da2b68cU);
    assert(wire_value<uint32_t>(request, 32) == 3);
    assert(wire_value<uint64_t>(request, 52) == 32);
    assert(wire_value<uint32_t>(request, 60) == 0x01000100U);
    assert(wire_value<uint64_t>(request, 68) == 40);
    assert(wire_value<uint32_t>(request, 76) == 0x01000100U);
    assert(wire_value<uint64_t>(request, 84) == UINT64_C(0xbf66f4287c60ef85));
    assert(wire_value<uint64_t>(request, 92) == 0x100);
    assert(wire_value<uint64_t>(request, 100) == 3);
    assert(wire_value<uintptr_t>(request, 108) == reinterpret_cast<uintptr_t>(&service));
    assert(wire_value<uintptr_t>(request, 116) == reinterpret_cast<uintptr_t>(&function_name));
    assert(wire_value<uintptr_t>(request, 124) == reinterpret_cast<uintptr_t>(&parameters));
    assert(wire_value<uint8_t>(request, 132) == expected_wait);
    assert(rpc.kernelContent == reinterpret_cast<const IORPCMessage *>(
        static_cast<const uint8_t *>(request) + 84));
    if (transport_status != 0) {
        return transport_status;
    }
    auto *reply = reinterpret_cast<PlatformFunctionReply *>(rpc.reply);
    std::memset(reply, 0, sizeof(*reply));
    reply->mach.msgh.msgh_size = 84;
    reply->content.header.msgid = UINT64_C(0xbf66f4287c60ef85);
    reply->mach.msgh_body.msgh_descriptor_count = 1;
    reply->content.header.objectRefs = 1;
    reply->content.result = reinterpret_cast<OSDictionary *>(reply_object);
    switch (malformed_field) {
    case 0: reply->mach.msgh.msgh_size = 83; break;
    case 1: reply->content.header.msgid ^= 1; break;
    case 2: reply->mach.msgh_body.msgh_descriptor_count = 2; break;
    case 3: reply->content.header.objectRefs = 2; break;
    }
    return 0;
}

kern_return_t OSMetaClassBase::Invoke(IORPC rpc) { return respond(this, rpc); }
static kern_return_t super_dispatch(OSMetaClassBase *target, IORPC rpc)
{
    ++super_calls;
    return respond(target, rpc);
}

static void reset()
{
    calls = super_calls = 0;
    malformed_field = -1;
    transport_status = 0;
    reply_object = &returned_dictionary;
    expected_wait = true;
    returned_dictionary.release_count = wrong_type.release_count = 0;
}

int main()
{
    unsigned scenarios = 0;
    OSDictionary *result;
    reset(); result = &untouched;
    assert(service.CallPlatformFunction(&function_name, true, &parameters, &result) == 0);
    assert(result == &returned_dictionary && calls == 1 && returned_dictionary.release_count == 0);
    ++scenarios;

    reset(); reply_object = nullptr; result = &untouched;
    assert(service.CallPlatformFunction(&function_name, true, &parameters, &result) == 0);
    assert(result == nullptr); ++scenarios;

    reset(); transport_status = static_cast<int32_t>(0xe00002c0U); result = &untouched;
    assert(service.CallPlatformFunction(&function_name, true, &parameters, &result) == transport_status);
    assert(result == &untouched); ++scenarios;

    for (int i = 0; i != 4; ++i) {
        reset(); malformed_field = i; result = &untouched;
        assert(service.CallPlatformFunction(&function_name, true, &parameters, &result) == kIOReturnIPCError);
        assert(result == &untouched && returned_dictionary.release_count == 0);
        ++scenarios;
    }

    reset(); reply_object = &wrong_type; result = &untouched;
    assert(service.CallPlatformFunction(&function_name, true, &parameters, &result) == kIOReturnBadArgument);
    assert(result == nullptr && wrong_type.release_count == 1); ++scenarios;

    reset();
    assert(service.CallPlatformFunction(&function_name, true, &parameters, nullptr) == kIOReturnBadArgument);
    assert(calls == 0); ++scenarios;

    reset(); result = nullptr;
    assert(service.CallPlatformFunction(&function_name, true, &parameters, &result, super_dispatch) == 0);
    assert(result == &returned_dictionary && calls == 1 && super_calls == 1); ++scenarios;

    reset(); expected_wait = false; result = nullptr;
    assert(service.CallPlatformFunction(&function_name, false, &parameters, &result) == 0);
    assert(result == &returned_dictionary); ++scenarios;
    std::cout << "PASS: " << scenarios << " CallPlatformFunction protocol/dispatch cases\n";
}
