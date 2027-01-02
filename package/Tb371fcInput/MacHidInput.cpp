// SPDX-License-Identifier: BSD-2-Clause-Patent
// The panel's touch and the keyboard cover as HID devices of macOS. Both are subclasses of the unchanged IOHIDDevice of the user's own
// IOHIDFamily; Apple's IOHIDEventDriver, hidd and WindowServer do the rest.
//   tb371fc-touch=1     the Novatek touch controller (Tb371fcTouch) as an absolute pointer, see Tb371fcPointer.h
//   tb371fc-keyboard=1  the keyboard cover, HID over I2C on SE13: its own report descriptor and its own reports
//   tb371fc-buttons=1   the volume keys (Tb371fcButtons, reads the PMIC only)
//   tb371fc-input-test=1  a pointer and a plain keyboard that root moves through kern.tb_input, see InputTestSysctl.c
// The class declaration is made from the kernelcache by scripts/route_a_native_input.py and stays in the private build output.
#include "HidDevice.generated.h"
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOCatalogue.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <kern/clock.h>
#include <kern/startup.h>
#include <libkern/c++/OSKext.h>
#include <libkern/c++/OSUnserialize.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>

#include "Tb371fcPointer.h"
#include "Tb371fcTouchpad.h"
#include "../Tb371fcButtons/Tb371fcButtonsCore.h"
#include "Tb371fcEngine.h"
extern "C" {
#include "../Tb371fcCpu/SharedInterrupts.h"
#include "../Tb371fcTouch/Tb371fcTouchPublish.h"
void tb371fc_touch_start(void);
void native_buttons_set_sink(void (*callback)(void *, uint32_t), void *context);
void tb371fc_buttons_start(void);
bool tb371fc_backlight_key(void);
bool tb371fc_backlight_is_dark(void);
extern volatile uint32_t native_touch_seq, native_touch_count;
extern volatile int native_touch_xs[], native_touch_ys[], native_touch_ids[];
int tb371fc_input_test(const char *line);
Tb371fcTouchpadCount tb371fc_touchpad_count;    // kern.tb_touchpad
// kern.tb_touchpad_trace: the last frames as steps, never where the finger is. Each: the slots' status bytes, ms since the frame before, the step of
// the first contact, the step that was reported.
int16_t tb371fc_touchpad_trace[128][10];
uint32_t tb371fc_touchpad_traced;
char tb371fc_input_test_line[64];      // the same for a debugger that writes it into memory
}

namespace {
constexpr const char *kFamily = "com.apple.iokit.IOHIDFamily", *kClass = "Tb371fcHidDevice";

// One report: buttons 1-3, absolute X and Y, wheel, AC pan.
constexpr uint8_t kPointerDescriptor[] = {
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00,
    0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x03, 0x81, 0x02, 0x75, 0x05, 0x95, 0x01, 0x81, 0x03,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02,
    0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0x05, 0x0c, 0x0a, 0x38, 0x02, 0x81, 0x06, 0xc0, 0xc0,
};

// The fingers on the panel: ten times {tip, in range, a finger and no palm, untouch}, its number, X, Y. Untouch makes the event driver send the
// fingers as one event with a child each, as WindowServer's direct touch wants them. The number is the place in the report.
#define TB_FINGER 0x05, 0x0d, 0x09, 0x22, 0xa1, 0x02, 0x09, 0x42, 0x09, 0x32, 0x09, 0x47, 0x09, 0x34, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, \
    0x04, 0x81, 0x02, 0x09, 0x51, 0x25, 0x0f, 0x75, 0x04, 0x95, 0x01, 0x81, 0x02, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x26, 0xff, 0x7f, \
    0x75, 0x10, 0x95, 0x02, 0x81, 0x02, 0xc0
constexpr uint8_t kTouchDescriptor[] = {
    0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, TB_FINGER, TB_FINGER, TB_FINGER, TB_FINGER, TB_FINGER, TB_FINGER, TB_FINGER, TB_FINGER, TB_FINGER,
    TB_FINGER, 0xc0,
};
constexpr unsigned kFingers = TB371FC_TOUCH_CONTACTS, kFingerBytes = 5;

// The cover's touchpad. Report 1: buttons 1-2, X, Y, wheel, AC pan, all relative; report 2: a keyboard for the strokes of three fingers.
constexpr uint8_t kTouchpadDescriptor[] = {
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x85, 0x01, 0x09, 0x01, 0xa1, 0x00,
    0x05, 0x09, 0x19, 0x01, 0x29, 0x02, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x02, 0x81, 0x02, 0x75, 0x06, 0x95, 0x01, 0x81, 0x03,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38, 0x16, 0x01, 0x80, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x03, 0x81, 0x06,
    0x05, 0x0c, 0x0a, 0x38, 0x02, 0x95, 0x01, 0x81, 0x06, 0xc0, 0xc0,
    0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x85, 0x02, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02,
    0x19, 0x00, 0x29, 0xe7, 0x26, 0xe7, 0x00, 0x75, 0x08, 0x95, 0x01, 0x81, 0x00, 0xc0,
};

// A pen on the screen: tip, two barrel buttons, in range; X, Y; pressure; tilt in degrees.
constexpr uint8_t kPenDescriptor[] = {
    0x05, 0x0d, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x20, 0xa1, 0x00,
    0x09, 0x42, 0x09, 0x44, 0x09, 0x5a, 0x09, 0x32, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x04, 0x81, 0x02, 0x95, 0x04, 0x81, 0x03,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02,
    0x05, 0x0d, 0x09, 0x30, 0x26, 0xff, 0x0f, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x3d, 0x09, 0x3e, 0x15, 0xc4, 0x25, 0x3c, 0x35, 0xc4, 0x45, 0x3c, 0x65, 0x14, 0x75, 0x08, 0x95, 0x02, 0x81, 0x02, 0xc0, 0xc0,
};

// A boot protocol keyboard, for the test only.
constexpr uint8_t kTestKeyboardDescriptor[] = {
    0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02,
    0x75, 0x08, 0x95, 0x01, 0x81, 0x01, 0x19, 0x00, 0x2a, 0xff, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x06, 0x81, 0x00, 0xc0,
};

// Consumer control: volume up, volume down, power.
constexpr uint8_t kButtonsDescriptor[] = {
    0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x03, 0x09, 0xe9, 0x09, 0xea, 0x09, 0x30, 0x81, 0x02,
    0x75, 0x05, 0x95, 0x01, 0x81, 0x03, 0xc0,
};

struct Identity {
    const uint8_t *descriptor;
    size_t length;
    const char *transport, *product;
    uint32_t vendor, productID, version;
    int (*output)(const uint8_t *report, size_t length);   // the host's output report, or null
};

class LateMetaClass final : public OSMetaClass {
public:
    LateMetaClass(const OSMetaClass *parent, unsigned size) : OSMetaClass(kClass, parent, size) {}
    OSObject *alloc() const override;
    static void *operator new(size_t, void *storage) {return storage;}
};
alignas(LateMetaClass) uint8_t metaStorage[sizeof(LateMetaClass)];
LateMetaClass *lateMeta;

class Tb371fcHidDevice final : public IOHIDDevice {
    const Identity *identity;

public:
    Tb371fcHidDevice() : IOHIDDevice(lateMeta), identity(nullptr) {lateMeta->instanceConstructed();}
    static void *operator new(size_t size);
    static void operator delete(void *memory, size_t size);
    const OSMetaClass *getMetaClass() const override {return lateMeta;}

    static Tb371fcHidDevice *publish(const Identity *identity) {
        auto *device = static_cast<Tb371fcHidDevice *>(lateMeta->alloc());
        IOService *platform = IOService::getPlatform();
        if (!device) return nullptr;
        device->identity = identity;
        if (device->init(nullptr)) {
            IORegistryEntry *entry = device;
            entry->setProperty("HIDDefaultBehavior", kOSBooleanTrue);
            entry->setProperty("Built-In", kOSBooleanTrue);
            if (device->attach(platform)) {
                if (device->start(platform)) return device;
                device->detach(platform);
            }
        }
        device->release();
        return nullptr;
    }
    IOReturn send(const void *report, size_t length) {
        IOBufferMemoryDescriptor *memory = IOBufferMemoryDescriptor::withBytes(report, length, kIODirectionNone);
        if (!memory) return kIOReturnNoMemory;
        const IOReturn result = handleReport(memory, kIOHIDReportTypeInput, 0);
        memory->release();
        return result;
    }

    IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override {
        *out = IOBufferMemoryDescriptor::withBytes(identity->descriptor, identity->length, kIODirectionNone);
        return *out ? kIOReturnSuccess : kIOReturnNoMemory;
    }
    OSString *newTransportString() const override {return OSString::withCString(identity->transport);}
    OSString *newManufacturerString() const override {return OSString::withCString("Lenovo");}
    OSString *newProductString() const override {return OSString::withCString(identity->product);}
    OSNumber *newVendorIDNumber() const override {return OSNumber::withNumber(identity->vendor, 32);}
    OSNumber *newProductIDNumber() const override {return OSNumber::withNumber(identity->productID, 32);}
    OSNumber *newVersionNumber() const override {return OSNumber::withNumber(identity->version, 32);}
    IOReturn setReport(IOMemoryDescriptor *memory, IOHIDReportType type, IOOptionBits) override {
        uint8_t report[16];
        const size_t length = memory ? memory->getLength() : 0;
        if (type != kIOHIDReportTypeOutput || !identity->output) return kIOReturnUnsupported;
        if (!length || length > sizeof(report)) return kIOReturnBadArgument;
        if (memory->prepare(kIODirectionOut) != kIOReturnSuccess) return kIOReturnNoMemory;
        const bool whole = memory->readBytes(0, report, length) == length;
        memory->complete(kIODirectionOut);
        return whole && identity->output(report, length) == 0 ? kIOReturnSuccess : kIOReturnIOError;
    }
};
OSDefineOperatorMethods(Tb371fcHidDevice)
OSObject *LateMetaClass::alloc() const {return new Tb371fcHidDevice;}

// The parent class exists only once the family has been started, so the class cannot be registered by a static constructor.
bool registerClass() {
    if (OSKext::loadKextWithIdentifier(kFamily, false, true, kOSKextExcludeNone, kOSKextExcludeNone) != kOSReturnSuccess) return false;
    const OSSymbol *parentName = OSSymbol::withCString("IOHIDDevice");
    void *handle = OSMetaClass::preModLoad(IOService::metaClass->getKmodName()->getCStringNoCopy());
    if (!handle || !parentName) return false;
    const OSMetaClass *parent = OSMetaClass::getMetaClassWithName(parentName);
    if (parent && parent->getClassSize() == sizeof(IOHIDDevice))
        lateMeta = new (metaStorage) LateMetaClass(parent, sizeof(Tb371fcHidDevice));
    parentName->release();
    return OSMetaClass::postModLoad(handle) == kOSReturnSuccess && lateMeta;
}
uint64_t milliseconds() {
    uint64_t now, value;
    clock_get_uptime(&now);
    absolutetime_to_nanoseconds(now, &value);
    return value / 1000000;
}
bool enabled(const char *argument) {
    uint32_t value = 0;
    return PE_parse_boot_argn(argument, &value, sizeof(value)) && value == 1;
}

// ---- The touch panel -------------------------------------------------------------------------------------------------------------
constexpr Identity kPointer = {kPointerDescriptor, sizeof(kPointerDescriptor), "SPI", "TB371FC touch screen", 0x17ef, 0x6068, 1, nullptr};
constexpr Identity kTestKeyboard = {kTestKeyboardDescriptor, sizeof(kTestKeyboardDescriptor), "SPI", "TB371FC test keyboard", 0x17ef, 1, 1,
                                    nullptr};
constexpr Identity kButtons = {kButtonsDescriptor, sizeof(kButtonsDescriptor), "SPMI", "TB371FC side keys", 0x17ef, 2, 1, nullptr};
constexpr uint32_t kTouchpadProduct = 4;
constexpr Identity kTouchpad = {kTouchpadDescriptor, sizeof(kTouchpadDescriptor), "I2C", "TB371FC keyboard cover touchpad", 0x17ef,
                                kTouchpadProduct, 1, nullptr};
constexpr Identity kTouch = {kTouchDescriptor, sizeof(kTouchDescriptor), "SPI", "TB371FC multi-touch screen", 0x17ef, 5, 1, nullptr};
constexpr Identity kPen = {kPenDescriptor, sizeof(kPenDescriptor), "SPI", "TB371FC pen", 0x17ef, 3, 1, nullptr};
Tb371fcHidDevice *pointerDevice, *touchDevice, *touchpadDevice, *penDevice, *testKeyboard, *buttonsDevice;
volatile bool directTouch;          // fingers go to the system as fingers, and not as the pointer
volatile uint32_t touchFrames;
volatile bool penNear;              // the hand that writes also touches the glass: no fingers while the pen is there

int8_t degrees(int value) {return int8_t(value < -60 ? -60 : value > 60 ? 60 : value);}
void written(void *, const Tb371fcStylusState *pen) {
    static uint8_t last[9];         // only the touch thread comes here
    const bool there = pen->present && (pen->distance || pen->pressure) && !tb371fc_backlight_is_dark();
    uint8_t wire[sizeof(last)];
    memcpy(wire, last, sizeof(wire));       // the pen leaves where it was
    wire[0] = 0;
    wire[5] = wire[6] = 0;
    if (there) {
        uint16_t x, y;              // the panel stands on its side: tb371fc_touch_to_landscape_raw(), and the tilt turns with it
        tb371fc_touch_to_landscape_raw(pen->native_x, pen->native_y, &x, &y);
        x = uint16_t(uint32_t(x) * 0x7fff / TB371FC_TOUCH_Y_MAX);
        y = uint16_t(uint32_t(y) * 0x7fff / TB371FC_TOUCH_X_MAX);
        const uint16_t pressure = pen->pressure > 4095 ? 4095 : pen->pressure;
        const uint8_t now[] = {uint8_t((pressure ? 1 : 0) | (pen->btn1 ? 2 : 0) | (pen->btn2 ? 4 : 0) | 8), uint8_t(x), uint8_t(x >> 8), uint8_t(y),
                               uint8_t(y >> 8), uint8_t(pressure), uint8_t(pressure >> 8), uint8_t(degrees(pen->tilt_y)), uint8_t(degrees(-pen->tilt_x))};
        memcpy(wire, now, sizeof(wire));
    }
    penNear = there;
    if (!memcmp(wire, last, sizeof(wire))) return;
    memcpy(last, wire, sizeof(last));
    penDevice->send(wire, sizeof(wire));
}

void touched(void *) {
    __atomic_add_fetch(&touchFrames, 1, __ATOMIC_RELEASE);
    thread_wakeup(const_cast<uint32_t *>(&touchFrames));
}
// The fingers of one consistent frame, 0..TB371FC_POINTER_MAX.
unsigned fingers(int32_t *xs, int32_t *ys, int32_t *ids, unsigned limit) {
    for (unsigned attempt = 0; attempt < 100; ++attempt) {
        const uint32_t before = __atomic_load_n(&native_touch_seq, __ATOMIC_ACQUIRE);
        if (before & 1) {IODelay(1); continue;}
        unsigned count = native_touch_count;
        if (count > limit) count = limit;
        for (unsigned i = 0; i < count; ++i) {
            xs[i] = native_touch_xs[i] * TB371FC_POINTER_MAX / int(TB371FC_HID_INPUT_X_MAX - 1);
            ys[i] = native_touch_ys[i] * TB371FC_POINTER_MAX / int(TB371FC_HID_INPUT_Y_MAX - 1);
            ids[i] = native_touch_ids[i];
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (native_touch_seq == before) return count;
    }
    return 0;
}
// One frame as a report of the touch screen. A finger that went up keeps its last position.
void touchScreen(unsigned count, const int32_t *xs, const int32_t *ys, const int32_t *ids) {
    static uint8_t last[kFingers * kFingerBytes];       // only the pointer thread comes here
    static bool begun;
    uint8_t wire[sizeof(last)];
    memcpy(wire, last, sizeof(wire));
    for (unsigned slot = 0; slot < kFingers; ++slot) wire[slot * kFingerBytes] = uint8_t(slot << 4 | 8 | 4);
    for (unsigned i = 0; i < count; ++i) {
        const unsigned slot = unsigned(ids[i] - 1);     // the controller counts from 1
        if (slot >= kFingers) continue;
        uint8_t *finger = wire + slot * kFingerBytes;
        finger[0] = uint8_t(slot << 4 | 4 | 2 | 1);
        finger[1] = uint8_t(xs[i]); finger[2] = uint8_t(xs[i] >> 8);
        finger[3] = uint8_t(ys[i]); finger[4] = uint8_t(ys[i] >> 8);
    }
    if (begun ? !memcmp(wire, last, sizeof(wire)) : !count) return;
    begun = true;
    memcpy(last, wire, sizeof(last));
    const IOReturn sent = touchDevice->send(wire, sizeof(wire));
    static unsigned failed;
    if (sent != kIOReturnSuccess && ++failed <= 4) IOLog("TB INPUT: touch report %x\n", sent);
}
void pointer(void *, wait_result_t) {
    static Tb371fcPointer state;
    uint32_t seen = 0, reports = 0, failed = 0;
    int busy = 0;
    for (;;) {
        if (busy) assert_wait_timeout(const_cast<uint32_t *>(&touchFrames), THREAD_UNINT, 8, NSEC_PER_MSEC);
        else assert_wait(const_cast<uint32_t *>(&touchFrames), THREAD_UNINT);
        const uint32_t frames = __atomic_load_n(&touchFrames, __ATOMIC_ACQUIRE);
        if (frames != seen) clear_wait(current_thread(), THREAD_AWAKENED);
        thread_block(THREAD_CONTINUE_NULL);
        seen = __atomic_load_n(&touchFrames, __ATOMIC_ACQUIRE);
        int32_t xs[kFingers] = {}, ys[kFingers] = {}, ids[kFingers] = {};
        Tb371fcPointerReport report;
        const unsigned count = penNear || tb371fc_backlight_is_dark() ? 0 : fingers(xs, ys, ids, kFingers);
        const bool direct = directTouch && touchDevice;
        if (touchDevice) touchScreen(direct ? count : 0, xs, ys, ids);
        const int result = tb371fc_pointer_step(&state, direct ? 0 : count > 2 ? 2 : count, xs, ys, milliseconds(), &report);
        busy = result & 2;
        if (!(result & 1)) continue;
        const uint8_t wire[] = {report.buttons, uint8_t(report.x), uint8_t(report.x >> 8), uint8_t(report.y), uint8_t(report.y >> 8),
                                uint8_t(report.wheel), uint8_t(report.pan)};
        const IOReturn sent = pointerDevice->send(wire, sizeof(wire));
        if (sent != kIOReturnSuccess && ++failed <= 4) IOLog("TB INPUT: pointer report %x\n", sent);
        if (++reports == 1) IOLog("TB INPUT: first pointer report\n");   // no positions in the log
    }
}

// ---- The keys on the edge ----------------------------------------------------------------------------------------------------------
// The power key switches the backlight off and on. macOS sees it only when its own display sleep made the panel dark, and wakes the display
// then. Otherwise it would put the machine to sleep, and nothing here can wake it yet.
void pressed(void *, uint32_t mask) {
    static bool power, wake;
    if (bool(mask & TB_BUTTON_POWER) != power) {
        power = !power;
        wake = power && tb371fc_backlight_key();
    }
    const uint8_t report = uint8_t((mask & TB_BUTTON_VOLUME_UP ? 1 : 0) | (mask & TB_BUTTON_VOLUME_DOWN ? 2 : 0) | (wake ? 4 : 0));
    static uint8_t last;            // only the producer's thread comes here
    if (report == last) return;
    last = report;
    buttonsDevice->send(&report, 1);
}

// ---- The keyboard cover ----------------------------------------------------------------------------------------------------------
constexpr uint64_t kNorth = 0x0f900000, kSouth = 0x0f500000;       // TLMM, pinctrl-sm8250.c
constexpr uint32_t kInterruptPin = 110, kWakePin = 108, kResetPin = 114;          // sm8250-lenovo-tb371fc.dts, keyboard-cover@60
// GCC: wrapper 1's core 2x, core, both AHB clocks and engine 5 in APCS_CLOCK_BRANCH_ENA_VOTE_1 (gcc-sm8250.c).
constexpr uint32_t kVoteBits = 1u << 18 | 1u << 19 | 1u << 20 | 1u << 21 | 1u << 27, kEngineClock = 0x5fc;
struct Keyboard {
    Window vote, clocks, engine, data, line, wake, reset;
    tb371fc_geni_i2c_t bus = {};
    tb371fc_kbd_hid_desc_t descriptor = {};
    uint8_t reportDescriptor[2048], wire[256];
    size_t reportLength = 0;
    Identity identity = {};
    IOLock *lock = nullptr;
};
Keyboard *keyboardState;

// The cover has keys of a PC as consumer controls that mean nothing to a host: 0x390 is the Windows key, AC Back is Esc, and 0x398 and 0x399
// are Page Up and Page Down by the user's choice on Linux. Name them in the report descriptor as the keys they are (usages with their page);
// left GUI is Command here. Linux does it with a hwdb entry.
size_t nameKeys(uint8_t *descriptor, size_t length, size_t room) {
    static constexpr uint8_t kKeys[][2][5] = {{{0x0a, 0x90, 0x03}, {0x0b, 0xe3, 0x00, 0x07, 0x00}}, {{0x0a, 0x24, 0x02}, {0x0b, 0x29, 0x00, 0x07, 0x00}},
        {{0x0a, 0x98, 0x03}, {0x0b, 0x4b, 0x00, 0x07, 0x00}}, {{0x0a, 0x99, 0x03}, {0x0b, 0x4e, 0x00, 0x07, 0x00}}};
    for (size_t at = 0; at < length;) {
        for (const auto &key : kKeys)
            if (at + 3 <= length && length + 2 <= room && !memcmp(descriptor + at, key[0], 3)) {
                memmove(descriptor + at + 5, descriptor + at + 3, length - at - 3);
                memcpy(descriptor + at, key[1], 5);
                length += 2;
                break;
            }
        const unsigned size = descriptor[at] & 3;
        at += 1 + (size == 3 ? 4 : size);
    }
    return length;
}

constexpr uint8_t kCoverStatus = 6;
IOLock *touchpadLock;

// The physical cover, timer ticks and kern.tb_input share one pointer.
// Serialize HID delivery with the gesture update, independently of the I2C lock.
bool touchpadLocked(const uint8_t *report, size_t length) {
    static Tb371fcTouchpad state;
    static Tb371fcTouchpadFrame frame;
    if (report && length >= 2 && report[0] == kCoverStatus && !(report[1] & 1)) {
        // An ordinary lift here could turn an interrupted gesture into a tap.
        const uint8_t buttons = state.buttons;
        const Tb371fcTouchpadCount count = state.count;
        state = {};
        state.count = count;
        frame = {};
        if (buttons) {
            const uint8_t release[10] = {1};
            if (touchpadDevice->send(release, sizeof(release)) != kIOReturnSuccess)
                state.buttons = buttons;   // retry on a repeated detach
        }
        return false;
    }
    Tb371fcTouchpadFrame next = frame;
    int16_t *trace = nullptr;
    if (report && !tb371fc_touchpad_decode(report, length, &next)) return state.click || state.running;
    if (report) {
        const uint64_t now = milliseconds();
        const bool fresh = tb371fc_touchpad_fresh(&state, &next, now);
        if (!fresh) {
            tb371fc_touchpad_count = state.count;
            return state.click || state.running;
        }
        trace = tb371fc_touchpad_trace[tb371fc_touchpad_traced++ & 127];
        for (unsigned slot = 0; slot < TB371FC_TOUCHPAD_CONTACTS; ++slot) trace[slot] = report[4 + 5 * slot];
        trace[5] = int16_t(state.silence > 9999 ? 9999 : state.silence);
        const bool both = next.count && frame.count;
        trace[6] = both ? int16_t(next.contacts[0].x - frame.contacts[0].x) : int16_t(0);
        trace[7] = both ? int16_t(next.contacts[0].y - frame.contacts[0].y) : int16_t(0);
        frame = next;
    }
    Tb371fcTouchpadReport out;
    const int result = tb371fc_touchpad_step(&state, &frame, milliseconds(), &out);
    tb371fc_touchpad_count = state.count;
    if (trace) {trace[8] = result & 1 ? out.dx : int16_t(0); trace[9] = result & 1 ? out.dy : int16_t(0);}
    if (result & 1) {
        const uint8_t wire[] = {1, out.buttons, uint8_t(out.dx), uint8_t(out.dx >> 8), uint8_t(out.dy), uint8_t(out.dy >> 8), uint8_t(out.wheel),
                                uint8_t(out.wheel >> 8), uint8_t(out.pan), uint8_t(out.pan >> 8)};
        touchpadDevice->send(wire, sizeof(wire));
    }
    if ((result & 1) && out.swipe) {    // Control and an arrow: Mission Control, the windows of this program, the next and the previous space
        static constexpr uint8_t kArrows[] = {0, 0x52, 0x51, 0x4f, 0x50};
        const uint8_t down[] = {2, 1, kArrows[out.swipe]}, up[] = {2, 0, 0};
        touchpadDevice->send(down, sizeof(down));
        touchpadDevice->send(up, sizeof(up));
    }
    return result & 2;
}

bool touchpadReady() {
    return __atomic_load_n(&touchpadDevice, __ATOMIC_ACQUIRE) != nullptr;
}

bool touchpad(const uint8_t *report, size_t length) {
    if (!touchpadReady()) return false;
    IOLockLock(touchpadLock);
    const bool busy = touchpadLocked(report, length);
    IOLockUnlock(touchpadLock);
    return busy;
}

struct CoverInput {
    bool detached, busy;
    uint8_t heldLength[kCoverStatus];   // lengths only, never retain the keys
};

// Report 6 is absent from the HID input descriptor. The controller stays
// on SE13 after removal. Only bit 0 means attached (board patches 0060/0068).
bool coverReport(CoverInput &cover, Tb371fcHidDevice *device, const uint8_t *report, size_t length) {
    if (!length) return false;
    const uint8_t id = report[0];
    if (id == kCoverStatus) {
        if (length < 2) return false;
        cover.detached = !(report[1] & 1);
        if (!cover.detached) return false;
        cover.busy = touchpad(report, length);
        uint8_t release[sizeof(Keyboard::wire)] = {};
        for (uint8_t key = 1; key < kCoverStatus; ++key) {
            if (!cover.heldLength[key]) continue;
            release[0] = key;
            if (device->send(release, cover.heldLength[key]) == kIOReturnSuccess)
                cover.heldLength[key] = 0;
        }
        return true;
    }
    if (cover.detached) return false;
    if (id == TB371FC_TOUCHPAD_REPORT && touchpadReady()) {
        cover.busy = touchpad(report, length);
        return true;
    }
    if (device->send(report, length) != kIOReturnSuccess) return false;
    if (id && id < kCoverStatus && id != TB371FC_TOUCHPAD_REPORT && length > 1 && length <= sizeof(Keyboard::wire) - 2) {
        bool held = false;
        for (size_t i = 1; i < length; ++i) held |= report[i] != 0;
        cover.heldLength[id] = held ? uint8_t(length) : 0;
    }
    return false;
}

int keyboardOutput(const uint8_t *report, size_t length) {
    Keyboard &k = *keyboardState;
    uint8_t wire[4 + 16];
    if (!k.descriptor.max_output_len || length + 2 > k.descriptor.max_output_len || length > 16) return -1;
    wire[0] = uint8_t(k.descriptor.output_reg); wire[1] = uint8_t(k.descriptor.output_reg >> 8);
    wire[2] = uint8_t(length + 2); wire[3] = 0;
    memcpy(wire + 4, report, length);
    IOLockLock(k.lock);
    const int status = tb371fc_geni_i2c_write(&k.bus, TB371FC_KBD_HID_I2C_ADDR, wire, length + 4, 0);
    IOLockUnlock(k.lock);
    return status;
}
// Reset low, wake low; then wake and reset high and 120 ms for the cover's controller, as i2c-hid-of does for this board.
bool powerKeyboard(Keyboard &k) {
    if (!k.vote.map(kGccVotes, 0x1000) || !k.clocks.map(kGccEngines1, 0x1000) || !k.engine.map(TB371FC_GENI_I2C_SE13_KBD_HID_PA, 0x4000) ||
        !k.data.map(kSouth + 36 * kPin, 2 * kPin) || !k.line.map(kNorth + kInterruptPin * kPin, kPin) ||
        !k.wake.map(kNorth + kWakePin * kPin, kPin) || !k.reset.map(kNorth + kResetPin * kPin, kPin)) return false;
    if (!engineClock(k.vote, k.clocks, kVoteBits, kEngineClock)) {IOLog("TB INPUT: the keyboard's engine has no clock\n"); return false;}
    for (unsigned pin = 0; pin < 2; ++pin) k.data.write(pin * kPin, 1u << 2 | 0u << 6 | 3u);   // qup13, 2 mA, pull up
    k.line.write(0, 3);                                                                        // input, pull up
    k.reset.write(4, 0); k.reset.write(0, 1u << 9);
    k.wake.write(4, 0); k.wake.write(0, 1u << 9);
    IOSleep(10);
    k.wake.write(4, 2);
    IOSleep(1);
    k.reset.write(4, 2);
    IOSleep(120);
    return true;
}
// GPIO110 may already be low for a cover status report when RESET is sent.
// Only a zero length completes RESET. Drain whole reports before publishing
// the device, keeping the existing five-second allowance for quiet covers.
int resetKeyboard(Keyboard &k) {
    if (k.descriptor.max_input_len < 3 || k.descriptor.max_input_len > sizeof(k.wire)) return TB371FC_I2C_ERR_RANGE;
    const uint8_t command[4] = {uint8_t(k.descriptor.command_reg), uint8_t(k.descriptor.command_reg >> 8), 0, 1};
    int status = tb371fc_geni_i2c_write(&k.bus, TB371FC_KBD_HID_I2C_ADDR, command, sizeof(command), 0);
    const uint64_t began = milliseconds();
    unsigned pending = 0;
    bool completed = false;
    while (!status && milliseconds() - began < 5000) {
        if (!(k.line.read(4) & 1)) {
            size_t length = 0;
            status = tb371fc_kbd_hid_read_input(&k.bus, &k.descriptor, k.wire, sizeof(k.wire), &length);
            if (status) break;
            if (!length) {
                completed = true;
                break;
            }
            if (++pending == 16) {
                status = TB371FC_I2C_ERR_BUSY;
                break;
            }
        }
        IOSleep(5);
    }
    IOLog("TB INPUT: keyboard reset %d after %u ms, sentinel %u, pending %u\n",
          status, unsigned(milliseconds() - began), unsigned(completed), pending);
    return status;
}

int readKeyboardReportDescriptor(Keyboard &k) {
    for (unsigned attempt = 1; ; ++attempt) {
        const int status = tb371fc_kbd_hid_read_report_descriptor(&k.bus, &k.descriptor, k.reportDescriptor,
                                                                   sizeof(k.reportDescriptor), &k.reportLength);
        if (status != TB371FC_I2C_ERR_TIMEOUT || attempt == 3) return status;
        // The transport requested ABORT. SE13 can stop with the failed
        // descriptor's last 16 words still in RX. This thread exclusively
        // owns the engine until it publishes the cover.
        IOSleep(20 * attempt);
        const uint32_t active = k.engine.read(GENI_SE_STATUS_OFF) & 1u;
        const uint32_t rx = k.engine.read(GENI_SE_RX_FIFO_STATUS_OFF) & GENI_I2C_RX_FIFO_WC_MASK;
        const uint32_t tx = k.engine.read(GENI_SE_TX_FIFO_STATUS_OFF) & GENI_I2C_RX_FIFO_WC_MASK;
        IOLog("TB INPUT: keyboard descriptor timeout %u, active %u rx %u tx %u\n", attempt, active, rx, tx);
        if (active || tx || rx > GENI_I2C_FIFO_DEPTH_WORDS) return status;
        for (uint32_t left = rx; left; --left) {
            (void)k.engine.read(GENI_SE_RX_FIFOn_OFF);
            const uint32_t remaining = k.engine.read(GENI_SE_RX_FIFO_STATUS_OFF) & GENI_I2C_RX_FIFO_WC_MASK;
            if (remaining != left - 1) return status;
        }
        if (rx) {
            // Reject a refill or a new transaction. Read the entire
            // descriptor again from its register, starting at byte zero.
            if ((k.engine.read(GENI_SE_STATUS_OFF) & 1u) ||
                (k.engine.read(GENI_SE_TX_FIFO_STATUS_OFF) & GENI_I2C_RX_FIFO_WC_MASK) ||
                (k.engine.read(GENI_SE_RX_FIFO_STATUS_OFF) & GENI_I2C_RX_FIFO_WC_MASK)) return status;
            IOLog("TB INPUT: keyboard discarded %u words after descriptor abort\n", rx);
        }
    }
}

void keyboard(void *, wait_result_t) {
    auto *k = static_cast<Keyboard *>(IOMallocZero(sizeof(Keyboard)));
    if (!k || !(k->lock = IOLockAlloc()) || !powerKeyboard(*k)) return;
    keyboardState = k;
    IOLog("TB INPUT: keyboard engine firmware %08x fifo off %u\n", k->engine.read(0x68), k->engine.read(0x64) & 1);
    int status = engineStart(k->bus, k->engine);
    for (unsigned attempt = 0; !status && attempt < 5; ++attempt) {
        status = tb371fc_kbd_hid_read_descriptor(&k->bus, &k->descriptor);
        if (!status) break;
        if (attempt < 4) {IOSleep(20); status = 0;}
    }
    if (!status) status = tb371fc_kbd_hid_set_power(&k->bus, &k->descriptor, 0);
    if (!status) {IOSleep(60); status = resetKeyboard(*k);}
    if (!status) status = readKeyboardReportDescriptor(*k);
    IOLog("TB INPUT: keyboard cover %d, report descriptor %lu bytes, input %u\n", status, k->reportLength, k->descriptor.max_input_len);
    if (status) return;
    k->reportLength = nameKeys(k->reportDescriptor, k->reportLength, sizeof(k->reportDescriptor));
    k->identity = {k->reportDescriptor, k->reportLength, "I2C", "TB371FC keyboard cover", k->descriptor.vendor_id, k->descriptor.product_id,
                   k->descriptor.version_id, keyboardOutput};
    Tb371fcHidDevice *device = Tb371fcHidDevice::publish(&k->identity);
    IOLog("TB INPUT: keyboard %s\n", device ? "published" : "not published");
    if (!device) return;
    touchpadLock = IOLockAlloc();
    if (touchpadLock) {
        auto *pad = Tb371fcHidDevice::publish(&kTouchpad);
        if (pad) __atomic_store_n(&touchpadDevice, pad, __ATOMIC_RELEASE);
        else IOLockFree(touchpadLock);
    }
    unsigned errors = 0;
    CoverInput cover = {};
    static tb371fc_pin attention;
    const bool interrupt = tb371fc_pin_attach(&attention, reinterpret_cast<volatile uint32_t *>(k->line.base), TB371FC_PIN_LEVEL_LOW);
    if (!interrupt) IOLog("TB INPUT: keyboard without interrupt, polling\n");
    for (;;) {
        if (interrupt) tb371fc_pin_wait(&attention, cover.busy ? TB371FC_TOUCHPAD_TICK_MS : 1000);
        else IOSleep(4);
        bool padReport = false;
        // The line is low as long as the cover has a report. Never log a report: it is what the user types.
        for (unsigned burst = 0; burst < 16 && !(k->line.read(4) & 1); ++burst) {
            size_t length = 0;
            IOLockLock(k->lock);
            status = tb371fc_kbd_hid_read_input(&k->bus, &k->descriptor, k->wire, sizeof(k->wire), &length);
            IOLockUnlock(k->lock);
            if (status) {
                if (++errors <= 4) IOLog("TB INPUT: keyboard read %d\n", status);
                IOSleep(errors < 100 ? 20 : 1000);      // the cover may be taken off
                break;
            }
            errors = 0;
            if (length <= 2) continue;
            if (coverReport(cover, device, k->wire + 2, length - 2)) padReport = true;
        }
        if (cover.busy && !padReport) cover.busy = touchpad(nullptr, 0);
    }
}

void start(thread_continue_t body) {
    thread_t thread;
    if (kernel_thread_start(body, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
}
void testLines(void *, wait_result_t) {
    for (;; IOSleep(200)) {
        if (!__atomic_load_n(&tb371fc_input_test_line[0], __ATOMIC_ACQUIRE)) continue;
        tb371fc_input_test(tb371fc_input_test_line);
        __atomic_store_n(&tb371fc_input_test_line[0], 0, __ATOMIC_RELEASE);
    }
}
// IOHIDEventDriver turns the reports into events. macOS 27's IOHIDFamily still has the class, but the personalities in the kernel name
// only game controllers. The keyboard's is in IOHIDEventDriver.kext, which has no code and is not in this kernel; mice and digitizers
// belong to AppleUserHIDDrivers.dext, and nothing here runs driver extensions. So give the catalogue one for our devices.
constexpr char kEventDriverPersonality[] =
    "<array><dict>"
    "<key>CFBundleIdentifier</key><string>com.apple.iokit.IOHIDFamily</string>"
    "<key>IOClass</key><string>IOHIDEventDriver</string>"
    "<key>IOProviderClass</key><string>IOHIDInterface</string>"
    "<key>HIDDefaultBehavior</key><string></string>"
    "<key>DeviceUsagePairs</key><array>"
    "<dict><key>DeviceUsagePage</key><integer>1</integer><key>DeviceUsage</key><integer>2</integer></dict>"   // mouse
    "<dict><key>DeviceUsagePage</key><integer>1</integer><key>DeviceUsage</key><integer>6</integer></dict>"   // keyboard
    "<dict><key>DeviceUsagePage</key><integer>12</integer><key>DeviceUsage</key><integer>1</integer></dict>"  // consumer control
    "<dict><key>DeviceUsagePage</key><integer>13</integer><key>DeviceUsage</key><integer>2</integer></dict>"  // pen
    "<dict><key>DeviceUsagePage</key><integer>13</integer><key>DeviceUsage</key><integer>4</integer></dict>"  // touch screen
    "</array></dict><dict>"
    // The touchpad again, with the acceleration curves of a trackpad and its 797 dots per inch (16.16).
    "<key>CFBundleIdentifier</key><string>com.apple.iokit.IOHIDFamily</string>"
    "<key>IOClass</key><string>IOHIDEventDriver</string>"
    "<key>IOProviderClass</key><string>IOHIDInterface</string>"
    "<key>IOProbeScore</key><integer>2000</integer>"
    "<key>HIDDefaultBehavior</key><string></string>"
    "<key>VendorID</key><integer>6127</integer><key>ProductID</key><integer>4</integer>"
    "<key>HIDPointerAccelerationType</key><string>HIDTrackpadAcceleration</string>"
    "<key>HIDScrollAccelerationType</key><string>HIDTrackpadScrollAcceleration</string>"
    "<key>HIDPointerResolution</key><integer>52232192</integer>"
    "<key>HIDScrollResolution</key><integer>52232192</integer>"
    "</dict><dict>"
    // The fingers again: direct touch needs to know which display they are on. macOS has one fixed UUID for a built-in display.
    "<key>CFBundleIdentifier</key><string>com.apple.iokit.IOHIDFamily</string>"
    "<key>IOClass</key><string>IOHIDEventDriver</string>"
    "<key>IOProviderClass</key><string>IOHIDInterface</string>"
    "<key>IOProbeScore</key><integer>2000</integer>"
    "<key>HIDDefaultBehavior</key><string></string>"
    "<key>VendorID</key><integer>6127</integer><key>ProductID</key><integer>5</integer>"
    "<key>DisplayIntegrated</key><true/>"
    "<key>displayUUID</key><string>37D8832A-2D66-02CA-B9F7-8F30A301B230</string>"
    "</dict></array>";
bool matchEventDriver() {
    OSObject *parsed = OSUnserializeXML(kEventDriverPersonality);
    OSArray *personalities = OSDynamicCast(OSArray, parsed);
    const bool added = personalities && gIOCatalogue && gIOCatalogue->addDrivers(personalities);
    OSSafeReleaseNULL(parsed);
    return added;
}
void publish(void *, wait_result_t) {
    while (!IOService::getPlatform()) IOSleep(100);
    OSDictionary *matching = IOService::serviceMatching("IOHIDSystem");
    IOService *system = matching ? IOService::waitForMatchingService(matching, 60 * NSEC_PER_SEC) : nullptr;
    OSSafeReleaseNULL(matching);
    const bool registered = system && registerClass();
    IOLog("TB INPUT: HID system %s, class %s\n", system ? "there" : "missing", registered ? "registered" : "not registered");
    OSSafeReleaseNULL(system);
    if (!registered) return;
    if (!matchEventDriver()) IOLog("TB INPUT: no event driver for the HID devices\n");
    if (enabled("tb371fc-keyboard")) start(keyboard);
    if (enabled("tb371fc-buttons") && (buttonsDevice = Tb371fcHidDevice::publish(&kButtons))) {
        native_buttons_set_sink(pressed, nullptr);
        tb371fc_buttons_start();
    }
    if (enabled("tb371fc-input-test")) testKeyboard = Tb371fcHidDevice::publish(&kTestKeyboard);
    if (enabled("tb371fc-touch") || enabled("tb371fc-input-test")) {
        pointerDevice = Tb371fcHidDevice::publish(&kPointer);
        IOLog("TB INPUT: pointer %s\n", pointerDevice ? "published" : "not published");
        if (!pointerDevice) return;
        if (enabled("tb371fc-touch") && (penDevice = Tb371fcHidDevice::publish(&kPen))) native_pen_set_sink(written, nullptr);
        touchDevice = Tb371fcHidDevice::publish(&kTouch);
        directTouch = touchDevice && enabled("tb371fc-touch-direct");
        IOLog("TB INPUT: multi-touch %s, %s\n", touchDevice ? "published" : "not published", directTouch ? "in use" : "fingers are the pointer");
        native_touch_set_sink(touched, nullptr);
        start(pointer);
        if (enabled("tb371fc-input-test")) start(testLines);
        tb371fc_touch_start();          // looks at its own boot-arg
    }
}
} // namespace

int tb371fc_input_test(const char *line) {
    unsigned count = 0, x[2] = {}, y[2] = {}, modifiers = 0, usage = 0;
    if (line[0] == 't') {
        const int fields = sscanf(line + 1, "%u %u %u %u %u", &count, &x[0], &y[0], &x[1], &y[1]);
        if (!pointerDevice || count > 2 || fields != int(1 + 2 * count)) return EINVAL;
        Tb371fcTouchFrame frame = {};
        frame.count = uint8_t(count);
        for (unsigned i = 0; i < count; ++i) {
            if (x[i] >= TB371FC_POINTER_WIDTH || y[i] >= TB371FC_POINTER_HEIGHT) return EINVAL;
            // the controller's own axes, see tb371fc_touch_to_panel_px
            frame.contacts[i].id = uint8_t(i + 1);
            frame.contacts[i].x = uint16_t((TB371FC_POINTER_HEIGHT - 1 - y[i]) * 10);
            frame.contacts[i].y = uint16_t(x[i] * 10);
        }
        tb371fc_touch_publish(&frame);
        return 0;
    }
    if (line[0] == 'w') {
        unsigned buttons = 0, pressure = 0;
        int tiltX = 0, tiltY = 0;
        if (!penDevice || sscanf(line + 1, "%u %u %u %u %d %d", &buttons, &pressure, &x[0], &y[0], &tiltX, &tiltY) != 6 || buttons > 7 ||
            pressure > 4095 || x[0] >= TB371FC_POINTER_WIDTH || y[0] >= TB371FC_POINTER_HEIGHT || tiltX < -60 || tiltX > 60 || tiltY < -60 || tiltY > 60)
            return EINVAL;
        Tb371fcStylusState pen = {};
        pen.present = buttons >> 2 & 1; pen.btn1 = buttons & 1; pen.btn2 = buttons >> 1 & 1;
        pen.native_x = uint16_t((TB371FC_POINTER_HEIGHT - 1 - y[0]) * 10); pen.native_y = uint16_t(x[0] * 10);
        pen.pressure = uint16_t(pressure); pen.distance = pressure ? 0 : 1;
        pen.tilt_y = int8_t(tiltX); pen.tilt_x = int8_t(-tiltY);
        written(nullptr, &pen);
        return 0;
    }
    if (line[0] == 'p') {
        unsigned button = 0;
        const int fields = sscanf(line + 1, "%u %u %u %u %u %u", &button, &count, &x[0], &y[0], &x[1], &y[1]);
        if (!touchpadReady() || button > 1 || count > 2 || fields != int(2 + 2 * count)) return EINVAL;
        uint8_t report[4 + 5 * TB371FC_TOUCHPAD_CONTACTS] = {TB371FC_TOUCHPAD_REPORT, uint8_t(button | count << 4)};
        for (unsigned i = 0; i < count; ++i) {
            const uint8_t contact[] = {uint8_t(i << 4 | 3), uint8_t(x[i]), uint8_t(x[i] >> 8), uint8_t(y[i]), uint8_t(y[i] >> 8)};
            memcpy(report + 4 + 5 * i, contact, sizeof(contact));
        }
        bool busy = touchpad(report, sizeof(report));
        for (unsigned ticks = 0; busy && !count && ticks < 250; ++ticks) {IOSleep(TB371FC_TOUCHPAD_TICK_MS); busy = touchpad(nullptr, 0);}
        return 0;
    }
    if (line[0] == 'g') {               // a stroke at the rate of the real touchpad; a line for each frame is far too slow
        int dx = 0, dy = 0;
        if (!touchpadReady() || sscanf(line + 1, "%u %d %d", &count, &dx, &dy) != 3 || count > 500) return EINVAL;
        for (unsigned i = 0; i <= count; ++i) {
            const int atX = 1500 + int(i) * dx, atY = 900 + int(i) * dy;
            if (atX < 0 || atY < 0 || atX > 2998 || atY > 2998) return EINVAL;
            const uint8_t report[9] = {TB371FC_TOUCHPAD_REPORT, uint8_t(i < count ? 1 << 4 : 0), 0, 0, 3, uint8_t(atX), uint8_t(atX >> 8), uint8_t(atY), uint8_t(atY >> 8)};
            uint8_t whole[4 + 5 * TB371FC_TOUCHPAD_CONTACTS] = {};
            memcpy(whole, report, i < count ? sizeof(report) : 2);
            touchpad(whole, sizeof(whole));
            IOSleep(TB371FC_TOUCHPAD_TICK_MS);
        }
        return 0;
    }
    if (line[0] == 'd') {
        if (!touchDevice || sscanf(line + 1, "%u", &count) != 1 || count > 1) return EINVAL;
        directTouch = count;
        return 0;
    }
    if (line[0] != 'k' || sscanf(line + 1, "%u %u", &modifiers, &usage) != 2 || modifiers > 255 || usage > 255 || !testKeyboard) return EINVAL;
    const uint8_t report[8] = {uint8_t(modifiers), 0, uint8_t(usage)};
    return testKeyboard->send(report, sizeof(report)) == kIOReturnSuccess ? 0 : EIO;
}
static void native_input_start(void) {
    if (enabled("tb371fc-touch") || enabled("tb371fc-keyboard") || enabled("tb371fc-buttons") || enabled("tb371fc-input-test"))
        start(publish);
}
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, native_input_start);
