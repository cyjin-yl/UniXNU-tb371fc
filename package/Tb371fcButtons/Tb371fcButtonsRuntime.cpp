// SPDX-License-Identifier: BSD-2-Clause-Patent
// Power and volume keys. The PMIC reports a change with an interrupt (Linux: pm8941-pwrkey.c, pinctrl-spmi-gpio.c, spmi-pmic-arb.c);
// samples follow only until the keys are at rest. Without an interrupt they are sampled all the time.
#include <kern/thread.h>
#include <pexpert/pexpert.h>
#include "../Tb371fcCpu/SharedInterrupts.h"
#include "../Tb371fcInput/Tb371fcPmic.h"
#include "Tb371fcButtonsCore.h"
extern "C" {
volatile uint32_t tb371fc_buttons_stage, tb371fc_buttons_mask, tb371fc_buttons_changes;
volatile uint32_t tb371fc_buttons_errors, tb371fc_buttons_samples;
volatile int tb371fc_buttons_error;
}
namespace {
void (*sink)(void *, uint32_t);
void *sinkContext;

// The arbiter's line goes through pin 1 of the power domain controller, which can also end a sleep.
constexpr unsigned kArbiterSpi = 481, kPdcPin = 1;
struct Source {uint8_t bits; Window writer;} sources[2] = {{3, {}}, {1, {}}};   // power and volume down, volume up
volatile uint32_t events;

// Leaves the source masked at the arbiter; the thread clears the PMIC's latch and opens it again.
void pmicInterrupt(void *) {
    for (Source &source : sources) {
        const uint32_t status = source.writer.read(0x104);
        if (!status) continue;
        source.writer.write(0x100, 0);
        source.writer.write(0x108, status);
    }
    events = events + 1;
    thread_wakeup(const_cast<uint32_t *>(&events));
}
void rearm() {
    for (Source &source : sources) {
        if (source.writer.read(0x100) & 1) continue;
        (void)Pmic::write(source.writer, 0x14, source.bits);
        source.writer.write(0x100, 1);
    }
}
bool listen(const Pmic &pmic, int pon, int gpio) {
    static Window pdc;
    const int channels[2] = {pon, gpio};
    if (!pdc.map(0x0b220000, 0x1000)) return false;
    for (unsigned i = 0; i < 2; ++i) if (!pmic.interrupts(channels[i]) || !pmic.writer(channels[i], sources[i].writer)) return false;
    for (Source &source : sources) {
        const int channel = channels[&source - sources];
        source.writer.write(0x100, 0);
        // Both edges: type, polarity high, polarity low. The other bits of the peripheral stay as they are.
        for (uint8_t at = 0x11; at <= 0x13; ++at) {
            uint8_t old = 0;
            if (!pmic.read(channel, at, old) || !Pmic::write(source.writer, at, uint8_t(old | source.bits))) return false;
        }
        if (!Pmic::write(source.writer, 0x14, source.bits) || !Pmic::write(source.writer, 0x15, source.bits)) return false;
        source.writer.write(0x108, source.bits);
    }
    if (!tb371fc_interrupt_attach(kArbiterSpi, false, pmicInterrupt, nullptr)) return false;
    pdc.write(0x110 + 4 * kPdcPin, 4);   // level, active high
    pdc.write(0x10, pdc.read(0x10) | 1u << kPdcPin);
    rearm();
    return true;
}
void waitForKeys(uint32_t &seen, unsigned milliseconds) {
    assert_wait_timeout(const_cast<uint32_t *>(&events), THREAD_UNINT, milliseconds, NSEC_PER_MSEC);
    if (events != seen) clear_wait(current_thread(), THREAD_AWAKENED);
    thread_block(THREAD_CONTINUE_NULL);
    seen = events;
}
void publish(uint32_t mask) {
    tb371fc_buttons_mask = mask;
    tb371fc_buttons_changes = tb371fc_buttons_changes + 1;
    auto callback = __atomic_load_n(&sink, __ATOMIC_ACQUIRE);
    if (callback) callback(__atomic_load_n(&sinkContext, __ATOMIC_ACQUIRE), mask);
}
void fail(unsigned stage, int error) {
    tb371fc_buttons_stage = stage; tb371fc_buttons_error = error;
    printf("TB BUTTONS: stage=%u error=%d samples=%u changes=%u\n",stage,error,
           tb371fc_buttons_samples,tb371fc_buttons_changes);
}
void run(void *, wait_result_t) {
    // Mappings live for the boot; no reset/restart loop on ambiguous IO failure.
    static Pmic pmic;
    if (!pmic.open()) {fail(1,-19); return;}
    const int pon = pmic.channel(TB_BUTTON_PON_PPID), gpio = pmic.channel(TB_BUTTON_GPIO_PPID);
    if (pon < 0 || gpio < 0) {fail(2,-19); return;}
    uint8_t type=0, subtype=0, mode=0, pull=0, enable=0;
    const bool got = pmic.read(gpio,4,type) && pmic.read(gpio,5,subtype) && pmic.read(gpio,0x40,mode) && pmic.read(gpio,0x42,pull)
        && pmic.read(gpio,0x46,enable);
    printf("TB BUTTONS: GPIO6 type=%02x subtype=%02x mode=%02x pull=%02x enable=%02x read=%u\n",
           type,subtype,mode,pull,enable,got);
    const bool lowVoltage = subtype >= 0x10 && subtype <= 0x13;
    unsigned direction = lowVoltage ? (mode & 3) : ((mode >> 4) & 7);
    if (!got || type != 0x10 || !(enable & 0x80) || direction != 0) {fail(3,got ? -22 : -5); return;}
    tb371fc_buttons_stage = 4;
    const bool interrupts = listen(pmic,pon,gpio);
    printf("TB BUTTONS: power/volume producer started; %s, debounce=20ms\n",interrupts ? "interrupt" : "sampled");
    TbButtonsDebounce debounce = {};
    unsigned errors = 0, quiet = 0;
    uint32_t seen = 0;
    for (;;) {
        // At rest a sample each second is enough: it only guards against a lost interrupt.
        if (interrupts && quiet >= 5) {waitForKeys(seen,1000); quiet = 0; rearm();}
        else IOSleep(10);
        ++quiet;
        uint8_t ponStatus = 0, gpioStatus = 0;
        const bool read = pmic.read(pon,TB_BUTTON_RT_STS,ponStatus) && pmic.read(gpio,TB_BUTTON_RT_STS,gpioStatus);
        tb371fc_buttons_samples = tb371fc_buttons_samples + 1;
        if (!read) {
            tb371fc_buttons_errors = tb371fc_buttons_errors + 1;
            debounce.seen = 0; // Failed reads cannot count toward consecutive samples.
            if (++errors < 3) continue;
            if (tb371fc_buttons_mask) publish(0); // Never leave a held HID key on IO loss.
            fail(5,-5); return;
        }
        errors = 0;
        if (!tb_buttons_step(&debounce,tb_buttons_decode(ponStatus,gpioStatus))) continue;
        publish(debounce.stable);
        printf("TB BUTTONS: mask=%x pon=%02x gpio6=%02x changes=%u\n",debounce.stable,
               ponStatus,gpioStatus,tb371fc_buttons_changes);
    }
}
}
extern "C" void native_buttons_set_sink(void (*callback)(void *, uint32_t), void *context) {
    __atomic_store_n(&sink,static_cast<void (*)(void *, uint32_t)>(nullptr),__ATOMIC_RELEASE);
    __atomic_store_n(&sinkContext,context,__ATOMIC_RELEASE);
    __atomic_store_n(&sink,callback,__ATOMIC_RELEASE);
}
extern "C" void tb371fc_buttons_start(void) {
    static bool started;
    unsigned enabled = 0;
    if (started || !PE_parse_boot_argn("tb371fc-buttons",&enabled,sizeof enabled) || enabled != 1) return;
    started = true;
    tb371fc_buttons_stage = 1;
    thread_t worker = THREAD_NULL;
    kern_return_t rc = kernel_thread_start(run,nullptr,&worker);
    if (!rc) thread_deallocate(worker); else fail(0,rc);
}
