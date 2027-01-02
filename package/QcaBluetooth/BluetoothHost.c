/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Bluetooth, boot-arg tb371fc-bluetooth=1: the QCA6390's second half, on serial engine 6. This file gives it power, brings it up with the
 * files of the root volume (Controller.c) and then offers the wire as /dev/cu.BLTH, the name that macOS's bluetoothd has for a controller on
 * a serial line: HCI packets with a type byte in front (H4). It is a device for one program and only looks like a terminal: the speed is the
 * chip's, whatever is asked for. The receiver uses the engine's interrupt and a polling fallback. */
#include <stdbool.h>
#include <string.h>
#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/startup.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <machine/machine_routines.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/filio.h>
#include <sys/ioctl.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/random.h>
#include <sys/select.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/termios.h>
#include <sys/uio.h>
#include <sys/vnode_internal.h>
#include "../QcomDsp/Rpmh.h"
#include "../RootFile/RootFile.h"
#include "../Tb371fcCpu/SharedInterrupts.h"
#include "Controller.h"

#define PATCH ROOT_FILE_FIRMWARE "qca/htbtfw20.tlv"
#define CONFIGURATION ROOT_FILE_FIRMWARE "qca/htnv20.bin"
#define ADDRESS ROOT_FILE_FIRMWARE "lenovo/tb371fc/bt-address.txt"

/* sm8250.dtsi and sm8250-lenovo-tb371fc.dts: uart6 in wrapper 0, gpio16 to 19, and gpio21, which starts the chip's Bluetooth half. */
#define ENGINE 0x00998000ull
#define GCC 0x00100000ull
#define PIN(number) (0x0f900000ull + (number) * 0x1000ull)                      /* tile "north" */
/* gcc-sm8250.c */
#define VOTES 0x52008u
#define VOTE_BITS (1u << 6 | 1u << 7 | 1u << 8 | 1u << 9 | 1u << 16)            /* wrapper 0: both AHB clocks, core, core 2x, engine 6 */
#define BRANCH 0x1772cu
#define SOURCE 0x17730u
#define SOURCE_RATE 102400000u                                                  /* the even output of GPLL0, 300 MHz, times 128 / 375 */
/* geni-se.h and qcom_geni_serial.c */
#define GENI_FORCE_DEFAULT 0x020u
#define GENI_OUTPUT 0x024u
#define GENI_CLOCK_GATES 0x028u
#define GENI_STATUS 0x040u
#define GENI_M_CLOCK 0x048u
#define GENI_S_CLOCK 0x04cu
#define GENI_FIRMWARE 0x068u
#define UART_LOOPBACK 0x22cu
#define GENI_DMA_MODE 0x258u
#define UART_TX_SETUP 0x25cu
#define GENI_TX_PACKING 0x260u
#define UART_TX_BITS 0x268u
#define UART_TX_STOP 0x26cu
#define UART_TX_LENGTH 0x270u
#define UART_RX_SETUP 0x280u
#define GENI_RX_PACKING 0x284u
#define UART_RX_BITS 0x28cu
#define UART_RX_STALE 0x294u
#define UART_TX_PARITY 0x2a4u
#define UART_RX_PARITY 0x2a8u
#define UART_READY 0x2acu
#define GENI_M_COMMAND 0x600u
#define GENI_M_CONTROL 0x604u
#define GENI_M_IRQ 0x610u
#define GENI_M_IRQ_ENABLE 0x614u
#define GENI_M_IRQ_CLEAR 0x618u
#define GENI_S_COMMAND 0x630u
#define GENI_S_CONTROL 0x634u
#define GENI_S_IRQ 0x640u
#define GENI_S_IRQ_ENABLE 0x644u
#define GENI_S_IRQ_CLEAR 0x648u
#define GENI_TX_FIFO 0x700u
#define GENI_RX_FIFO 0x780u
#define GENI_TX_FIFO_STATUS 0x800u
#define GENI_RX_FIFO_STATUS 0x804u
#define GENI_RX_WATERMARK 0x810u
#define GENI_RX_READY_WATERMARK 0x814u
#define GENI_EVENTS 0xe18u
#define GENI_IRQ_ENABLE 0xe1cu
#define GENI_PARAMETERS_0 0xe24u
#define GENI_PARAMETERS_1 0xe28u
#define GENI_DMA_CLOCK_GATES 0xe30u
#define CANCEL 4u
#define ABORT 2u
#define M_ACTIVE 1u
#define S_ACTIVE (1u << 12)

#define RING 16384u

extern vm_offset_t ml_io_map(vm_offset_t physical, vm_size_t size);

bool bluetooth_port_publish(void);   // BluetoothPort.cpp

enum {
    HCI_RESET = 0x0c03, READ_COMMANDS = 0x1002, READ_ADDRESS = 0x1009,
    LE_RANDOM_ADDRESS = 0x2005, LE_SCAN_PARAMETERS = 0x200b, LE_SCAN_ENABLE = 0x200c,
    COMPLETE = 0x0e, STATUS = 0x0f,
};

/* One opportunity per successful host Reset. A host address command or another LE role owns the address thereafter. */
struct scan_start {
    uint16_t pending;
    uint8_t credit;
    bool ready, supported, distinct, passive;
    uint8_t random[6];
    bool waiting, complete;
    uint8_t held[7], held_size;                                                /* one possible private H4 completion */
};

static LCK_GRP_DECLARE(group, "tb371fc-bluetooth");
static LCK_MTX_DECLARE(lock, &group);                                           /* the ring and the state */
static LCK_MTX_DECLARE(sending, &group);                                        /* acquired before lock when both are needed */
static uint32_t rung;
static struct {
    uintptr_t gcc, engine;
    unsigned tx_words, rx_words, sampling;
    uint8_t ring[RING];
    uint32_t in, out;                                                           /* they only grow */
    bool open, failed, qca6390;
    bool starting, silent;                                                      /* setup() has the engine; the chip needs it again */
    struct qca_bluetooth_monitor rx, tx;
    struct scan_start scan;                                                    /* protected by lock */
    uint8_t prefix[6], prefix_size;                                             /* under sending, before anything reaches the wire */
    bool awake, asked_awake;                                                    /* the chip listens; it wants to know if we do */
    uint64_t used;                                                              /* when a byte last came or went */
    uint64_t asked;                                                             /* command submitted since the last H4 input, or 0 */
    struct selinfo waiting;
    struct termios terminal;
} port;

static uint32_t get(uint32_t offset) {return ml_io_read32(port.engine + offset);}
static void set(uint32_t offset, uint32_t value) {ml_io_write32(port.engine + offset, value);}

/* The threads here sleep between two looks, also for less than a tick. */
static void nap(uint32_t microseconds)
{
    static int nothing;
    assert_wait_timeout((event_t)&nothing, THREAD_UNINT, microseconds, NSEC_PER_USEC);
    thread_block(THREAD_CONTINUE_NULL);
}

static uint64_t milliseconds(void)
{
    uint64_t now;
    absolutetime_to_nanoseconds(mach_absolute_time(), &now);
    return now / NSEC_PER_MSEC;
}

/* Keep recent records across daemon exits. Format a snapshot outside the UART lock. */
enum {HISTORY = 256};
enum activity {OPENED, CLOSED, SUBMITTED, RECEIVED, TX_ERROR, SILENCE, WAKE_ERROR, ADDRESS_TX, ADDRESS_RX, ADDRESS_TIMEOUT};
struct hci_entry {
    uint64_t ms;
    enum activity action;
    uint32_t queued;
    struct qca_bluetooth_record record;
};
static struct hci_history {
    uint64_t total;
    unsigned wakes, sleeps, acks, sent_acks, strays, reports, extended_reports;
    struct hci_entry entries[HISTORY];
} history;

static void remember(enum activity action, const struct qca_bluetooth_record *record)
{
    struct hci_entry *entry = &history.entries[history.total++ % HISTORY];
    entry->ms = milliseconds();
    entry->action = action;
    entry->queued = port.in - port.out;
    if (record) {
        entry->record = *record;
    }
}

static size_t describe_hci(char *text, size_t size, const struct qca_bluetooth_record *r)
{
    if (r->event == 0x10 || r->event == 0x3e) {
        return scnprintf(text, size, " event=%02x code=%02x", r->event, r->status);
    }
    size_t used = scnprintf(text, size, " op=%04x len=%u", r->opcode, r->length);
    if (r->event) {
        used += scnprintf(text + used, size - used, " event=%02x credit=%u", r->event, r->credit);
        if (r->event == 0x0e && r->opcode >= 0xfc00) {
            if (r->length == 4) {
                used += scnprintf(text + used, size - used, " return0=%02x", r->status);
            }
        } else if (r->length >= 4) {
            used += scnprintf(text + used, size - used, " status=%02x", r->status);
        }
    }
    if (r->count) {
        used += scnprintf(text + used, size - used, " data=");
        for (unsigned j = 0; j < r->count; j++) {
            used += scnprintf(text + used, size - used, "%02x", r->data[j]);
        }
    }
    return used;
}

static int hci_history_read SYSCTL_HANDLER_ARGS
{
#pragma unused(arg1, arg2, oidp)
    enum {SIZE = 256 + HISTORY * 224};
    static const char *const names[] = {"open", "close", "tx", "rx", "tx_error", "silence", "wake_error", "tx", "rx", "address_timeout"};
    struct hci_history *copy = kalloc_data(sizeof(*copy), Z_WAITOK);
    if (!copy) {
        return ENOMEM;
    }
    char *text = kalloc_data(SIZE, Z_WAITOK);
    if (!text) {
        kfree_data(copy, sizeof(*copy));
        return ENOMEM;
    }
    lck_mtx_lock(&lock);
    *copy = history;
    const uint32_t interrupts = __atomic_load_n(&rung, __ATOMIC_RELAXED);
    lck_mtx_unlock(&lock);
    size_t used = scnprintf(text, SIZE, "total=%llu irq=%u wakes=%u sleeps=%u ack_rx=%u ack_tx=%u strays=%u reports=%u ext_reports=%u\n",
        (unsigned long long)copy->total, interrupts, copy->wakes, copy->sleeps, copy->acks, copy->sent_acks, copy->strays,
        copy->reports, copy->extended_reports);
    for (uint64_t i = copy->total > HISTORY ? copy->total - HISTORY : 0; i < copy->total; i++) {
        const struct hci_entry *entry = &copy->entries[i % HISTORY];
        used += scnprintf(text + used, SIZE - used, "%llu %s", (unsigned long long)entry->ms, names[entry->action]);
        if (entry->action == SUBMITTED || entry->action == RECEIVED || entry->action == ADDRESS_TX || entry->action == ADDRESS_RX) {
            used += describe_hci(text + used, SIZE - used, &entry->record);
            if (entry->action == ADDRESS_TX || entry->action == ADDRESS_RX) {
                used += scnprintf(text + used, SIZE - used, " driver=1");
            }
        } else if (entry->action == CLOSED || entry->action == SILENCE) {
            used += scnprintf(text + used, SIZE - used, " unread=%u", entry->queued);
        }
        used += scnprintf(text + used, SIZE - used, "\n");
    }
    const int error = SYSCTL_OUT(req, text, used + 1);
    kfree_data(text, SIZE);
    kfree_data(copy, sizeof(*copy));
    return error;
}
SYSCTL_PROC(_kern, OID_AUTO, tb_bt_hci, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0,
    hci_history_read, "A", "QCA UART command and LE scan history");

/* ---- the engine ---- */

static bool settle(uint32_t offset, uint32_t bits, bool there)
{
    for (unsigned i = 0; i < 200; i++) {
        if (((get(offset) & bits) != 0) == there) {
            return true;
        }
        nap(50);
    }
    return false;
}

/* Ends what the receiver (or sender) is doing, if it is. */
static void stop(uint32_t control, uint32_t active)
{
    if (get(GENI_STATUS) & active) {
        set(control, CANCEL);
        if (!settle(GENI_STATUS, active, false)) {
            set(control, ABORT);
            (void)settle(GENI_STATUS, active, false);
        }
    }
}

static int engine_send(__unused void *context, const uint8_t *bytes, size_t length)
{
    if (!settle(GENI_STATUS, M_ACTIVE, false)) {
        return EIO;
    }
    set(GENI_M_IRQ_CLEAR, ~0u);
    set(UART_TX_LENGTH, (uint32_t)length);
    set(GENI_M_COMMAND, 1u << 27);
    const uint64_t since = milliseconds();
    for (size_t at = 0; ; nap(100)) {
        const uint32_t queued = get(GENI_TX_FIFO_STATUS) & 0xfffffff;
        for (uint32_t room = queued < port.tx_words ? port.tx_words - queued : 0; room && at < length; room--) {
            uint32_t four = 0;
            for (unsigned i = 0; i < 4 && at < length; i++) {
                four |= (uint32_t)bytes[at++] << 8 * i;
            }
            set(GENI_TX_FIFO, four);
        }
        if (at == length && (get(GENI_M_IRQ) & 1u)) {
            return 0;
        }
        if (milliseconds() - since > 1000) {                                    /* the chip does not take it */
            stop(GENI_M_CONTROL, M_ACTIVE);
            return EIO;
        }
    }
}

/* One word of the receiver's queue: how many bytes it has, 0 if there is none. */
static unsigned take(uint32_t *four)
{
    const uint32_t status = get(GENI_RX_FIFO_STATUS), words = status & 0x1ffffff;
    if (!words) {
        return 0;
    }
    const unsigned partial = words == 1 && status >> 31 ? status >> 28 & 7 : 0;
    *four = get(GENI_RX_FIFO);
    return partial && partial < 4 ? partial : 4;
}

static int engine_speed(__unused void *context, uint32_t baud)
{
    const uint32_t rate = baud * port.sampling, divider = (SOURCE_RATE + rate - 1) / rate;
    uint32_t four;
    if (!settle(GENI_STATUS, M_ACTIVE, false)) {
        return EIO;
    }
    stop(GENI_S_CONTROL, S_ACTIVE);
    set(GENI_M_CLOCK, divider << 4 | 1u);
    set(GENI_S_CLOCK, divider << 4 | 1u);
    while (take(&four)) {
    }
    port.in = port.out = 0;
    set(GENI_S_IRQ_CLEAR, ~0u);
    set(GENI_S_COMMAND, 1u << 27);
    return 0;
}

/* Core Vol 6 Part B 1.3.2.2. Compare against the host's existing Read BD_ADDR response as it
 * passes the receiver. Never copy the public address into the monitor or the history. */
static bool new_private_address(uint8_t address[6])
{
    for (unsigned attempt = 0; attempt < 4; attempt++) {
        read_random(address, 6);
        address[5] &= 0x3f;
        unsigned ones = address[5], zeros = address[5] ^ 0x3f;
        for (unsigned i = 0; i < 5; i++) {
            ones |= address[i];
            zeros |= address[i] ^ 0xff;
        }
        if (ones && zeros) {
            return true;
        }
    }
    return false;
}

/* Track only the serialized startup sequence. Unknown LE activity, a host Set Random Address,
 * an earlier Enable or overlapping commands all give address management back to the host. */
static void scan_command(const struct qca_bluetooth_record *r)
{
    struct scan_start *s = &port.scan;
    if (port.qca6390 && r->opcode == HCI_RESET && !r->length) {
        *s = (struct scan_start){.pending = HCI_RESET};
        return;
    }
    if (!s->ready || s->pending || !s->credit || s->passive || r->opcode == HCI_RESET) {
        *s = (struct scan_start){0};
        return;
    }
    switch (r->opcode) {
    case READ_ADDRESS:
        s->distinct = false;
        if (r->length || !new_private_address(s->random)) {
            *s = (struct scan_start){0};
            return;
        }
        break;
    case LE_SCAN_PARAMETERS:
        if (r->count != 7 || r->data[0] != 0 || r->data[5] != 1 || r->data[6] != 0) {
            *s = (struct scan_start){0};
            return;
        }
        break;
    case 0x2001: case 0x2002: case 0x2003: case 0x2007: case 0x200f: case 0x201c:
    case 0x2024: case 0x202f: case 0x2031: case 0x080f:
        break;                                                                  /* masks, reads and default parameters */
    default:
        if ((r->opcode >> 10) != 3 && (r->opcode >> 10) != 4) {
            *s = (struct scan_start){0};
            return;
        }
    }
    s->pending = r->opcode;
    s->credit--;
}

static void scan_reply(const struct qca_bluetooth_record *r)
{
    struct scan_start *s = &port.scan;
    if (r->event == 0x10) {                                                     /* Hardware Error */
        *s = (struct scan_start){0};
        return;
    }
    if (r->event != COMPLETE && r->event != STATUS) {
        return;
    }
    s->credit = r->credit;
    if (!r->opcode || s->waiting) {
        return;                                                                 /* credit update or unrelated response */
    }
    if (s->pending != r->opcode || r->event != COMPLETE || r->length < 4 || r->status) {
        *s = (struct scan_start){0};
        return;
    }
    s->pending = 0;
    if (r->opcode == HCI_RESET) {
        s->ready = r->length == 4;
    } else if (r->opcode == READ_COMMANDS) {
        s->supported = r->count == 64 && (r->data[25] & 0x10);
    } else if (r->opcode == READ_ADDRESS) {
        s->distinct = s->distinct && r->length == 10;
    } else if (r->opcode == LE_SCAN_PARAMETERS) {
        s->passive = r->length == 4 && s->supported && s->distinct;
    }
}

/* Hold only the prefix of a possible private completion. A short FIFO read must never
 * expose half of it to a reader. Forward every unrelated event, including credit updates. */
static bool address_reply(uint8_t byte, bool boundary, int what)
{
    struct scan_start *s = &port.scan;
    if (!s->waiting || s->complete || (!s->held_size && !(boundary && byte == QCA_HCI_EVENT))) {
        return false;
    }
    s->held[s->held_size++] = byte;
    if (s->held_size < 3) {
        return true;
    }
    if ((s->held[1] == COMPLETE || s->held[1] == STATUS) && s->held[2] == 4) {
        if (s->held_size < sizeof(s->held)) {
            return true;
        }
        const struct qca_bluetooth_record *r = &port.rx.record;
        if (what == QCA_HCI_EVENT && r->opcode == LE_RANDOM_ADDRESS) {
            remember(ADDRESS_RX, r);
            s->held_size = 0;
            s->credit = r->credit;
            s->complete = r->event == COMPLETE || r->status != 0;
            return true;
        }
    }
    /* Forward the prefix here and let sort handle the current byte normally. */
    for (unsigned i = 0; i + 1 < s->held_size; i++) {
        port.ring[port.in++ % RING] = s->held[i];
    }
    s->held_size = 0;
    return false;
}

/* One byte for the program, unless it is one of the in-band sleep. */
static void sort(uint8_t byte)
{
    if (port.starting) {
        port.ring[port.in++ % RING] = byte;
        return;
    }
    const bool boundary = !port.rx.stream.kind;
    const uint32_t left = port.rx.stream.left;
    const struct qca_bluetooth_record *r = &port.rx.record;
    if (port.scan.pending == READ_ADDRESS && port.rx.stream.kind == QCA_HCI_EVENT && left && left <= 6 &&
        r->event == COMPLETE && r->opcode == READ_ADDRESS && r->length == 10 && !r->status) {
        port.scan.distinct |= port.scan.random[6 - left] != byte;
    }
    const int what = qca_bluetooth_observe(&port.rx, byte);
    if (address_reply(byte, boundary, what)) {
        return;
    }
    if (what == QCA_HCI_EVENT) {
        scan_reply(r);
        if (r->event == 0x3e && r->status == 0x02) {
            history.reports++;
        } else if (r->event == 0x3e && r->status == 0x0d) {
            history.extended_reports++;
        } else {
            remember(RECEIVED, r);
        }
    }
    if (!what || what == QCA_HCI_EVENT || what == QCA_HCI_COMMAND) {
        port.ring[port.in++ % RING] = byte;
    } else if (what == QCA_BLUETOOTH_AWAKE) {
        port.awake = true;
        history.acks++;
    } else if (what == QCA_BLUETOOTH_WAKE) {
        port.asked_awake = true;
        history.wakes++;
    } else if (what == QCA_BLUETOOTH_ASLEEP) {
        history.sleeps++;
    } else {
        history.strays++;
    }
}

/* From the queue to the ring, as far as there is room. True if something came. */
static bool collect(void)
{
    const uint32_t before = port.in;
    uint32_t four;
    for (unsigned count; RING - (port.in - port.out) >= 4u + port.scan.held_size && (count = take(&four)); ) {
        for (unsigned i = 0; i < count; i++) {
            sort((uint8_t)(four >> 8 * i));
        }
    }
    return port.in != before;
}

static int engine_receive(__unused void *context, uint8_t *byte, unsigned patience)
{
    for (const uint64_t since = milliseconds(); port.in == port.out && !collect(); nap(200)) {
        if (milliseconds() - since > patience) {
            return ETIMEDOUT;
        }
    }
    *byte = port.ring[port.out++ % RING];
    return 0;
}

static void engine_sleep(__unused void *context, unsigned time) {delay_for_interval(time, NSEC_PER_MSEC);}

/* ---- power, clocks, pins ---- */

static void pin(unsigned number, uint32_t control, int level)
{
    const uintptr_t at = ml_io_map(PIN(number), 0x1000);
    if (level >= 0) {
        ml_io_write32(at + 4, (uint32_t)level << 1);
    }
    ml_io_write32(at, control);
}

static uint32_t pin_level(unsigned number) {return ml_io_read32(ml_io_map(PIN(number), 0x1000) + 4);}

static const char *start_engine(void)
{
    port.gcc = ml_io_map(GCC, 0x1f0000);
    port.engine = ml_io_map(ENGINE, 0x4000);
    const uint32_t source[4] = {2u << 12 | 6u << 8 | 1u, 128, ~(375u - 128u) & 0xffff, ~375u & 0xffff};
    for (unsigned i = 0; i < 4; i++) {
        ml_io_write32(port.gcc + SOURCE + 4 + 4 * i, source[i]);
    }
    ml_io_write32(port.gcc + SOURCE, ml_io_read32(port.gcc + SOURCE) | 1u);
    for (unsigned i = 0; ml_io_read32(port.gcc + SOURCE) & 1u; i++, nap(10)) {
        if (i == 500) {
            return "the clock does not take its rate";
        }
    }
    /* The register is shared, see engineClock() of Tb371fcEngine.h. */
    for (unsigned i = 0; ; i++, nap(10)) {
        const uint32_t votes = ml_io_read32(port.gcc + VOTES);
        if ((votes & VOTE_BITS) != VOTE_BITS) {
            ml_io_write32(port.gcc + VOTES, votes | VOTE_BITS);
        } else if (!(ml_io_read32(port.gcc + BRANCH) >> 31)) {
            break;
        }
        if (i == 1000) {
            return "no clock";
        }
    }
    if ((get(GENI_FIRMWARE) >> 8 & 0xff) != 2) {
        return "the engine is not a serial line";
    }
    port.tx_words = get(GENI_PARAMETERS_0) >> 16 & 0x3f;
    port.rx_words = get(GENI_PARAMETERS_1) >> 16 & 0x3f;
    const uintptr_t wrapper = ml_io_map(0x009c0000, 0x1000);
    port.starting = true;
    port.sampling = ml_io_read32(wrapper + 4) >= 0x20050000 ? 16 : 32;          /* QUP_SE_VERSION_2_5 */
    if (!port.tx_words || port.rx_words < 4) {
        return "the engine has no queue";
    }
    for (unsigned i = 16; i < 20; i++) {
        pin(i, 1u << 2, -1);                                                    /* qup6, 2 mA; no pulls */
    }
    stop(GENI_S_CONTROL, S_ACTIVE);
    set(GENI_M_IRQ_ENABLE, 0);
    set(GENI_S_IRQ_ENABLE, 0);
    set(GENI_EVENTS, 0);
    set(GENI_IRQ_ENABLE, get(GENI_IRQ_ENABLE) | 3u << 2);                       /* of both sequencers: GENI_M_IRQ_EN, GENI_S_IRQ_EN */
    set(GENI_CLOCK_GATES, get(GENI_CLOCK_GATES) | 0x7f);
    set(GENI_DMA_CLOCK_GATES, get(GENI_DMA_CLOCK_GATES) | 0xf);
    set(GENI_OUTPUT, 0x7f);
    set(GENI_FORCE_DEFAULT, 1);
    set(GENI_DMA_MODE, 0);
    set(GENI_RX_WATERMARK, 2);
    set(GENI_RX_READY_WATERMARK, port.rx_words - 2);
    set(UART_LOOPBACK, 0);
    set(UART_TX_SETUP, 0);                                                      /* the chip's "clear to send" counts */
    set(UART_RX_SETUP, 0);
    set(UART_TX_PARITY, 0);
    set(UART_RX_PARITY, 0);
    set(UART_TX_BITS, 8);
    set(UART_RX_BITS, 8);
    set(UART_TX_STOP, 0);
    set(UART_RX_STALE, 160);
    set(UART_READY, 0);                                                         /* and the engine tells the chip when to wait */
    set(GENI_TX_PACKING, 0x4380e);                                              /* four bytes in a word, the lowest first */
    set(GENI_TX_PACKING + 4, 0xc3e0e);
    set(GENI_RX_PACKING, 0x4380e);
    set(GENI_RX_PACKING + 4, 0xc3e0e);
    set(GENI_M_IRQ_CLEAR, ~0u);
    return NULL;
}

/* For the log, once for each silence: is it the chip, the line or the engine? */
static void tell_silence(void)
{
    uint32_t pins = 0;
    for (unsigned i = 16; i < 22; i++) {
        pins |= (pin_level(i) & 1u) << (i - 16);
    }
    printf("BLUETOOTH: no answer for 2 s: engine %#x, receiver %#x, queue %#x, ready %#x, pins 16-21 %#x; wakes %u, sleeps %u, strays %u\n", get(GENI_STATUS), get(GENI_S_IRQ),
        get(GENI_RX_FIFO_STATUS), get(UART_READY), pins, history.wakes, history.sleeps, history.strays);
}

static void power(void)
{
    /* The same supplies as the Wi-Fi half's: votes for them add up. */
    (void)rpmh_regulator_on("smpa4", 1800);
    (void)rpmh_regulator_on("smpa5", 1900);
    (void)rpmh_regulator_on("smpa6", 950);
    (void)rpmh_regulator_on("smpc8", 1350);
    pin(21, 1u << 9 | 7u << 6 | 3u, 0);
    engine_sleep(NULL, 50);
    pin(21, 1u << 9 | 7u << 6 | 3u, 1);
    engine_sleep(NULL, 100);
}

/* ---- the device ---- */

/* The receiver has some words, or a few bytes and then silence (qcom_geni_serial.c). The thread takes them and allows the next one. */
#define ENGINE_SPI 607u                                                         /* sm8250.dtsi serial@998000, level */
#define S_RECEIVED (1u << 26 | 1u << 27)                                        /* S_RX_FIFO_WATERMARK, S_RX_FIFO_LAST */
static void ring(__unused void *context)
{
    set(GENI_S_IRQ_ENABLE, 0);
    __atomic_fetch_add(&rung, 1, __ATOMIC_RELAXED);
    thread_wakeup((event_t)(uintptr_t)&rung);
}

/* Takes what came and tells who waits for it. With the lock. */
static bool gather(void)
{
    const bool came = !port.starting && collect();
    if (came) {
        port.used = milliseconds();
        port.asked = 0;
        if (!port.open) {
            port.out = port.in;                                                 /* nobody will read it */
        } else {
            wakeup(&port);
            selwakeup(&port.waiting);
        }
    }
    return came;
}

/* The chip said that it wants to talk. With `sending`. */
static int answer_wake(void)
{
    static const uint8_t awake = QCA_BLUETOOTH_AWAKE;
    lck_mtx_lock(&lock);
    if (port.failed) {
        port.asked_awake = false;
    }
    if (!port.asked_awake || port.tx.stream.kind) {
        lck_mtx_unlock(&lock);
        return 0;                                                               /* IBS belongs between complete H4 packets */
    }
    port.asked_awake = false;
    lck_mtx_unlock(&lock);
    const int error = engine_send(NULL, &awake, 1);
    lck_mtx_lock(&lock);
    if (error) {
        remember(TX_ERROR, NULL);
    } else {
        history.sent_acks++;
    }
    lck_mtx_unlock(&lock);
    return error;
}

/* Before the first packet, like Linux: say it up to ten times, 100 ms apart. We never say that we sleep, so once is enough. With `sending`. */
static int wake_chip(void)
{
    static const uint8_t wake = QCA_BLUETOOTH_WAKE;
    for (unsigned tries = 0; tries < 10; tries++) {
        const int error = engine_send(NULL, &wake, 1);
        if (error) {
            return error;
        }
        for (const uint64_t since = milliseconds(); milliseconds() - since < 100; nap(500)) {
            lck_mtx_lock(&lock);
            (void)gather();
            const bool awake = port.awake, answer = port.asked_awake;
            lck_mtx_unlock(&lock);
            /* The receiver thread also needs `sending`. Acknowledge a crossed WAKE here while waiting for our ACK. */
            if (answer && answer_wake()) {
                return EIO;
            }
            if (awake) {
                return 0;
            }
        }
    }
    printf("BLUETOOTH: the chip does not wake up\n");
    return ETIMEDOUT;
}

static void watch(__unused void *argument, __unused wait_result_t result)
{
    const bool rings = tb371fc_interrupt_attach(ENGINE_SPI, false, ring, NULL);
    for (uint32_t seen = 0;;) {
        lck_mtx_lock(&lock);
        if (port.starting) {
            lck_mtx_unlock(&lock);
            nap(5000);
            continue;
        }
        set(GENI_S_IRQ_CLEAR, S_RECEIVED);                                      /* before the look: what comes later rings again */
        (void)gather();
        const uint64_t now = milliseconds();
        if (port.open && port.asked && now - port.asked > 2000) {
            port.asked = 0;
            port.silent = true;
            remember(SILENCE, NULL);
            tell_silence();
        }
        uint32_t pause = now - port.used < 1000 ? 1000 : port.open ? 5000 : 100000;
        const bool full = RING - (port.in - port.out) < 4u + port.scan.held_size;
        if (port.asked_awake && !port.tx.stream.kind) {
            lck_mtx_unlock(&lock);
            lck_mtx_lock(&sending);
            (void)answer_wake();
            lck_mtx_unlock(&sending);
            continue;
        }
        if (!rings || full) {
            lck_mtx_unlock(&lock);
            nap(full ? 5000 : pause);
            continue;
        }
        if (__atomic_load_n(&rung, __ATOMIC_RELAXED)) {                         /* it works: the look now and then is only for safety */
            pause = 100000;
        }
        assert_wait_timeout((event_t)(uintptr_t)&rung, THREAD_UNINT, pause, NSEC_PER_USEC);
        set(GENI_S_IRQ_ENABLE, S_RECEIVED);
        lck_mtx_unlock(&lock);
        if (__atomic_load_n(&rung, __ATOMIC_RELAXED) != seen) {
            clear_wait(current_thread(), THREAD_AWAKENED);
        }
        thread_block(THREAD_CONTINUE_NULL);
        seen = __atomic_load_n(&rung, __ATOMIC_RELAXED);
    }
}

/* What the chip needs before anyone can talk to it; kept, because a chip that fell silent gets it again. */
static struct {
    void *patch, *configuration;
    size_t patch_size, configuration_size;
    uint8_t address[6];
    bool own;
} files;

static int setup(void)
{
    static const struct qca_bluetooth_wire wire = {NULL, engine_send, engine_receive, engine_speed, engine_sleep};
    struct qca_bluetooth_version version = {0};
    const char *step = NULL;
    int error = EIO;
    for (unsigned tries = 0; error && tries < 3; tries++) {
        power();
        error = qca_bluetooth_setup(&wire, files.patch, files.patch_size, files.configuration, files.configuration_size,
            files.own ? files.address : NULL, &version, &step);
        if (error) {
            printf("BLUETOOTH: %s failed, error %d (%#x)\n", step, error, version.stray);
        }
    }
    if (error) {
        pin(21, 1u << 9 | 7u << 6 | 3u, 0);
    } else {
        port.qca6390 = version.soc == 0x400a0200 && version.rom == 0x0200;
        printf("BLUETOOTH: chip %#x, ROM %#x, patched, on /dev/cu.BLTH\n", version.soc, version.rom);
    }
    return error;
}

static int device_open(__unused dev_t device, __unused int flags, __unused int type, __unused struct proc *process)
{
    int error = 0;
    bool again = false;
    lck_mtx_lock(&sending);
    lck_mtx_lock(&lock);
    if (port.open) {
        error = EBUSY;
    } else {
        port.open = true;
        port.scan = (struct scan_start){0};
        port.prefix_size = 0;
        again = port.starting = port.failed || port.silent;
        port.failed = port.silent = false;
        port.asked = 0;
        port.out = port.in;
        if (again) {
            set(GENI_S_IRQ_ENABLE, 0);
            port.awake = port.asked_awake = false;
            port.rx = port.tx = (struct qca_bluetooth_monitor){0};
        }
    }
    if (again) {
        lck_mtx_unlock(&lock);
        error = setup();
        lck_mtx_lock(&lock);
        port.starting = false;
        port.out = port.in;
        if (error) {
            port.open = false;
            port.silent = true;
        }
    }
    if (!error) {
        remember(OPENED, NULL);
    }
    lck_mtx_unlock(&lock);
    lck_mtx_unlock(&sending);
    return error;
}

static int device_close(__unused dev_t device, __unused int flags, __unused int type, __unused struct proc *process)
{
    lck_mtx_lock(&sending);
    lck_mtx_lock(&lock);
    remember(CLOSED, NULL);
    if (port.tx.stream.kind) {
        port.failed = true;                                                     /* a new client cannot resume a partial H4 packet */
    }
    port.prefix_size = 0;
    if (!port.scan.waiting) {
        port.scan = (struct scan_start){0};
    }
    port.open = false;
    wakeup(&port);
    selwakeup(&port.waiting);
    lck_mtx_unlock(&lock);
    lck_mtx_unlock(&sending);
    return 0;
}

static int device_read(__unused dev_t device, struct uio *uio, int flags)
{
    uint8_t part[256];
    uint32_t count = 0;
    int error = 0;
    lck_mtx_lock(&lock);
    while (!error && port.in == port.out && port.open) {
        error = flags & IO_NDELAY ? EWOULDBLOCK : msleep(&port, &lock, PCATCH | PZERO, "bluetooth", NULL);
    }
    while (!error && count < sizeof(part) && count < (uint64_t)uio_resid(uio) && port.in != port.out) {
        part[count++] = port.ring[port.out++ % RING];
    }
    lck_mtx_unlock(&lock);
    return error ? error : uiomove((char *)part, (int)count, uio);
}

/* With sending held, the receiver may still run. Use its normal parser and answer crossed IBS WAKEs here.
 * Preserve the controller's outcome even when it rejects the private command. The host still gets the real
 * answer to its unchanged Enable. On loss of command credit, fail the write and recover on the next open. */
static int prepare_scan(void)
{
    struct scan_start *s = &port.scan;
    const uint64_t since = milliseconds();
    bool sent = false;
    for (;;) {
        lck_mtx_lock(&lock);
        (void)gather();
        const bool answer = port.asked_awake;
        if (!s->passive) {
            lck_mtx_unlock(&lock);
            return EIO;
        }
        if (s->complete && s->credit && !answer) {
            *s = (struct scan_start){0};
            lck_mtx_unlock(&lock);
            return 0;
        }
        if (milliseconds() - since >= 2000) {
            remember(ADDRESS_TIMEOUT, NULL);
            lck_mtx_unlock(&lock);
            return ETIMEDOUT;
        }
        if (!sent && s->credit && !answer && !port.rx.stream.kind) {
            uint8_t command[10] = {QCA_HCI_COMMAND, LE_RANDOM_ADDRESS & 0xff, LE_RANDOM_ADDRESS >> 8, 6};
            memcpy(command + 4, s->random, 6);
            memset_s(s->random, sizeof(s->random), 0, sizeof(s->random));
            s->waiting = sent = true;
            s->credit--;
            remember(ADDRESS_TX, &(struct qca_bluetooth_record){.opcode = LE_RANDOM_ADDRESS, .length = 6});
            lck_mtx_unlock(&lock);
            const int error = engine_send(NULL, command, sizeof(command));
            memset_s(command, sizeof(command), 0, sizeof(command));
            if (error) {
                return error;
            }
            continue;
        }
        lck_mtx_unlock(&lock);
        if (answer && answer_wake()) {
            return EIO;
        }
        nap(200);
    }
}

static int send_host(const uint8_t *part, size_t count)
{
    /* Arm before dispatch: watch may receive an answer before engine_send returns. */
    lck_mtx_lock(&lock);
    port.used = milliseconds();
    for (size_t i = 0; i < count; i++) {
        if (qca_bluetooth_observe(&port.tx, part[i]) == QCA_HCI_COMMAND) {
            remember(SUBMITTED, &port.tx.record);
            scan_command(&port.tx.record);
            if (port.tx.record.opcode != QCA_HCI_HOST_COMPLETED_PACKETS && !port.asked) {
                port.asked = port.used;
            }
        }
    }
    lck_mtx_unlock(&lock);
    return engine_send(NULL, part, count);
}

/* After a successful passive Scan Parameters with Own_Address_Type=random, look ahead at the
 * next command only. Hold a split Enable until its last byte. No fragment goes out ahead of 2005. */
static int write_h4(const uint8_t *part, size_t count)
{
    static const uint8_t enable[] = {QCA_HCI_COMMAND, LE_SCAN_ENABLE & 0xff, LE_SCAN_ENABLE >> 8, 2, 1};
    lck_mtx_lock(&lock);
    const bool candidate = port.scan.passive && !port.tx.stream.kind;
    lck_mtx_unlock(&lock);
    if (!port.prefix_size && (!candidate || *part != QCA_HCI_COMMAND)) {
        return send_host(part, count);
    }
    while (count) {
        const unsigned i = port.prefix_size++;
        port.prefix[i] = *part++;
        count--;
        if (i < sizeof(enable) && port.prefix[i] == enable[i]) {
            continue;
        }
        const size_t length = port.prefix_size;
        port.prefix_size = 0;
        if (candidate && i == sizeof(enable) && port.prefix[i] <= 1) {
            const int error = prepare_scan();
            if (error) {
                return error;
            }
        }
        const int error = send_host(port.prefix, length);
        if (error || !count) {
            return error;
        }
        return send_host(part, count);
    }
    return 0;
}

static int device_write(__unused dev_t device, struct uio *uio, __unused int flags)
{
    uint8_t part[512];
    int error = 0;
    lck_mtx_lock(&sending);
    lck_mtx_lock(&lock);
    const bool awake = port.awake;
    lck_mtx_unlock(&lock);
    if (!port.failed && !awake && (error = wake_chip())) {
        port.failed = true;
        lck_mtx_lock(&lock);
        remember(WAKE_ERROR, NULL);
        lck_mtx_unlock(&lock);
    }
    while (!error && uio_resid(uio) > 0) {
        const int count = (int)MIN((uint64_t)uio_resid(uio), sizeof(part));
        error = port.failed ? EIO : uiomove((char *)part, count, uio);
        if (error) {
            break;
        }
        if ((error = write_h4(part, (size_t)count))) {
            port.failed = true;                                                 /* until it is opened again */
            lck_mtx_lock(&lock);
            port.asked = 0;
            remember(TX_ERROR, NULL);
            lck_mtx_unlock(&lock);
            printf("BLUETOOTH: H4 write failed, error %d\n", error);
        }
    }
    if (!error) {
        (void)answer_wake();
    }
    lck_mtx_unlock(&sending);
    return error;
}

static int device_select(__unused dev_t device, int which, void *list, struct proc *process)
{
    int ready = 1;
    if (which == FREAD) {
        lck_mtx_lock(&lock);
        ready = port.in != port.out || !port.open;
        if (!ready) {
            selrecord(process, &port.waiting, list);
        }
        lck_mtx_unlock(&lock);
    }
    return ready;
}

static int device_control(__unused dev_t device, u_long command, caddr_t data, __unused int flags, __unused struct proc *process)
{
    switch (command) {
    case TIOCGETA:
        memcpy(data, &port.terminal, sizeof(port.terminal));
        return 0;
    case TIOCSETA:
    case TIOCSETAW:
    case TIOCSETAF:
        memcpy(&port.terminal, data, sizeof(port.terminal));
        return 0;
    case TIOCFLUSH:
        if (!*(int *)data || (*(int *)data & FREAD)) {
            lck_mtx_lock(&lock);
            port.out = port.in;
            lck_mtx_unlock(&lock);
        }
        return 0;
    case TIOCMGET:
        *(int *)data = TIOCM_CTS | TIOCM_DSR | TIOCM_CAR | TIOCM_DTR | TIOCM_RTS;
        return 0;
    case TIOCOUTQ:
        *(int *)data = 0;                                                       /* a write returns when it is out */
        return 0;
    case FIONREAD:
        lck_mtx_lock(&lock);
        *(int *)data = (int)(port.in - port.out);
        lck_mtx_unlock(&lock);
        return 0;
    case _IOW('T', 2, unsigned long):                                           /* IOSSIOSPEED */
    case TIOCEXCL: case TIOCNXCL: case TIOCDRAIN: case TIOCMSET: case TIOCMBIS: case TIOCMBIC: case TIOCSDTR: case TIOCCDTR:
    case FIONBIO: case FIOASYNC:
        return 0;
    default:
        printf("BLUETOOTH: unknown request %#lx\n", command);
        return ENOTTY;
    }
}

static const struct cdevsw device = {
    .d_open = device_open, .d_close = device_close, .d_read = device_read, .d_write = device_write, .d_ioctl = device_control,
    .d_stop = eno_stop, .d_reset = eno_reset, .d_ttys = NULL, .d_select = device_select, .d_mmap = eno_mmap, .d_strategy = eno_strat,
    .d_reserved_1 = eno_getc, .d_reserved_2 = eno_putc, .d_type = 0,
};

static void run(__unused void *argument, __unused wait_result_t result)
{
    void *text = NULL;
    size_t text_size = 0;
    const char *step;

    while (!rootvnode) {
        delay_for_interval(200, NSEC_PER_MSEC);
    }
    if (root_file_read(PATCH, 1u << 20, &files.patch, &files.patch_size) ||
        root_file_read(CONFIGURATION, 1u << 16, &files.configuration, &files.configuration_size)) {
        printf("BLUETOOTH: the root volume has no firmware for it\n");
        return;
    }
    files.own = !root_file_read(ADDRESS, 256, &text, &text_size) && !qca_bluetooth_address(text, text_size, files.address);
    if (text) {
        root_file_free(text, text_size);
    }
    if (!files.own) {
        printf("BLUETOOTH: no address of its own, the chip's default one is used\n");
    }
    if ((step = start_engine())) {
        printf("BLUETOOTH: %s\n", step);
        return;
    }
    if (setup()) {
        return;
    }
    port.in = port.out = 0;
    port.starting = false;
    port.terminal = (struct termios){.c_cflag = CS8 | CREAD | CLOCAL | CRTSCTS, .c_ispeed = 3000000, .c_ospeed = 3000000};
    const int major = cdevsw_add(-1, &device);
    thread_t thread;
    if (major < 0 || kernel_thread_start(watch, NULL, &thread) != KERN_SUCCESS) {
        printf("BLUETOOTH: no device\n");
        return;
    }
    thread_deallocate(thread);
    if (!devfs_make_node(makedev(major, 0), DEVFS_CHAR, 0, 0, 0666, "cu.BLTH") || !bluetooth_port_publish()) {
        printf("BLUETOOTH: no device\n");
    }
}

__startup_func static void begin(void)
{
    int on = 0;
    thread_t thread;
    if (PE_parse_boot_argn("tb371fc-bluetooth", &on, sizeof(on)) && on == 1 && kernel_thread_start(run, NULL, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    }
}
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, begin);
