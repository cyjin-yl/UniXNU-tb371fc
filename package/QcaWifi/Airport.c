// SPDX-License-Identifier: BSD-2-Clause-Patent
/* What IO80211.framework and airportd of macOS ask a Wi-Fi card, answered for a card that has none of Apple's classes: two old
 * ioctls with the name of the interface, a request number, a value and a buffer. An interface filter gets them first.
 * README.md says how macOS finds such a card. What is not answered here is refused, and counted in debug.tb371fc_wifi_requests. */
#include <kern/debug.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/startup.h>
#include <kern/thread.h>
#include <os/atomic_private.h>
#include <net/if.h>
#include <net/kpi_interface.h>
#include <net/kpi_interfacefilter.h>
#include <net/net_kev.h>
#include <string.h>
#include <sys/errno.h>
#include <sys/kauth.h>
#include <sys/kern_event.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

#include "../Tb371fcInput/EthernetPort.h"
#include "Airport.h"

struct request {
    char name[IFNAMSIZ];
    uint32_t type, value, length;
    user_addr_t data;
};
_Static_assert(sizeof(struct request) == 40, "the request of a 64-bit program");
#define GET _IOWR('i', 201, struct request)
#define SET _IOW('i', 200, struct request)
enum {KINDS = 192};

static LCK_GRP_DECLARE(group, "tb371fc_airport");
static LCK_MTX_DECLARE(counting, &group);
/* Numbers only: a buffer can hold names and keys. */
static struct kind {
    uint32_t type, length, count;
    int error;
    bool set;
} kinds[KINDS];

static void count(const struct request *request, bool set, int error)
{
    lck_mtx_lock(&counting);
    for (struct kind *kind = kinds; kind < kinds + KINDS; kind++) {
        if (!kind->count || (kind->type == request->type && kind->length == request->length && kind->set == set && kind->error == error)) {
            *kind = (struct kind){request->type, request->length, kind->count + 1, error, set};
            break;
        }
    }
    lck_mtx_unlock(&counting);
}

static int requests SYSCTL_HANDLER_ARGS
{
#pragma unused(arg1, arg2, oidp)
    enum {SIZE = KINDS * 48};
    char *text = kalloc_data(SIZE, Z_WAITOK | Z_ZERO);
    size_t used = 0;
    lck_mtx_lock(&counting);
    for (const struct kind *kind = kinds; kind < kinds + KINDS && kind->count; kind++) {
        used += scnprintf(text + used, SIZE - used, "%s %x length %u: %d, %u times\n", kind->set ? "set" : "get", kind->type, kind->length,
            kind->error, kind->count);
    }
    lck_mtx_unlock(&counting);
    const int error = SYSCTL_OUT(req, text, used + 1);
    kfree_data(text, SIZE);
    return error;
}
SYSCTL_PROC(_debug, OID_AUTO, tb371fc_wifi_requests, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, requests, "A",
    "what macOS asked the Wi-Fi card");

/* The numbers and structures that IO80211.framework of macOS 27.3 works with. Each structure begins with its version, 1. */
enum {
    SSID = 1, CHANNEL = 4, RATE = 8, BSSID = 9, SCAN_START = 0xa, SCAN_RESULT = 0xb, CAPABILITIES = 0xc, STATE = 0xd, PHY_MODE = 0xe, OP_MODE = 0xf,
    RSSI = 0x10, NOISE = 0x11, POWER = 0x13, ASSOCIATE = 0x14,
    ASSOCIATE_RESULT = 0x15, DISASSOCIATE = 0x16, CHANNELS = 0x1b, DRIVER_VERSION = 0x2b, HARDWARE_VERSION = 0x2c,
    CURRENT_NETWORK = 0x67, HARDWARE_CHANNELS = 0xfe,
};
enum {EVENT_POWER = 1, EVENT_SSID = 2, EVENT_BSSID = 3, EVENT_LINK = 4, EVENT_SCAN_DONE = 10};
enum {CHANNEL_20MHZ = 2, CHANNEL_2GHZ = 8, CHANNEL_5GHZ = 0x10, CHANNEL_ACTIVE = 0x80, CHANNEL_DFS = 0x100};
enum {MODE_11A = 2, MODE_11B = 4, MODE_11G = 8, MODE_11N = 0x10, STATION = 1};
struct channel {uint32_t version, number, flags;};
struct found {
    uint32_t version;
    struct channel channel;
    uint16_t noise_known;
    int16_t noise, signal_to_noise, signal;
    uint16_t beacon_interval, capabilities;
    uint8_t address[6], rate_count, unused;
    uint32_t rates[15];                                 /* Mbit/s */
    uint8_t name_length, name[32], unused2[3];
    uint32_t age;                                       /* milliseconds */
    uint16_t flags, elements_length;
    uint8_t elements[2048], unused3[84];
    uint32_t phy_mode;
    uint8_t unused4[4];
};
_Static_assert(offsetof(struct found, signal) == 22 && offsetof(struct found, rates) == 36 && offsetof(struct found, name) == 97
    && offsetof(struct found, age) == 132 && offsetof(struct found, elements) == 140 && offsetof(struct found, phy_mode) == 2272
    && sizeof(struct found) == 0x8e8, "one network");

struct join {
    uint32_t version;
    uint16_t mode, unused;
    uint32_t old_authentication, authentication;        /* 0, 0: open */
    uint32_t name_length;
    uint8_t name[32], address[6], unused2[2];
    uint32_t key_version, key_length, key_kind;
    uint16_t key_flags, key_index;
    uint8_t key[32];
};
_Static_assert(offsetof(struct join, key_version) == 60 && offsetof(struct join, key) == 76, "the start of its 656 bytes");
enum {WPA2_PSK = 8, WPA2_PSK_SHA256 = 0x400, JOIN_SIZE = 656, JOIN_PENDING = 0, JOIN_DONE = 1};

static const struct tbw_radio *radio;
static char interface_name[IFNAMSIZ];
static uint32_t next_result;
static volatile uint32_t scans;

/* In the class and with the data of IO80211Family */
static void tell(uint32_t event)
{
    struct net_event_data data = {.if_family = APPLE_IF_FAM_ETHERNET};
    strlcpy(data.if_name, "en", sizeof(data.if_name));
    data.if_unit = interface_name[2] - '0';
    struct kev_msg message = {.vendor_code = KEV_VENDOR_APPLE, .kev_class = KEV_IEEE80211_CLASS, .kev_subclass = 1, .event_code = event};
    message.dv[0].data_length = sizeof(data);
    message.dv[0].data_ptr = &data;
    if (interface_name[0]) {
        (void)kev_post_msg(&message);
    }
}

void tbw_airport_link(void)
{
    tell(EVENT_LINK);
    tell(EVENT_SSID);
    tell(EVENT_BSSID);
}

static void wait_for_scan(__unused void *unused, __unused wait_result_t result)
{
    for (int i = 0, more = 1; more && i < 75; i++) {
        delay_for_interval(200, NSEC_PER_MSEC);
        radio->lock();
        more = radio->scanning();
        radio->unlock();
    }
    next_result = 0;
    os_atomic_dec(&scans, relaxed);
    tell(EVENT_SCAN_DONE);
}

static int answer(struct request *request, const void *data, size_t size)
{
    const uint32_t length = (uint32_t)MIN(size, request->length);
    const int error = length ? copyout(data, request->data, length) : 0;
    request->length = length;
    return error;
}

static struct channel channel(uint32_t number, bool five_ghz)
{
    return (struct channel){1, number, CHANNEL_20MHZ | CHANNEL_ACTIVE | (five_ghz ? CHANNEL_5GHZ : CHANNEL_2GHZ)};
}

static uint32_t mode(const struct tbw_network *network)
{
    return (network->five_ghz ? MODE_11A : MODE_11G) | (network->high_throughput ? MODE_11N : 0);
}

static int answer_network(struct request *request, const struct tbw_network *network)
{
    struct found *found = kalloc_type(struct found, Z_WAITOK | Z_ZERO);
    found->version = 1;
    found->channel = channel(network->channel, network->five_ghz);
    found->signal = network->signal;
    found->beacon_interval = network->beacon_interval;
    found->capabilities = network->capabilities;
    memcpy(found->address, network->address, sizeof(found->address));
    found->rate_count = network->rate_count;
    for (int i = 0; i < network->rate_count; i++) {
        found->rates[i] = (network->rates[i] & 0x7f) / 2;
    }
    found->name_length = network->name_length;
    memcpy(found->name, network->name, network->name_length);
    found->elements_length = network->element_length;
    memcpy(found->elements, network->element, network->element_length);
    found->phy_mode = mode(network);
    const int error = request->length < sizeof(*found) ? EINVAL : answer(request, found, sizeof(*found));
    kfree_type(struct found, found);
    return error;
}

static int answer_channels(struct request *request)
{
    struct list {uint32_t version, count; struct channel channels[400];} *list = kalloc_type(struct list, Z_WAITOK | Z_ZERO);
    int five_ghz, passive;
    list->version = 1;
    for (uint32_t number; list->count < 400 && (number = radio->channel(list->count, &five_ghz, &passive));) {
        list->channels[list->count] = channel(number, five_ghz);
        list->channels[list->count++].flags |= passive ? CHANNEL_DFS : 0;
    }
    const int error = answer(request, list, offsetof(struct list, channels) + list->count * sizeof(struct channel));
    kfree_type(struct list, list);
    return error;
}

/* with the radio's lock */
static int get(struct request *request)
{
    static const char version[] = "TB371FC QCA6390, OpenBSD qwx(4)", hardware[] = "QCA6390";
    struct tbw_network network;
    int error;
    switch (request->type) {
    case DRIVER_VERSION:
        return answer(request, version, sizeof(version));
    case HARDWARE_VERSION:
        return answer(request, hardware, sizeof(hardware));
    case POWER: {
        const uint32_t power[6] = {1, 1, radio && radio->powered()};
        return answer(request, power, sizeof(power));
    }
    case OP_MODE:
        request->value = STATION;
        return 0;
    case PHY_MODE: {
        const uint32_t modes[3] = {1, MODE_11A | MODE_11B | MODE_11G | MODE_11N,
            radio && !radio->current(&network) ? mode(&network) : 0};
        return answer(request, modes, sizeof(modes));
    }
    case CAPABILITIES: {
        const uint8_t none[23] = {0};
        return answer(request, none, sizeof(none));
    }
    }
    if (!radio) {
        return ENXIO;
    }
    switch (request->type) {
    case STATE: {
        const uint32_t state[2] = {1, (uint32_t)radio->state()};
        return answer(request, state, sizeof(state));
    }
    case ASSOCIATE_RESULT:              /* asked every 20 ms for 10 s */
        request->value = radio->joined() ? JOIN_DONE : JOIN_PENDING;
        return 0;
    case CHANNELS:
    case HARDWARE_CHANNELS:
        return answer_channels(request);
    case SCAN_RESULT:
        if (scans) {
            return EBUSY;
        }
        error = radio->network(next_result, &network);
        next_result = error ? 0 : next_result + 1;
        return error ? EIO : answer_network(request, &network);         /* EIO: that was the last */
    case SSID:
    case BSSID:
    case CHANNEL:
    case RATE:
    case RSSI:
    case CURRENT_NETWORK:
        break;
    default:
        return EOPNOTSUPP;
    }
    if ((error = radio->current(&network))) {
        return error;
    }
    switch (request->type) {
    case SSID:
        return answer(request, network.name, network.name_length);
    case BSSID:
        return answer(request, network.address, sizeof(network.address));
    case CHANNEL: {
        const struct {uint32_t version; struct channel channel;} now = {1, channel(network.channel, network.five_ghz)};
        return answer(request, &now, sizeof(now));
    }
    case RSSI: {
        const int32_t signal[13] = {1, 1, 0, network.signal, 0, 0, 0, network.signal};
        return answer(request, signal, sizeof(signal));
    }
    case CURRENT_NETWORK:
        return answer_network(request, &network);
    default:
        return EOPNOTSUPP;              /* the rate: the firmware chooses it, and the driver does not ask for it yet */
    }
}

/* An open network, or WPA2 with a password, of which macOS has made the key. Others are refused: WEP, WPA3, 802.1X. */
static int join(struct request *request)
{
    struct join wanted;
    if (request->length != JOIN_SIZE || copyin(request->data, &wanted, sizeof(wanted))) {
        return EINVAL;
    }
    const bool open = !wanted.old_authentication && !wanted.authentication;
    const bool secret = (wanted.authentication & (WPA2_PSK | WPA2_PSK_SHA256)) && wanted.key_length == sizeof(wanted.key);
    printf("WiFi: join, authentication %x %x, key of kind %u with %u bytes\n", wanted.old_authentication, wanted.authentication, wanted.key_kind,
        wanted.key_length);
    const int error = open || secret ? radio->join(wanted.name, wanted.name_length, secret ? wanted.key : NULL) : EOPNOTSUPP;
    memset_s(&wanted, sizeof(wanted), 0, sizeof(wanted));
    return error;
}

static int set(struct request *request)
{
    thread_t thread;
    int error;
    if (!radio) {
        return ENXIO;
    }
    switch (request->type) {
    case POWER: {
        uint32_t power[6];
        if (request->length < 3 * sizeof(power[0]) || copyin(request->data, power, MIN(request->length, sizeof(power)))) {
            return EINVAL;
        }
        if (!!power[2] == !!radio->powered()) {
            return 0;
        }
        error = radio->up(power[2] != 0);
        if (!error) {
            tell(EVENT_POWER);
        }
        return error;
    }
    case SCAN_START:                    /* all channels, for everybody: what of the request would narrow it, is not looked at */
        if (scans) {
            return 0;                   /* the one that runs is for this caller too */
        }
        if ((error = radio->scan())) {
            return error;
        }
        os_atomic_inc(&scans, relaxed);
        if (kernel_thread_start(wait_for_scan, NULL, &thread) != KERN_SUCCESS) {
            os_atomic_dec(&scans, relaxed);
            return ENOMEM;
        }
        thread_deallocate(thread);
        return 0;
    case ASSOCIATE:
        return join(request);
    case DISASSOCIATE:
        return radio->leave();
    default:
        return EOPNOTSUPP;
    }
}

static errno_t ioctl(__unused void *cookie, __unused ifnet_t interface, __unused protocol_family_t protocol, unsigned long command, void *data)
{
    if (command != GET && command != SET) {
        return EOPNOTSUPP;
    }
    struct request *request = data, asked = *request;
    /* airportd runs as root, and decides who may know names of networks */
    int error = kauth_cred_issuser(kauth_cred_get()) ? EOPNOTSUPP : EPERM;
    if (error != EPERM) {
        /* The framework waits for the event only if somebody listens for events; else it asks for the results at once. */
        for (int i = 0; command == GET && request->type == SCAN_RESULT && scans && i < 160; i++) {
            delay_for_interval(100, NSEC_PER_MSEC);
        }
        if (radio) {
            radio->lock();
        }
        error = command == GET ? get(request) : set(request);
        if (radio) {
            radio->unlock();
        }
    }
    count(&asked, command == SET, error);
    return error ? error : EJUSTRETURN;         /* nobody else need be asked */
}

void tbw_airport(struct tb371fc_ethernet *card, const struct tbw_radio *with)
{
    static const struct iff_filter filter = {.iff_name = "tb371fc.airport", .iff_ioctl = ioctl};
    char name[IFNAMSIZ];
    ifnet_t interface;
    interface_filter_t attached;
    if (!tb371fc_ethernet_infrastructure(card, name) || ifnet_find_by_name(name, &interface)) {
        printf("WiFi: the interface has no name\n");
        return;
    }
    radio = with;
    strlcpy(interface_name, name, sizeof(interface_name));
    errno_t error;
    /* It has its name shortly before it is attached. */
    for (int i = 0; (error = iflt_attach(interface, &filter, &attached)) == ENXIO && i < 100; i++) {
        delay_for_interval(100, NSEC_PER_MSEC);
    }
    ifnet_release(interface);
    printf("WiFi: %s takes macOS's Wi-Fi requests, error %d\n", name, error);
}
