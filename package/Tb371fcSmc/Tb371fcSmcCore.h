/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Freestanding SMC key-table and 168-byte Exchange protocol engine backed strictly by
 * real SM8250 TSENS v2 and MM8013/PM8150B telemetry.
 *
 * Truthfulness invariants:
 *   - No fabricated temperatures, voltages, currents, or Apple Mac SMC revisions.
 *   - Sensor keys appear in the key table ONLY when the underlying hardware reading is valid.
 *   - Fan count (FNum) is 0 because the Lenovo TB371FC is physically fanless.
 *   - All keys are read-only (kWrite returns kNotWritable for known keys, kNoSuchKey otherwise).
 *   - kKeyAtIndex returns kPastTheEnd (0xb8) for index >= count, cleanly ending enumeration loops.
 */
#ifndef TB371FC_SMC_CORE_H
#define TB371FC_SMC_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../Tb371fcInput/Tb371fcBatteryTelemetry.h"
#include "Tb371fcThermal.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TB371FC_SMC_FOURCC(a, b, c, d) \
    (((uint32_t)(uint8_t)(a) << 24) | ((uint32_t)(uint8_t)(b) << 16) | \
     ((uint32_t)(uint8_t)(c) << 8) | (uint32_t)(uint8_t)(d))

/* User-client selectors. */
enum {
    TB371FC_SMC_SEL_OPEN = 0u,
    TB371FC_SMC_SEL_CLOSE = 1u,
    TB371FC_SMC_SEL_EXCHANGE = 2u,
};

/* Exchange commands and result codes (matching AppleSMC user-client ABI). */
enum {
    TB371FC_SMC_CMD_READ = 5u,
    TB371FC_SMC_CMD_WRITE = 6u,
    TB371FC_SMC_CMD_KEY_AT_INDEX = 8u,
    TB371FC_SMC_CMD_KEY_INFO = 9u,

    TB371FC_SMC_RES_OK = 0x00u,
    TB371FC_SMC_RES_BAD_CMD = 0x82u,
    TB371FC_SMC_RES_NO_SUCH_KEY = 0x84u,
    TB371FC_SMC_RES_NOT_WRITABLE = 0x85u,
    TB371FC_SMC_RES_PAST_THE_END = 0xb8u,

    TB371FC_SMC_ATTR_READ = 0x80u,
};

/* SMC data types. */
#define TB371FC_SMC_TYPE_UI32 TB371FC_SMC_FOURCC('u', 'i', '3', '2')
#define TB371FC_SMC_TYPE_UI16 TB371FC_SMC_FOURCC('u', 'i', '1', '6')
#define TB371FC_SMC_TYPE_SI16 TB371FC_SMC_FOURCC('s', 'i', '1', '6')
#define TB371FC_SMC_TYPE_UI8  TB371FC_SMC_FOURCC('u', 'i', '8', ' ')
#define TB371FC_SMC_TYPE_FLAG TB371FC_SMC_FOURCC('f', 'l', 'a', 'g')
#define TB371FC_SMC_TYPE_SP78 TB371FC_SMC_FOURCC('s', 'p', '7', '8')
#define TB371FC_SMC_TYPE_REV  TB371FC_SMC_FOURCC('r', 'e', 'v', ' ')

/* Hardware-backed read-only SMC keys. */
#define TB371FC_SMC_KEY_COUNT    TB371FC_SMC_FOURCC('#', 'K', 'E', 'Y')
#define TB371FC_SMC_KEY_REV      TB371FC_SMC_FOURCC('R', 'E', 'V', ' ')
#define TB371FC_SMC_KEY_FNUM     TB371FC_SMC_FOURCC('F', 'N', 'u', 'm')
#define TB371FC_SMC_KEY_BNUM     TB371FC_SMC_FOURCC('B', 'N', 'u', 'm')
#define TB371FC_SMC_KEY_BATP     TB371FC_SMC_FOURCC('B', 'A', 'T', 'P')
#define TB371FC_SMC_KEY_AC_W     TB371FC_SMC_FOURCC('A', 'C', '-', 'W')
#define TB371FC_SMC_KEY_CH0I     TB371FC_SMC_FOURCC('C', 'H', '0', 'I')
#define TB371FC_SMC_KEY_TB0T     TB371FC_SMC_FOURCC('T', 'B', '0', 'T')
#define TB371FC_SMC_KEY_B0AV     TB371FC_SMC_FOURCC('B', '0', 'A', 'V')
#define TB371FC_SMC_KEY_B0AC     TB371FC_SMC_FOURCC('B', '0', 'A', 'C')
#define TB371FC_SMC_KEY_TC0P     TB371FC_SMC_FOURCC('T', 'C', '0', 'P')
#define TB371FC_SMC_KEY_TG0P     TB371FC_SMC_FOURCC('T', 'G', '0', 'P')
#define TB371FC_SMC_KEY_TS0P     TB371FC_SMC_FOURCC('T', 's', '0', 'P')

#define TB371FC_SMC_MAX_KEYS     16u
#define TB371FC_SMC_MAX_VAL_LEN  16u

typedef struct {
    uint32_t key;
    uint8_t version[24];
    uint32_t size;
    uint32_t type;
    uint8_t attributes;
    uint8_t pad[3];
    uint8_t result;
    uint8_t status;
    uint8_t command;
    uint8_t pad2;
    uint32_t index;
    uint8_t value[120];
} tb371fc_smc_exchange_t;

#ifdef __cplusplus
static_assert(sizeof(tb371fc_smc_exchange_t) == 168u, "SMC exchange size");
static_assert(offsetof(tb371fc_smc_exchange_t, size) == 28u, "SMC size offset");
static_assert(offsetof(tb371fc_smc_exchange_t, result) == 40u, "SMC result offset");
static_assert(offsetof(tb371fc_smc_exchange_t, command) == 42u, "SMC command offset");
static_assert(offsetof(tb371fc_smc_exchange_t, index) == 44u, "SMC index offset");
static_assert(offsetof(tb371fc_smc_exchange_t, value) == 48u, "SMC value offset");
#else
_Static_assert(sizeof(tb371fc_smc_exchange_t) == 168u, "SMC exchange size");
_Static_assert(offsetof(tb371fc_smc_exchange_t, size) == 28u, "SMC size offset");
_Static_assert(offsetof(tb371fc_smc_exchange_t, result) == 40u, "SMC result offset");
_Static_assert(offsetof(tb371fc_smc_exchange_t, command) == 42u, "SMC command offset");
_Static_assert(offsetof(tb371fc_smc_exchange_t, index) == 44u, "SMC index offset");
_Static_assert(offsetof(tb371fc_smc_exchange_t, value) == 48u, "SMC value offset");
#endif

typedef struct {
    uint32_t key;
    uint32_t type;
    uint8_t size;
    uint8_t attributes;
    uint8_t value[TB371FC_SMC_MAX_VAL_LEN];
} tb371fc_smc_entry_t;

typedef struct {
    uint32_t count;
    tb371fc_smc_entry_t entries[TB371FC_SMC_MAX_KEYS];
} tb371fc_smc_table_t;

/* Copy the poller's latest sampled key table into *out. Returns false (and zeroes *out)
 * when sampling has not started or produced a table yet. Defined in Tb371fcSmc.cpp. */
bool tb371fc_smc_copy_live_table(tb371fc_smc_table_t *out);

static inline void tb371fc_smc_put_be16(uint8_t out[2], uint16_t value) {
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)(value & 0xffu);
}

static inline void tb371fc_smc_put_be32(uint8_t out[4], uint32_t value) {
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)((value >> 16) & 0xffu);
    out[2] = (uint8_t)((value >> 8) & 0xffu);
    out[3] = (uint8_t)(value & 0xffu);
}

/* Encode milli-Celsius into big-endian signed 8.8 fixed-point (sp78). */
static inline void tb371fc_smc_encode_sp78(int32_t milli_c, uint8_t out[2]) {
    int64_t scaled = (int64_t)milli_c * 256;
    int64_t rounded = scaled >= 0 ? (scaled + 500) / 1000 : (scaled - 500) / 1000;
    if (rounded < -32768) {
        rounded = -32768;
    } else if (rounded > 32767) {
        rounded = 32767;
    }
    tb371fc_smc_put_be16(out, (uint16_t)(int16_t)rounded);
}

static inline bool tb371fc_smc_table_add(
    tb371fc_smc_table_t *table,
    uint32_t key,
    uint32_t type,
    uint8_t size,
    const uint8_t *value) {
    if (!table || !value || size == 0u || size > TB371FC_SMC_MAX_VAL_LEN || table->count >= TB371FC_SMC_MAX_KEYS) {
        return false;
    }
    tb371fc_smc_entry_t *slot = &table->entries[table->count++];
    memset(slot, 0, sizeof(*slot));
    slot->key = key;
    slot->type = type;
    slot->size = size;
    slot->attributes = TB371FC_SMC_ATTR_READ;
    memcpy(slot->value, value, size);
    return true;
}

/* Build a fresh read-only key table from real hardware snapshots. */
static inline void tb371fc_smc_build_table(
    tb371fc_smc_table_t *table,
    const tb371fc_thermal_snapshot_t *thermal,
    const tb371fc_battery_telemetry_t *battery) {
    if (!table) {
        return;
    }
    memset(table, 0, sizeof(*table));

    /* Reserve slot 0 for #KEY; its big-endian count is filled once all valid keys are added. */
    uint8_t zero4[4] = {0, 0, 0, 0};
    (void)tb371fc_smc_table_add(table, TB371FC_SMC_KEY_COUNT, TB371FC_SMC_TYPE_UI32, 4u, zero4);

    /* Non-Apple revision marker (0.00f0001) and physically truthful fan count (0). */
    const uint8_t rev[6] = {0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u};
    const uint8_t fans = 0u;
    (void)tb371fc_smc_table_add(table, TB371FC_SMC_KEY_REV, TB371FC_SMC_TYPE_REV, 6u, rev);
    (void)tb371fc_smc_table_add(table, TB371FC_SMC_KEY_FNUM, TB371FC_SMC_TYPE_UI8, 1u, &fans);

    if (thermal) {
        uint8_t sp[2];
        if (thermal->has_cpu_max) {
            tb371fc_smc_encode_sp78(thermal->cpu_max_milli_c, sp);
            (void)tb371fc_smc_table_add(table, TB371FC_SMC_KEY_TC0P, TB371FC_SMC_TYPE_SP78, 2u, sp);
        }
        if (thermal->has_gpu_max) {
            tb371fc_smc_encode_sp78(thermal->gpu_max_milli_c, sp);
            (void)tb371fc_smc_table_add(table, TB371FC_SMC_KEY_TG0P, TB371FC_SMC_TYPE_SP78, 2u, sp);
        }
        if (thermal->has_soc_max) {
            tb371fc_smc_encode_sp78(thermal->soc_max_milli_c, sp);
            (void)tb371fc_smc_table_add(table, TB371FC_SMC_KEY_TS0P, TB371FC_SMC_TYPE_SP78, 2u, sp);
        }
    }

    if (battery && battery->valid) {
        const uint8_t bnum = 1u;
        uint8_t be2[2];

        (void)tb371fc_smc_table_add(table, TB371FC_SMC_KEY_BNUM, TB371FC_SMC_TYPE_UI8, 1u, &bnum);
        /* Battery.cpp can estimate power source from current for the menu bar.
         * Only the PM8150B path reading supplies these SMC flags. An idle or
         * full battery gives no measurement of charge inhibition (CH0I). */
        if (battery->charger_known) {
            const uint8_t on_battery = battery->external_online ? 0u : 1u;
            const uint8_t ac_present = battery->external_online ? 1u : 0u;
            (void)tb371fc_smc_table_add(table, TB371FC_SMC_KEY_BATP, TB371FC_SMC_TYPE_FLAG, 1u, &on_battery);
            (void)tb371fc_smc_table_add(table, TB371FC_SMC_KEY_AC_W, TB371FC_SMC_TYPE_UI8, 1u, &ac_present);
        }

        tb371fc_smc_encode_sp78(battery->temp_milli_c, be2);
        (void)tb371fc_smc_table_add(table, TB371FC_SMC_KEY_TB0T, TB371FC_SMC_TYPE_SP78, 2u, be2);

        tb371fc_smc_put_be16(be2, battery->voltage_mv);
        (void)tb371fc_smc_table_add(table, TB371FC_SMC_KEY_B0AV, TB371FC_SMC_TYPE_UI16, 2u, be2);

        tb371fc_smc_put_be16(be2, (uint16_t)battery->avg_current_ma);
        (void)tb371fc_smc_table_add(table, TB371FC_SMC_KEY_B0AC, TB371FC_SMC_TYPE_SI16, 2u, be2);
    }

    tb371fc_smc_put_be32(table->entries[0].value, table->count);
}

static inline const tb371fc_smc_entry_t *tb371fc_smc_find_key(
    const tb371fc_smc_table_t *table,
    uint32_t key) {
    if (!table) {
        return NULL;
    }
    uint32_t limit = table->count > TB371FC_SMC_MAX_KEYS ? TB371FC_SMC_MAX_KEYS : table->count;
    for (uint32_t i = 0; i < limit; ++i) {
        if (table->entries[i].key == key) {
            return &table->entries[i];
        }
    }
    return NULL;
}

static inline void tb371fc_smc_dispatch(
    const tb371fc_smc_table_t *table,
    const tb371fc_smc_exchange_t *in,
    tb371fc_smc_exchange_t *out) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (!in) {
        out->result = TB371FC_SMC_RES_BAD_CMD;
        return;
    }
    out->key = in->key;

    uint32_t count = table ? (table->count > TB371FC_SMC_MAX_KEYS ? TB371FC_SMC_MAX_KEYS : table->count) : 0u;
    switch (in->command) {
    case TB371FC_SMC_CMD_KEY_AT_INDEX:
        if (!table || in->index >= count) {
            out->result = TB371FC_SMC_RES_PAST_THE_END;
        } else {
            out->key = table->entries[in->index].key;
            out->result = TB371FC_SMC_RES_OK;
        }
        break;
    case TB371FC_SMC_CMD_KEY_INFO: {
        const tb371fc_smc_entry_t *entry = tb371fc_smc_find_key(table, in->key);
        if (!entry) {
            out->result = TB371FC_SMC_RES_NO_SUCH_KEY;
        } else {
            out->size = entry->size;
            out->type = entry->type;
            out->attributes = entry->attributes;
            out->result = TB371FC_SMC_RES_OK;
        }
        break;
    }
    case TB371FC_SMC_CMD_READ: {
        const tb371fc_smc_entry_t *entry = tb371fc_smc_find_key(table, in->key);
        if (!entry) {
            out->result = TB371FC_SMC_RES_NO_SUCH_KEY;
        } else {
            out->size = entry->size;
            out->type = entry->type;
            out->attributes = entry->attributes;
            memcpy(out->value, entry->value, entry->size);
            out->result = TB371FC_SMC_RES_OK;
        }
        break;
    }
    case TB371FC_SMC_CMD_WRITE:
        out->result = tb371fc_smc_find_key(table, in->key)
                          ? TB371FC_SMC_RES_NOT_WRITABLE
                          : TB371FC_SMC_RES_NO_SUCH_KEY;
        break;
    default:
        out->result = TB371FC_SMC_RES_BAD_CMD;
        break;
    }
}

#ifdef __cplusplus
}
#endif

#endif /* TB371FC_SMC_CORE_H */
