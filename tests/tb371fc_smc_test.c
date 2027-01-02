/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Host C11 unit tests for package/Tb371fcSmc/Tb371fcThermal.h and Tb371fcSmcCore.h.
 * Build & run: cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined tests/tb371fc_smc_test.c -o test && ./test */
#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../package/Tb371fcSmc/Tb371fcSmcCore.h"
#include "../package/Tb371fcSmc/Tb371fcThermal.h"

typedef struct {
    uint32_t hw_ver;
    uint32_t ctrl;
    uint32_t trdy_after;
    uint32_t trdy_reads;
    uint32_t sensor_raw[16];
    uint32_t sensor_valid_after[16];
    uint32_t sensor_reads[16];
    uint32_t writes_attempted;
} mock_tsens_t;

static uint32_t mock_srot_read(void *ctx, uint32_t offset) {
    const mock_tsens_t *m = (const mock_tsens_t *)ctx;
    if (offset == TB371FC_TSENS_SROT_HW_VER) return m->hw_ver;
    if (offset == TB371FC_TSENS_SROT_CTRL) return m->ctrl;
    return 0u;
}

static uint32_t mock_tm_read(void *ctx, uint32_t offset) {
    mock_tsens_t *m = (mock_tsens_t *)ctx;
    if (offset == TB371FC_TSENS_TM_TRDY) {
        uint32_t n = ++m->trdy_reads;
        return n >= m->trdy_after ? TB371FC_TSENS_TM_TRDY_BIT : 0u;
    }
    if (offset >= TB371FC_TSENS_TM_SN_STATUS_BASE &&
        offset < TB371FC_TSENS_TM_SN_STATUS_BASE + 16u * 4u &&
        ((offset - TB371FC_TSENS_TM_SN_STATUS_BASE) & 3u) == 0u) {
        uint32_t id = (offset - TB371FC_TSENS_TM_SN_STATUS_BASE) / 4u;
        uint32_t n = ++m->sensor_reads[id];
        if (m->sensor_valid_after[id] == 0u || n < m->sensor_valid_after[id]) {
            return m->sensor_raw[id] & ~TB371FC_TSENS_SN_VALID_BIT;
        }
        return m->sensor_raw[id] | TB371FC_TSENS_SN_VALID_BIT;
    }
    return 0u;
}

typedef struct {
    mock_tsens_t *dev;
    bool is_srot;
} mock_view_t;

static uint32_t mock_read32(void *ctx, uint32_t offset) {
    mock_view_t *v = (mock_view_t *)ctx;
    return v->is_srot ? mock_srot_read(v->dev, offset) : mock_tm_read(v->dev, offset);
}

static void mock_delay(void *ctx, uint32_t usec) {
    uint32_t *total = (uint32_t *)ctx;
    if (total) *total += usec;
}

static uint32_t encode_tsens_deci(int32_t deci_c) {
    return ((uint32_t)deci_c & TB371FC_TSENS_SN_TEMP_MASK);
}

static uint16_t get_be16(const uint8_t b[2]) {
    return (uint16_t)((uint16_t)b[0] << 8 | b[1]);
}

static uint32_t get_be32(const uint8_t b[4]) {
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
}

static void test_tsens_decode(void) {
    int32_t mc = 0;

    /* Valid positive, zero, negative (12-bit two's complement), and boundary values. */
    assert(tb371fc_tsens_decode_milli_c(TB371FC_TSENS_SN_VALID_BIT | encode_tsens_deci(425), &mc) && mc == 42500);
    assert(tb371fc_tsens_decode_milli_c(TB371FC_TSENS_SN_VALID_BIT | encode_tsens_deci(0), &mc) && mc == 0);
    assert(tb371fc_tsens_decode_milli_c(TB371FC_TSENS_SN_VALID_BIT | encode_tsens_deci(-125), &mc) && mc == -12500);
    assert(tb371fc_tsens_decode_milli_c(TB371FC_TSENS_SN_VALID_BIT | encode_tsens_deci(-400), &mc) && mc == -40000);
    assert(tb371fc_tsens_decode_milli_c(TB371FC_TSENS_SN_VALID_BIT | encode_tsens_deci(1250), &mc) && mc == 125000);

    /* Unset VALID bit or out-of-range temperatures must fail closed. */
    assert(!tb371fc_tsens_decode_milli_c(encode_tsens_deci(350), &mc));
    assert(!tb371fc_tsens_decode_milli_c(TB371FC_TSENS_SN_VALID_BIT | encode_tsens_deci(-401), &mc));
    assert(!tb371fc_tsens_decode_milli_c(TB371FC_TSENS_SN_VALID_BIT | encode_tsens_deci(1251), &mc));
    assert(!tb371fc_tsens_decode_milli_c(TB371FC_TSENS_SN_VALID_BIT | encode_tsens_deci(350), NULL));
}

static void test_tsens_sampling_and_fail_closed(void) {
    mock_tsens_t t0 = {0}, t1 = {0};
    mock_view_t t0_srot = {&t0, true}, t0_tm = {&t0, false};
    mock_view_t t1_srot = {&t1, true}, t1_tm = {&t1, false};
    uint32_t waited_us = 0;

    /* Populate tsens0 (16 sensors) and tsens1 (9 sensors) with realistic SM8250 readings. */
    t0.hw_ver = 0x24000000u; /* major = 2 */
    t0.ctrl = TB371FC_TSENS_SROT_EN_BIT;
    t0.trdy_after = 2u; /* becomes ready on 2nd poll */
    for (uint32_t i = 0; i < TB371FC_TSENS0_SENSORS; ++i) {
        t0.sensor_raw[i] = encode_tsens_deci(300 + (int32_t)i * 10);
        t0.sensor_valid_after[i] = 1u;
    }
    t0.sensor_raw[TB371FC_TSENS0_AOSS0] = encode_tsens_deci(365);     /* 36.5 C */
    t0.sensor_raw[TB371FC_TSENS0_CPU2] = encode_tsens_deci(440);      /* 44.0 C little max */
    t0.sensor_raw[TB371FC_TSENS0_CPU7_TOP] = encode_tsens_deci(615);  /* 61.5 C big/overall max */
    t0.sensor_valid_after[TB371FC_TSENS0_CPU7_TOP] = 3u;              /* delayed VALID retry */
    t0.sensor_raw[TB371FC_TSENS0_GPU_TOP] = encode_tsens_deci(520);   /* 52.0 C */

    t1.hw_ver = 0x24000000u;
    t1.ctrl = TB371FC_TSENS_SROT_EN_BIT;
    t1.trdy_after = 1u;
    for (uint32_t i = 0; i < TB371FC_TSENS1_SENSORS; ++i) {
        t1.sensor_raw[i] = encode_tsens_deci(320 + (int32_t)i * 5);
        t1.sensor_valid_after[i] = 1u;
    }
    t1.sensor_raw[TB371FC_TSENS1_AOSS1] = encode_tsens_deci(385);     /* 38.5 C soc max */
    t1.sensor_raw[TB371FC_TSENS1_GPU_BOT] = encode_tsens_deci(545);   /* 54.5 C gpu max */

    tb371fc_thermal_snapshot_t snap = {0};
    tb371fc_tsens_sample_all(&snap, mock_read32, &t0_srot, &t0_tm, &t1_srot, &t1_tm, mock_delay, &waited_us, 8u);

    assert(snap.tsens0_ready && snap.tsens1_ready);
    assert(snap.tsens0_valid_mask == 0xffffu);
    assert(snap.tsens1_valid_mask == 0x01ffu);
    assert(snap.has_cpu_little && snap.cpu_little_max_milli_c == 44000);
    assert(snap.has_cpu_big && snap.cpu_big_max_milli_c == 61500);
    assert(snap.has_cpu_max && snap.cpu_max_milli_c == 61500);
    assert(snap.has_gpu_max && snap.gpu_max_milli_c == 54500);
    assert(snap.has_soc_max && snap.soc_max_milli_c == 38500);
    assert(waited_us >= 3u);

    /* Wrong SROT major version or disabled controller fails closed without fabricating temperatures. */
    t0.hw_ver = 0x10000000u;
    t1.ctrl = 0u;
    memset(&snap, 0, sizeof(snap));
    tb371fc_tsens_sample_all(&snap, mock_read32, &t0_srot, &t0_tm, &t1_srot, &t1_tm, mock_delay, &waited_us, 8u);
    assert(!snap.tsens0_ready && !snap.tsens1_ready);
    assert(snap.tsens0_valid_mask == 0u && snap.tsens1_valid_mask == 0u);
    assert(!snap.has_cpu_max && !snap.has_gpu_max && !snap.has_soc_max);

    /* Bounded poll clamp: never exceeds TB371FC_TSENS_MAX_POLLS even when TRDY stays 0. */
    t0.hw_ver = 0x24000000u;
    t0.ctrl = TB371FC_TSENS_SROT_EN_BIT;
    t0.trdy_after = 9999u;
    t0.trdy_reads = 0u;
    assert(!tb371fc_tsens_controller_ready(mock_read32, &t0_srot, &t0_tm, mock_delay, &waited_us, 500u));
    assert(t0.trdy_reads == TB371FC_TSENS_MAX_POLLS);
}

static void test_sp78_and_smc_table(void) {
    uint8_t sp[2] = {0};

    /* 25.0 C -> 0x1900; 42.5 C -> 0x2a80; -10.5 C -> 0xf580; clamp bounds. */
    tb371fc_smc_encode_sp78(25000, sp);
    assert(get_be16(sp) == 0x1900u);
    tb371fc_smc_encode_sp78(42500, sp);
    assert(get_be16(sp) == 0x2a80u);
    tb371fc_smc_encode_sp78(-10500, sp);
    assert((int16_t)get_be16(sp) == -2688);
    tb371fc_smc_encode_sp78(200000, sp);
    assert(get_be16(sp) == 0x7fffu);
    tb371fc_smc_encode_sp78(-200000, sp);
    assert(get_be16(sp) == 0x8000u);

    /* 1. Neither TSENS nor battery valid -> only #KEY (3), REV, FNum (0). */
    tb371fc_smc_table_t table = {0};
    tb371fc_smc_build_table(&table, NULL, NULL);
    assert(table.count == 3u);

    tb371fc_smc_exchange_t in = {0}, out = {0};
    in.command = TB371FC_SMC_CMD_READ;
    in.key = TB371FC_SMC_KEY_COUNT;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_OK && out.size == 4u && get_be32(out.value) == 3u);

    in.key = TB371FC_SMC_KEY_FNUM;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_OK && out.size == 1u && out.value[0] == 0u);

    /* Absent sensor keys must return kNoSuchKey, NEVER fabricated values. */
    in.key = TB371FC_SMC_KEY_TC0P;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_NO_SUCH_KEY);

    in.key = TB371FC_SMC_KEY_TB0T;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_NO_SUCH_KEY);

    /* 2. Both TSENS and gauge valid, with a measured charger power path. */
    tb371fc_thermal_snapshot_t thermal = {0};
    thermal.has_cpu_max = true;
    thermal.cpu_max_milli_c = 61500;
    thermal.has_gpu_max = true;
    thermal.gpu_max_milli_c = 54500;
    thermal.has_soc_max = true;
    thermal.soc_max_milli_c = 38500;

    tb371fc_battery_telemetry_t battery = {0};
    battery.valid = true;
    battery.charger_known = true;
    battery.external_online = true;
    battery.charging = true;
    battery.temp_milli_c = 31500;
    battery.voltage_mv = 4180;
    battery.avg_current_ma = 1450;
    battery.soc_percent = 72;

    tb371fc_smc_build_table(&table, &thermal, &battery);
    assert(table.count == 12u);

    /* Enumerate every key via kKeyAtIndex and verify exact kPastTheEnd (0xb8) termination. */
    for (uint32_t idx = 0; idx < table.count; ++idx) {
        memset(&in, 0, sizeof(in));
        in.command = TB371FC_SMC_CMD_KEY_AT_INDEX;
        in.index = idx;
        tb371fc_smc_dispatch(&table, &in, &out);
        assert(out.result == TB371FC_SMC_RES_OK);
        uint32_t key = out.key;

        /* Verify kKeyInfo and kRead succeed with matching size/type and read-only attribute. */
        memset(&in, 0, sizeof(in));
        in.command = TB371FC_SMC_CMD_KEY_INFO;
        in.key = key;
        tb371fc_smc_dispatch(&table, &in, &out);
        assert(out.result == TB371FC_SMC_RES_OK && out.size > 0u && out.attributes == TB371FC_SMC_ATTR_READ);
        uint32_t expected_size = out.size, expected_type = out.type;

        in.command = TB371FC_SMC_CMD_READ;
        tb371fc_smc_dispatch(&table, &in, &out);
        assert(out.result == TB371FC_SMC_RES_OK && out.size == expected_size && out.type == expected_type);

        /* Verify kWrite is refused with kNotWritable (0x85). */
        in.command = TB371FC_SMC_CMD_WRITE;
        tb371fc_smc_dispatch(&table, &in, &out);
        assert(out.result == TB371FC_SMC_RES_NOT_WRITABLE);
    }

    /* Index == count and max uint32 both terminate cleanly with kPastTheEnd (0xb8). */
    memset(&in, 0, sizeof(in));
    in.command = TB371FC_SMC_CMD_KEY_AT_INDEX;
    in.index = table.count;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_PAST_THE_END);

    in.index = 0xffffffffu;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_PAST_THE_END);

    /* Spot-check decoded hardware values. */
    memset(&in, 0, sizeof(in));
    in.command = TB371FC_SMC_CMD_READ;
    in.key = TB371FC_SMC_KEY_B0AV;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_OK && get_be16(out.value) == 4180u);

    in.key = TB371FC_SMC_KEY_B0AC;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_OK && (int16_t)get_be16(out.value) == 1450);

    in.key = TB371FC_SMC_KEY_TC0P;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_OK && get_be16(out.value) == 0x3d80u); /* 61.5 C */

    in.key = TB371FC_SMC_KEY_AC_W;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_OK && out.value[0] == 1u);

    in.key = TB371FC_SMC_KEY_BATP;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_OK && out.value[0] == 0u);

    in.key = TB371FC_SMC_KEY_CH0I;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_NO_SUCH_KEY);

    /* Full and idle is not evidence of charge inhibition. */
    battery.charging = false;
    battery.full = true;
    tb371fc_smc_build_table(&table, &thermal, &battery);
    assert(!tb371fc_smc_find_key(&table, TB371FC_SMC_KEY_CH0I));

    /* An unavailable PM8150B leaves only the independent MM8013 readings. */
    battery.charger_known = false;
    tb371fc_smc_build_table(&table, &thermal, &battery);
    assert(table.count == 10u && get_be32(table.entries[0].value) == 10u);
    assert(!tb371fc_smc_find_key(&table, TB371FC_SMC_KEY_AC_W));
    assert(!tb371fc_smc_find_key(&table, TB371FC_SMC_KEY_BATP));
    assert(!tb371fc_smc_find_key(&table, TB371FC_SMC_KEY_CH0I));
    in.key = TB371FC_SMC_KEY_B0AV;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_OK && get_be16(out.value) == 4180u);
    in.command = TB371FC_SMC_CMD_KEY_AT_INDEX;
    in.index = table.count;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_PAST_THE_END);

    battery.valid = false;
    tb371fc_smc_build_table(&table, &thermal, &battery);
    assert(table.count == 6u && !tb371fc_smc_find_key(&table, TB371FC_SMC_KEY_B0AV));

    /* Write to unknown key returns kNoSuchKey; unknown command returns kBadCommand. */
    in.command = TB371FC_SMC_CMD_WRITE;
    in.key = TB371FC_SMC_FOURCC('Z', 'Z', 'Z', 'Z');
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_NO_SUCH_KEY);

    in.command = 0x42u;
    tb371fc_smc_dispatch(&table, &in, &out);
    assert(out.result == TB371FC_SMC_RES_BAD_CMD);
}

static void test_perfpower_enumeration_terminates(void) {
    /* Simulate PerfPowerServices' kKeyAtIndex loop: must stop at the first kPastTheEnd (0xb8)
     * without spinning, and REV must never claim an Apple SMC generation/revision. */
    tb371fc_smc_table_t tables[2];
    tb371fc_smc_build_table(&tables[0], NULL, NULL); /* no hardware readings yet */
    tb371fc_thermal_snapshot_t thermal = {0};
    thermal.has_cpu_max = true;
    thermal.cpu_max_milli_c = 42000;
    tb371fc_smc_build_table(&tables[1], &thermal, NULL); /* partial hardware only */

    for (int t = 0; t < 2; ++t) {
        const tb371fc_smc_table_t *table = &tables[t];
        uint32_t seen = 0;
        int terminated = 0;
        for (uint32_t index = 0; index < 100000u; ++index) {
            tb371fc_smc_exchange_t in = {0}, out = {0};
            in.command = TB371FC_SMC_CMD_KEY_AT_INDEX;
            in.index = index;
            tb371fc_smc_dispatch(table, &in, &out);
            if (out.result == TB371FC_SMC_RES_PAST_THE_END) {
                assert(out.result == 0xb8u);
                terminated = 1;
                break;
            }
            assert(out.result == TB371FC_SMC_RES_OK);
            assert(out.key != 0u);
            ++seen;
        }
        assert(terminated && seen == table->count);

        tb371fc_smc_exchange_t rev_in = {0}, rev_out = {0};
        rev_in.command = TB371FC_SMC_CMD_READ;
        rev_in.key = TB371FC_SMC_KEY_REV;
        tb371fc_smc_dispatch(table, &rev_in, &rev_out);
        assert(rev_out.result == TB371FC_SMC_RES_OK && rev_out.size == 6u);
        assert(rev_out.type == TB371FC_SMC_TYPE_REV);
        assert(rev_out.value[0] == 0u && rev_out.value[1] == 0u); /* 0.00f0001: non-Apple marker */
    }
}

int main(void) {
    test_tsens_decode();
    test_tsens_sampling_and_fail_closed();
    test_sp78_and_smc_table();
    test_perfpower_enumeration_terminates();
    puts("PASS: TB371FC TSENS v2 and SMC core host tests");
    return 0;
}
