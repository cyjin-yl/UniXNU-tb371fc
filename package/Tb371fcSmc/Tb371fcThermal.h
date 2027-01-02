/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Freestanding SM8250 TSENS v2 read-only hardware register decoder and thermal zone aggregator.
 *
 * Hardware map aligned with Linux v6.12 arch/arm64/boot/dts/qcom/sm8250.dtsi and
 * drivers/thermal/qcom/tsens-v2.c (no Linux source copied; register offsets and
 * channel indices only):
 *   - tsens0: TM 0x0c263000 (0x1ff), SROT 0x0c222000 (0x1ff), 16 sensors
 *       0: aoss0, 1..4: cpu0..3 (A55), 5: cluster0, 6: cluster1,
 *       7..10: cpu4..7 top (A77), 11..14: cpu4..7 bottom, 15: gpu-top
 *   - tsens1: TM 0x0c265000 (0x1ff), SROT 0x0c223000 (0x1ff), 9 sensors
 *       0: aoss1, 1: wlan, 2: video, 3: mem, 4: q6-hvx,
 *       5: camera, 6: compute, 7: npu, 8: gpu-bottom
 *
 * Strictly read-only: never writes SROT control, software reset, or trip thresholds.
 * Fail-closed: unready controllers, unset VALID bits, and out-of-range codes are
 * omitted rather than fabricated.
 */
#ifndef TB371FC_THERMAL_H
#define TB371FC_THERMAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TB371FC_TSENS0_TM_PA            0x0c263000ULL
#define TB371FC_TSENS0_SROT_PA          0x0c222000ULL
#define TB371FC_TSENS0_SENSORS          16u

#define TB371FC_TSENS1_TM_PA            0x0c265000ULL
#define TB371FC_TSENS1_SROT_PA          0x0c223000ULL
#define TB371FC_TSENS1_SENSORS          9u

#define TB371FC_TSENS_MAP_SIZE          0x1000u

/* SROT registers (read-only audit). */
#define TB371FC_TSENS_SROT_HW_VER       0x0000u
#define TB371FC_TSENS_SROT_CTRL         0x0004u
#define TB371FC_TSENS_SROT_VER_MAJOR(v) (((v) >> 28) & 0x0fu)
#define TB371FC_TSENS_SROT_EN_BIT       (1u << 0)

/* TM registers (read-only telemetry). */
#define TB371FC_TSENS_TM_SN_STATUS_BASE 0x00a0u
#define TB371FC_TSENS_TM_SN_STATUS(id)  (TB371FC_TSENS_TM_SN_STATUS_BASE + 4u * (uint32_t)(id))
#define TB371FC_TSENS_TM_TRDY           0x00e4u
#define TB371FC_TSENS_TM_TRDY_BIT       (1u << 0)

/* TM_Sn_STATUS bitfields (tsens-v2). */
#define TB371FC_TSENS_SN_TEMP_MASK      0x0fffu
#define TB371FC_TSENS_SN_SIGN_BIT       0x0800u
#define TB371FC_TSENS_SN_VALID_BIT      (1u << 21)

/* Physical sanity bounds (milli-Celsius), matching SM8250 operating/critical limits. */
#define TB371FC_TSENS_MIN_MILLI_C       (-40000)
#define TB371FC_TSENS_MAX_MILLI_C       125000
#define TB371FC_TSENS_MAX_POLLS         64u

/* SM8250 tsens0 channel indices. */
enum {
    TB371FC_TSENS0_AOSS0 = 0,
    TB371FC_TSENS0_CPU0 = 1,
    TB371FC_TSENS0_CPU1 = 2,
    TB371FC_TSENS0_CPU2 = 3,
    TB371FC_TSENS0_CPU3 = 4,
    TB371FC_TSENS0_CLUSTER0 = 5,
    TB371FC_TSENS0_CLUSTER1 = 6,
    TB371FC_TSENS0_CPU4_TOP = 7,
    TB371FC_TSENS0_CPU5_TOP = 8,
    TB371FC_TSENS0_CPU6_TOP = 9,
    TB371FC_TSENS0_CPU7_TOP = 10,
    TB371FC_TSENS0_CPU4_BOT = 11,
    TB371FC_TSENS0_CPU5_BOT = 12,
    TB371FC_TSENS0_CPU6_BOT = 13,
    TB371FC_TSENS0_CPU7_BOT = 14,
    TB371FC_TSENS0_GPU_TOP = 15,
};

/* SM8250 tsens1 channel indices. */
enum {
    TB371FC_TSENS1_AOSS1 = 0,
    TB371FC_TSENS1_WLAN = 1,
    TB371FC_TSENS1_VIDEO = 2,
    TB371FC_TSENS1_MEM = 3,
    TB371FC_TSENS1_Q6_HVX = 4,
    TB371FC_TSENS1_CAMERA = 5,
    TB371FC_TSENS1_COMPUTE = 6,
    TB371FC_TSENS1_NPU = 7,
    TB371FC_TSENS1_GPU_BOT = 8,
};

typedef uint32_t (*tb371fc_tsens_read32_fn)(void *ctx, uint32_t offset);
typedef void (*tb371fc_tsens_delay_us_fn)(void *ctx, uint32_t usec);

typedef struct {
    bool tsens0_ready;
    bool tsens1_ready;
    uint32_t tsens0_valid_mask;
    uint32_t tsens1_valid_mask;
    int32_t tsens0_milli_c[TB371FC_TSENS0_SENSORS];
    int32_t tsens1_milli_c[TB371FC_TSENS1_SENSORS];

    bool has_cpu_little;
    int32_t cpu_little_max_milli_c;
    bool has_cpu_big;
    int32_t cpu_big_max_milli_c;
    bool has_cpu_max;
    int32_t cpu_max_milli_c;
    bool has_gpu_max;
    int32_t gpu_max_milli_c;
    bool has_soc_max;
    int32_t soc_max_milli_c;
} tb371fc_thermal_snapshot_t;

static inline bool tb371fc_tsens_decode_milli_c(uint32_t status, int32_t *out_milli_c) {
    if (!out_milli_c || !(status & TB371FC_TSENS_SN_VALID_BIT)) {
        return false;
    }
    uint32_t raw = status & TB371FC_TSENS_SN_TEMP_MASK;
    int32_t deci_c = (raw & TB371FC_TSENS_SN_SIGN_BIT)
                         ? (int32_t)(raw | ~TB371FC_TSENS_SN_TEMP_MASK)
                         : (int32_t)raw;
    int32_t milli_c = deci_c * 100;
    if (milli_c < TB371FC_TSENS_MIN_MILLI_C || milli_c > TB371FC_TSENS_MAX_MILLI_C) {
        return false;
    }
    *out_milli_c = milli_c;
    return true;
}

static inline uint32_t tb371fc_tsens_clamp_polls(uint32_t max_polls) {
    if (max_polls == 0u) {
        return 1u;
    }
    return max_polls > TB371FC_TSENS_MAX_POLLS ? TB371FC_TSENS_MAX_POLLS : max_polls;
}

static inline bool tb371fc_tsens_controller_ready(
    tb371fc_tsens_read32_fn read_fn,
    void *srot_ctx,
    void *tm_ctx,
    tb371fc_tsens_delay_us_fn delay_fn,
    void *delay_ctx,
    uint32_t max_polls) {
    if (!read_fn || !tm_ctx) {
        return false;
    }
    if (srot_ctx) {
        uint32_t ver = read_fn(srot_ctx, TB371FC_TSENS_SROT_HW_VER);
        uint32_t ctrl = read_fn(srot_ctx, TB371FC_TSENS_SROT_CTRL);
        if (TB371FC_TSENS_SROT_VER_MAJOR(ver) != 2u || !(ctrl & TB371FC_TSENS_SROT_EN_BIT)) {
            return false;
        }
    }
    uint32_t limit = tb371fc_tsens_clamp_polls(max_polls);
    for (uint32_t i = 0; i < limit; ++i) {
        if (read_fn(tm_ctx, TB371FC_TSENS_TM_TRDY) & TB371FC_TSENS_TM_TRDY_BIT) {
            return true;
        }
        if (delay_fn) {
            delay_fn(delay_ctx, 1u);
        }
    }
    return false;
}

static inline bool tb371fc_tsens_read_sensor(
    tb371fc_tsens_read32_fn read_fn,
    void *tm_ctx,
    uint32_t hw_id,
    uint32_t sensor_count,
    tb371fc_tsens_delay_us_fn delay_fn,
    void *delay_ctx,
    uint32_t max_polls,
    int32_t *out_milli_c) {
    if (!read_fn || !tm_ctx || !out_milli_c || hw_id >= sensor_count || sensor_count > TB371FC_TSENS0_SENSORS) {
        return false;
    }
    uint32_t limit = tb371fc_tsens_clamp_polls(max_polls);
    for (uint32_t i = 0; i < limit; ++i) {
        uint32_t status = read_fn(tm_ctx, TB371FC_TSENS_TM_SN_STATUS(hw_id));
        if (status & TB371FC_TSENS_SN_VALID_BIT) {
            return tb371fc_tsens_decode_milli_c(status, out_milli_c);
        }
        if (delay_fn) {
            delay_fn(delay_ctx, 1u);
        }
    }
    return false;
}

static inline void tb371fc_thermal_update_max(bool *has_max, int32_t *max_val, int32_t sample) {
    if (!*has_max || sample > *max_val) {
        *max_val = sample;
        *has_max = true;
    }
}

static inline void tb371fc_tsens_sample_all(
    tb371fc_thermal_snapshot_t *out,
    tb371fc_tsens_read32_fn read_fn,
    void *tsens0_srot_ctx,
    void *tsens0_tm_ctx,
    void *tsens1_srot_ctx,
    void *tsens1_tm_ctx,
    tb371fc_tsens_delay_us_fn delay_fn,
    void *delay_ctx,
    uint32_t max_polls) {
    if (!out) {
        return;
    }
    tb371fc_thermal_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));

    if (read_fn && tsens0_tm_ctx &&
        tb371fc_tsens_controller_ready(read_fn, tsens0_srot_ctx, tsens0_tm_ctx, delay_fn, delay_ctx, max_polls)) {
        snap.tsens0_ready = true;
        for (uint32_t id = 0; id < TB371FC_TSENS0_SENSORS; ++id) {
            int32_t val = 0;
            if (tb371fc_tsens_read_sensor(read_fn, tsens0_tm_ctx, id, TB371FC_TSENS0_SENSORS,
                                          delay_fn, delay_ctx, max_polls, &val)) {
                snap.tsens0_valid_mask |= (1u << id);
                snap.tsens0_milli_c[id] = val;
                if (id == TB371FC_TSENS0_AOSS0) {
                    tb371fc_thermal_update_max(&snap.has_soc_max, &snap.soc_max_milli_c, val);
                } else if (id >= TB371FC_TSENS0_CPU0 && id <= TB371FC_TSENS0_CPU3) {
                    tb371fc_thermal_update_max(&snap.has_cpu_little, &snap.cpu_little_max_milli_c, val);
                    tb371fc_thermal_update_max(&snap.has_cpu_max, &snap.cpu_max_milli_c, val);
                } else if (id >= TB371FC_TSENS0_CPU4_TOP && id <= TB371FC_TSENS0_CPU7_BOT) {
                    tb371fc_thermal_update_max(&snap.has_cpu_big, &snap.cpu_big_max_milli_c, val);
                    tb371fc_thermal_update_max(&snap.has_cpu_max, &snap.cpu_max_milli_c, val);
                } else if (id == TB371FC_TSENS0_CLUSTER0 || id == TB371FC_TSENS0_CLUSTER1) {
                    tb371fc_thermal_update_max(&snap.has_cpu_max, &snap.cpu_max_milli_c, val);
                } else if (id == TB371FC_TSENS0_GPU_TOP) {
                    tb371fc_thermal_update_max(&snap.has_gpu_max, &snap.gpu_max_milli_c, val);
                }
            }
        }
    }

    if (read_fn && tsens1_tm_ctx &&
        tb371fc_tsens_controller_ready(read_fn, tsens1_srot_ctx, tsens1_tm_ctx, delay_fn, delay_ctx, max_polls)) {
        snap.tsens1_ready = true;
        for (uint32_t id = 0; id < TB371FC_TSENS1_SENSORS; ++id) {
            int32_t val = 0;
            if (tb371fc_tsens_read_sensor(read_fn, tsens1_tm_ctx, id, TB371FC_TSENS1_SENSORS,
                                          delay_fn, delay_ctx, max_polls, &val)) {
                snap.tsens1_valid_mask |= (1u << id);
                snap.tsens1_milli_c[id] = val;
                if (id == TB371FC_TSENS1_AOSS1) {
                    tb371fc_thermal_update_max(&snap.has_soc_max, &snap.soc_max_milli_c, val);
                } else if (id == TB371FC_TSENS1_GPU_BOT) {
                    tb371fc_thermal_update_max(&snap.has_gpu_max, &snap.gpu_max_milli_c, val);
                }
            }
        }
    }

    *out = snap;
}

#ifdef __cplusplus
}
#endif

#endif /* TB371FC_THERMAL_H */
