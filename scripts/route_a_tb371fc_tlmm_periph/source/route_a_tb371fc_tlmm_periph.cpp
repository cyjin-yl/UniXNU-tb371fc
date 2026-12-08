/* SPDX-License-Identifier: MIT */
/*
 * Route A TB371FC Qualcomm SM8250 TLMM GPIO Engine + Board Sequencers +
 * Quad NXP TFA9894 + ON Semi NB7VPQ904M + DIO4480/FSA4480 implementation.
 */
#include "route_a_tb371fc_tlmm_periph.h"

#if defined(XNU_ROUTE_A_TB371FC_TLMM_PERIPH) && XNU_ROUTE_A_TB371FC_TLMM_PERIPH

namespace {

/* Exact SM8250 TLMM tile offsets (Linux v6.12.114 pinctrl-sm8250.c). */
constexpr uint32_t kTlmmOffsets[TB371FC_TLMM_GPIO_COUNT] = {
    0x500000, 0x501000, 0x502000, 0x503000, 0x904000, 0x905000,
    0x906000, 0x907000, 0x908000, 0x909000, 0x90a000, 0x90b000,
    0x90c000, 0x90d000, 0x90e000, 0x90f000, 0x910000, 0x911000,
    0x912000, 0x913000, 0x914000, 0x915000, 0x916000, 0x917000,
    0x518000, 0x519000, 0x51a000, 0x51b000, 0x91c000, 0x91d000,
    0x91e000, 0x91f000, 0x520000, 0x521000, 0x522000, 0x523000,
    0x524000, 0x525000, 0x526000, 0x527000, 0x528000, 0x529000,
    0x52a000, 0x52b000, 0x52c000, 0x52d000, 0x52e000, 0x52f000,
    0x530000, 0x531000, 0x532000, 0x533000, 0x534000, 0x535000,
    0x536000, 0x537000, 0x538000, 0x539000, 0x53a000, 0x53b000,
    0x53c000, 0x53d000, 0x53e000, 0x53f000, 0x540000, 0x541000,
    0x942000, 0x943000, 0x944000, 0x545000, 0x546000, 0x547000,
    0x548000, 0x549000, 0x54a000, 0x54b000, 0x54c000, 0x94d000,
    0x94e000, 0x94f000, 0x950000, 0x951000, 0x952000, 0x953000,
    0x954000, 0x555000, 0x556000, 0x557000, 0x558000, 0x559000,
    0x55a000, 0x55b000, 0x95c000, 0x95d000, 0x95e000, 0x95f000,
    0x960000, 0x961000, 0x962000, 0x963000, 0x964000, 0x965000,
    0x966000, 0x967000, 0x968000, 0x969000, 0x96a000, 0x96b000,
    0x96c000, 0x96d000, 0x96e000, 0x96f000, 0x970000, 0x971000,
    0x972000, 0x973000, 0x974000, 0x975000, 0x976000, 0x977000,
    0x978000, 0x979000, 0x97a000, 0x97b000, 0x97c000, 0x57d000,
    0x57e000, 0x57f000, 0x580000, 0x581000, 0x582000, 0x583000,
    0x584000, 0x185000, 0x186000, 0x187000, 0x188000, 0x189000,
    0x18a000, 0x18b000, 0x18c000, 0x18d000, 0x18e000, 0x18f000,
    0x190000, 0x191000, 0x192000, 0x193000, 0x194000, 0x195000,
    0x196000, 0x197000, 0x198000, 0x199000, 0x19a000, 0x19b000,
    0x19c000, 0x19d000, 0x19e000, 0x19f000, 0x1a0000, 0x1a1000,
    0x1a2000, 0x1a3000, 0x1a4000, 0x1a5000, 0x1a6000, 0x1a7000,
    0x1a8000, 0x1a9000, 0x1aa000, 0x1ab000, 0x1ac000, 0x1ad000,
    0x1ae000, 0x1af000, 0x1b0000, 0x1b1000, 0x1b2000, 0x1b3000,
};

/* TFA9894 registers & bitfields (TFA9894_N1A1_I2C_RegisterMap). */
constexpr uint8_t kTfaRegSysControl0 = 0x00u;
constexpr uint8_t kTfaRegSysControl1 = 0x01u;
constexpr uint8_t kTfaRegRevision = 0x03u;
constexpr uint8_t kTfaRegStatusFlags0 = 0x10u;
constexpr uint8_t kTfaRegStatusFlags2 = 0x12u;
constexpr uint8_t kTfaRegStatusFlags4 = 0x14u;
constexpr uint16_t kTfaCtl0I2cr = 0x0002u;
constexpr uint16_t kTfaCtl0Ampe = 0x0008u;
constexpr uint16_t kTfaCtl1Mansconf = 0x0004u;
constexpr uint16_t kTfaSt0ReadyMask = 0x0001u | 0x0002u | 0x0040u | 0x0800u | 0x1000u | 0x2000u;

/* NB7VPQ904M register bitfields (Linux 6.12 drivers/usb/typec/mux/nb7vpq904m.c). */
constexpr uint8_t kNb7ChipEn = 0x01u;
constexpr uint8_t kNb7ChnAEn = 0x10u;
constexpr uint8_t kNb7ChnBEn = 0x20u;
constexpr uint8_t kNb7ChnCEn = 0x40u;
constexpr uint8_t kNb7ChnDEn = 0x80u;
constexpr uint8_t kNb7OpDpCc2 = 0u << 1;
constexpr uint8_t kNb7OpDpCc1 = 1u << 1;
constexpr uint8_t kNb7OpDp4Lane = 2u << 1;
constexpr uint8_t kNb7OpUsb = 5u << 1;

/* Verified physical TB371FC Quad TFA9894 TDM slot -> I2C addr -> TLMM reset GPIO table. */
constexpr tb371fc_tfa9894_channel_desc_t kTfaSlotMap[TB371FC_TFA9894_COUNT] = {
    {0u, 0x34u, TB371FC_GPIO_TFA_PRI_L_RST},  /* Primary Left   (left-up,    GPIO115) */
    {1u, 0x37u, TB371FC_GPIO_TFA_PRI_R_RST},  /* Primary Right  (right-up,   GPIO116) */
    {2u, 0x36u, TB371FC_GPIO_TFA_SEC_L_RST},  /* Secondary Left (left-down,  GPIO118) */
    {3u, 0x35u, TB371FC_GPIO_TFA_SEC_R_RST},  /* Secondary Right(right-down, GPIO117) */
};

struct Ps5169Tuple {
    uint8_t reg;
    uint8_t val;
    uint8_t delay_ms;
};

/* Exact 28-tuple stock ps5169_default_seq (4.19.157-perf+ boot_a @ 0x0228dfd0). */
constexpr Ps5169Tuple kPs5169DefaultSeq[TB371FC_PS5169_DEFAULT_SEQ_LEN] = {
    {0x9du, 0x80u, 0u},  /* Assert I2C soft reset */
    {0x00u, 0x00u, 10u}, /* msleep(10) */
    {0x9du, 0x00u, 0u},  /* Release I2C soft reset */
    {0x40u, 0x80u, 0u},  /* CONFIG_REG base safe state */
    {0x04u, 0x44u, 0u},  /* Base idle configuration */
    {0xa0u, 0x02u, 0u},  /* AUX_MONITORING disabled */
    {0x51u, 0x87u, 0u},  /* TB371FC board EQ/gain table (22 writes) */
    {0x50u, 0x20u, 0u},
    {0x54u, 0x11u, 0u},
    {0x5du, 0x66u, 0u},
    {0x52u, 0x50u, 0u},
    {0x55u, 0x00u, 0u},
    {0x56u, 0x00u, 0u},
    {0x57u, 0x00u, 0u},
    {0x58u, 0x00u, 0u},
    {0x59u, 0x00u, 0u},
    {0x5au, 0x00u, 0u},
    {0x5bu, 0x00u, 0u},
    {0x5eu, 0x06u, 0u},
    {0x5fu, 0x00u, 0u},
    {0x60u, 0x00u, 0u},
    {0x61u, 0x03u, 0u},
    {0x65u, 0x40u, 0u},
    {0x66u, 0x00u, 0u},
    {0x67u, 0x03u, 0u},
    {0x75u, 0x0cu, 0u},
    {0x77u, 0x00u, 0u},
    {0x78u, 0x7cu, 0u},
};

constexpr Ps5169Tuple kPs5169UsbSeq[] = {
    {0x40u, 0xc0u, 0u}, {0x8du, 0x01u, 0u}, {0x90u, 0x01u, 0u},
};
constexpr Ps5169Tuple kPs5169UsbFlipSeq[] = {
    {0x40u, 0xd0u, 0u}, {0x8du, 0x01u, 0u}, {0x90u, 0x01u, 0u},
};
constexpr Ps5169Tuple kPs5169UsbRemoveSeq[] = {
    {0x40u, 0x80u, 0u}, {0x8du, 0x00u, 0u}, {0x90u, 0x00u, 0u},
};
constexpr Ps5169Tuple kPs5169DpSeq[] = {
    {0x40u, 0xa0u, 0u}, {0xa0u, 0x00u, 0u}, {0xa1u, 0x04u, 0u},
};
constexpr Ps5169Tuple kPs5169DpFlipSeq[] = {
    {0x40u, 0xb0u, 0u}, {0xa0u, 0x00u, 0u}, {0xa1u, 0x04u, 0u},
};
constexpr Ps5169Tuple kPs5169DpRemoveSeq[] = {
    {0x40u, 0x80u, 0u}, {0xa0u, 0x02u, 0u}, {0xa1u, 0x00u, 0u},
};
constexpr Ps5169Tuple kPs5169UsbDpSeq[] = {
    {0x40u, 0xe0u, 0u}, {0x8du, 0x01u, 0u}, {0x90u, 0x01u, 0u}, {0xa0u, 0x00u, 0u}, {0xa1u, 0x04u, 0u},
};
constexpr Ps5169Tuple kPs5169UsbDpFlipSeq[] = {
    {0x40u, 0xf0u, 0u}, {0x8du, 0x01u, 0u}, {0x90u, 0x01u, 0u}, {0xa0u, 0x00u, 0u}, {0xa1u, 0x04u, 0u},
};
constexpr Ps5169Tuple kPs5169UsbDpRemoveSeq[] = {
    {0x40u, 0x80u, 0u}, {0xa0u, 0x02u, 0u}, {0x8du, 0x00u, 0u}, {0x90u, 0x00u, 0u}, {0xa1u, 0x00u, 0u},
};

inline void bus_delay(const tb371fc_geni_i2c_t *bus, uint32_t us) {
    if (bus != nullptr && bus->ops.delay_us != nullptr) {
        bus->ops.delay_us(bus->ops.ctx, us);
    }
}

/* DIO4480 / FSA4480 register offsets. */
constexpr uint8_t kDioRegDeviceId = 0x00u;
constexpr uint8_t kDioRegSwitchEnable = 0x04u;
constexpr uint8_t kDioRegSwitchSelect = 0x05u;
constexpr uint8_t kDioRegSwitchStatus0 = 0x06u;
constexpr uint8_t kDioRegSwitchStatus1 = 0x07u;

inline void tlmm_delay(const tb371fc_tlmm_t *tlmm, uint32_t us) {
    if (tlmm->ops.delay_us != nullptr) {
        tlmm->ops.delay_us(tlmm->ops.ctx, us);
    }
}

tb371fc_i2c_status_t i2c_write_u8(tb371fc_geni_i2c_t *bus, uint8_t addr7, uint8_t reg, uint8_t val) {
    uint8_t tx[2] = {reg, val};
    return tb371fc_geni_i2c_write(bus, addr7, tx, sizeof(tx), 0);
}

tb371fc_i2c_status_t i2c_read_u8(tb371fc_geni_i2c_t *bus, uint8_t addr7, uint8_t reg, uint8_t *out) {
    return tb371fc_geni_i2c_write_read(bus, addr7, &reg, 1u, out, 1u);
}

tb371fc_i2c_status_t nb7_update_bits(
    tb371fc_geni_i2c_t *bus,
    uint8_t reg,
    uint8_t mask,
    uint8_t val) {
    uint8_t cur = 0u;
    tb371fc_i2c_status_t st = i2c_read_u8(bus, TB371FC_NB7VPQ904M_I2C_ADDR, reg, &cur);
    if (st != TB371FC_I2C_OK) {
        return st;
    }
    uint8_t next = static_cast<uint8_t>((cur & ~mask) | (val & mask));
    return i2c_write_u8(bus, TB371FC_NB7VPQ904M_I2C_ADDR, reg, next);
}

tb371fc_i2c_status_t nb7_set_channel(tb371fc_geni_i2c_t *bus, uint8_t ch, bool dp) {
    const bool is_ad = (ch == 0u || ch == 3u);
    const uint8_t eq = dp ? (is_ad ? 0x6u : 0x4u) : 0x4u;
    const uint8_t out_comp = 0x3u;
    const uint8_t flat_gain = dp ? (is_ad ? 0x2u : 0x1u) : (is_ad ? 0x3u : 0x1u);
    const uint8_t loss_match = dp ? 0x3u : (is_ad ? 0x1u : 0x3u);

    tb371fc_i2c_status_t st;
    if ((st = nb7_update_bits(bus, static_cast<uint8_t>(0x01u + ch * 2u), 0x0eu, static_cast<uint8_t>(eq << 1))) != TB371FC_I2C_OK) return st;
    if ((st = nb7_update_bits(bus, static_cast<uint8_t>(0x02u + ch * 2u), 0x06u, static_cast<uint8_t>(out_comp << 1))) != TB371FC_I2C_OK) return st;
    if ((st = nb7_update_bits(bus, static_cast<uint8_t>(0x18u + ch * 2u), 0x03u, flat_gain)) != TB371FC_I2C_OK) return st;
    if ((st = nb7_update_bits(bus, static_cast<uint8_t>(0x19u + ch * 2u), 0x03u, loss_match)) != TB371FC_I2C_OK) return st;
    return TB371FC_I2C_OK;
}

}  // namespace

extern "C" {

uint32_t tb371fc_tlmm_gpio_offset(uint32_t gpio) {
    if (gpio >= TB371FC_TLMM_GPIO_COUNT) {
        return UINT32_MAX;
    }
    return kTlmmOffsets[gpio];
}

tb371fc_i2c_status_t tb371fc_tlmm_init(
    tb371fc_tlmm_t *tlmm,
    const tb371fc_mmio_ops_t *ops) {
    if (tlmm == nullptr || ops == nullptr ||
        ops->read32 == nullptr || ops->write32 == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    tlmm->ops = *ops;
    tlmm->initialized = 1;
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_tlmm_set_output(
    tb371fc_tlmm_t *tlmm,
    uint32_t gpio,
    int level) {
    if (tlmm == nullptr || !tlmm->initialized) {
        return TB371FC_I2C_ERR_INVALID;
    }
    uint32_t base = tb371fc_tlmm_gpio_offset(gpio);
    if (base == UINT32_MAX) {
        return TB371FC_I2C_ERR_RANGE;
    }
    /* Write output latch before enabling OE so pin drives clean initial state. */
    uint32_t io = tlmm->ops.read32(tlmm->ops.ctx, base + TB371FC_TLMM_GPIO_IN_OUT_OFF);
    if (level) {
        io |= TB371FC_TLMM_IO_OUT;
    } else {
        io &= ~TB371FC_TLMM_IO_OUT;
    }
    tlmm->ops.write32(tlmm->ops.ctx, base + TB371FC_TLMM_GPIO_IN_OUT_OFF, io);

    uint32_t cfg = tlmm->ops.read32(tlmm->ops.ctx, base + TB371FC_TLMM_GPIO_CFG_OFF);
    cfg &= ~(0xfu << 2);  /* func = 0 (GPIO) */
    cfg |= TB371FC_TLMM_CFG_OE;
    tlmm->ops.write32(tlmm->ops.ctx, base + TB371FC_TLMM_GPIO_CFG_OFF, cfg);
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_tlmm_set_input(
    tb371fc_tlmm_t *tlmm,
    uint32_t gpio,
    uint32_t pull_code) {
    if (tlmm == nullptr || !tlmm->initialized || pull_code > 3u) {
        return TB371FC_I2C_ERR_INVALID;
    }
    uint32_t base = tb371fc_tlmm_gpio_offset(gpio);
    if (base == UINT32_MAX) {
        return TB371FC_I2C_ERR_RANGE;
    }
    uint32_t cfg = tlmm->ops.read32(tlmm->ops.ctx, base + TB371FC_TLMM_GPIO_CFG_OFF);
    cfg &= ~(TB371FC_TLMM_CFG_OE | (0xfu << 2) | 0x3u);
    cfg |= (pull_code & 0x3u);
    tlmm->ops.write32(tlmm->ops.ctx, base + TB371FC_TLMM_GPIO_CFG_OFF, cfg);
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_tlmm_get_input(
    tb371fc_tlmm_t *tlmm,
    uint32_t gpio,
    int *out_level) {
    if (tlmm == nullptr || !tlmm->initialized || out_level == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    uint32_t base = tb371fc_tlmm_gpio_offset(gpio);
    if (base == UINT32_MAX) {
        return TB371FC_I2C_ERR_RANGE;
    }
    uint32_t io = tlmm->ops.read32(tlmm->ops.ctx, base + TB371FC_TLMM_GPIO_IN_OUT_OFF);
    *out_level = (io & TB371FC_TLMM_IO_IN) ? 1 : 0;
    return TB371FC_I2C_OK;
}

/* --- TB371FC Board TLMM Sequencers --- */

tb371fc_i2c_status_t tb371fc_board_enable_ktz8866_hwen(tb371fc_tlmm_t *tlmm, int enable) {
    tb371fc_i2c_status_t st = tb371fc_tlmm_set_output(tlmm, TB371FC_GPIO_KTZ8866_HWEN, enable ? 1 : 0);
    if (st == TB371FC_I2C_OK && enable) {
        tlmm_delay(tlmm, 200u);  /* KTZ8866 datasheet >= 150 us startup interval */
    }
    return st;
}

tb371fc_i2c_status_t tb371fc_board_power_sequence_kbd_cover(tb371fc_tlmm_t *tlmm) {
    tb371fc_i2c_status_t st;
    /* Assert active-low reset (GPIO114 = 0), assert wake (GPIO108 = 1), configure IRQ input (GPIO110). */
    if ((st = tb371fc_tlmm_set_input(tlmm, TB371FC_GPIO_KBD_IRQ_N, 3u)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_tlmm_set_output(tlmm, TB371FC_GPIO_KBD_RESET_N, 0)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_tlmm_set_output(tlmm, TB371FC_GPIO_KBD_WAKE, 1)) != TB371FC_I2C_OK) return st;
    tlmm_delay(tlmm, 10000u);
    /* Deassert active-low reset (GPIO114 = 1) and honor DTS post-reset-deassert-delay-ms = 120 ms. */
    if ((st = tb371fc_tlmm_set_output(tlmm, TB371FC_GPIO_KBD_RESET_N, 1)) != TB371FC_I2C_OK) return st;
    tlmm_delay(tlmm, 120000u);
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_board_reset_quad_tfa9894(tb371fc_tlmm_t *tlmm) {
    static const uint32_t kRstPins[TB371FC_TFA9894_COUNT] = {
        TB371FC_GPIO_TFA_PRI_L_RST,
        TB371FC_GPIO_TFA_PRI_R_RST,
        TB371FC_GPIO_TFA_SEC_L_RST,
        TB371FC_GPIO_TFA_SEC_R_RST,
    };
    /* TFA9894 resets are GPIO_ACTIVE_HIGH: pulse 1 -> wait -> deassert 0. */
    for (uint32_t i = 0; i < TB371FC_TFA9894_COUNT; ++i) {
        tb371fc_i2c_status_t st = tb371fc_tlmm_set_output(tlmm, kRstPins[i], 1);
        if (st != TB371FC_I2C_OK) return st;
    }
    tlmm_delay(tlmm, 2000u);
    for (uint32_t i = 0; i < TB371FC_TFA9894_COUNT; ++i) {
        tb371fc_i2c_status_t st = tb371fc_tlmm_set_output(tlmm, kRstPins[i], 0);
        if (st != TB371FC_I2C_OK) return st;
    }
    tlmm_delay(tlmm, 2000u);
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_board_reset_panel_and_read_id(tb371fc_tlmm_t *tlmm, int *out_panel_id) {
    if (out_panel_id == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    tb371fc_i2c_status_t st;
    if ((st = tb371fc_tlmm_set_input(tlmm, TB371FC_GPIO_PANEL_ID, 0u)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_tlmm_set_output(tlmm, TB371FC_GPIO_PANEL_RESET_N, 0)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_tlmm_set_output(tlmm, TB371FC_GPIO_TOUCH_RESET_N, 0)) != TB371FC_I2C_OK) return st;
    tlmm_delay(tlmm, 10000u);
    if ((st = tb371fc_tlmm_set_output(tlmm, TB371FC_GPIO_PANEL_RESET_N, 1)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_tlmm_set_output(tlmm, TB371FC_GPIO_TOUCH_RESET_N, 1)) != TB371FC_I2C_OK) return st;
    tlmm_delay(tlmm, 15000u);
    return tb371fc_tlmm_get_input(tlmm, TB371FC_GPIO_PANEL_ID, out_panel_id);
}

tb371fc_i2c_status_t tb371fc_board_read_speaker_id(
    tb371fc_tlmm_t *tlmm,
    tb371fc_speaker_vendor_t *out_vendor) {
    if (out_vendor == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    tb371fc_i2c_status_t st = tb371fc_tlmm_set_input(tlmm, TB371FC_GPIO_SPEAKER_ID, 0u);
    if (st != TB371FC_I2C_OK) {
        return st;
    }
    int level = 0;
    st = tb371fc_tlmm_get_input(tlmm, TB371FC_GPIO_SPEAKER_ID, &level);
    if (st != TB371FC_I2C_OK) {
        return st;
    }
    *out_vendor = level ? TB371FC_SPEAKER_VENDOR_QS : TB371FC_SPEAKER_VENDOR_YC;
    return TB371FC_I2C_OK;
}

const tb371fc_tfa9894_channel_desc_t *tb371fc_tfa9894_slot_desc(uint8_t tdm_slot) {
    if (tdm_slot >= TB371FC_TFA9894_COUNT) {
        return nullptr;
    }
    return &kTfaSlotMap[tdm_slot];
}

/* --- Quad NXP TFA9894 N1A1 Smart Amps (SE15, 0x34..0x37) --- */

tb371fc_i2c_status_t tb371fc_tfa9894_read_reg(
    tb371fc_geni_i2c_t *bus,
    uint8_t addr7,
    uint8_t reg,
    uint16_t *out_val) {
    if (out_val == nullptr || addr7 < TB371FC_TFA9894_BASE_ADDR ||
        addr7 >= TB371FC_TFA9894_BASE_ADDR + TB371FC_TFA9894_COUNT) {
        return TB371FC_I2C_ERR_INVALID;
    }
    uint8_t rx[2] = {0u, 0u};
    tb371fc_i2c_status_t st = tb371fc_geni_i2c_write_read(bus, addr7, &reg, 1u, rx, 2u);
    if (st != TB371FC_I2C_OK) {
        return st;
    }
    /* TFA9894 registers are big-endian 16-bit on the wire. */
    *out_val = (static_cast<uint16_t>(rx[0]) << 8) | static_cast<uint16_t>(rx[1]);
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_tfa9894_write_reg(
    tb371fc_geni_i2c_t *bus,
    uint8_t addr7,
    uint8_t reg,
    uint16_t val) {
    if (addr7 < TB371FC_TFA9894_BASE_ADDR ||
        addr7 >= TB371FC_TFA9894_BASE_ADDR + TB371FC_TFA9894_COUNT) {
        return TB371FC_I2C_ERR_INVALID;
    }
    uint8_t tx[3] = {
        reg,
        static_cast<uint8_t>((val >> 8) & 0xffu),
        static_cast<uint8_t>(val & 0xffu),
    };
    return tb371fc_geni_i2c_write(bus, addr7, tx, sizeof(tx), 0);
}

tb371fc_i2c_status_t tb371fc_tfa9894_bringup_channel(
    tb371fc_geni_i2c_t *bus,
    uint8_t addr7,
    tb371fc_tfa9894_status_t *out_status) {
    if (out_status == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    tb371fc_tfa9894_status_t s = {};
    tb371fc_i2c_status_t st;

    if ((st = tb371fc_tfa9894_read_reg(bus, addr7, kTfaRegRevision, &s.revision)) != TB371FC_I2C_OK) return st;
    if (s.revision != TB371FC_TFA9894_REVISION_ID) {
        return TB371FC_I2C_ERR_PROTOCOL;
    }
    /* Soft reset via I2CR (auto-clears), then configure MANSCONF=1, then clear PWDN + set AMPE=1. */
    if ((st = tb371fc_tfa9894_write_reg(bus, addr7, kTfaRegSysControl0, kTfaCtl0I2cr)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_tfa9894_write_reg(bus, addr7, kTfaRegSysControl1, kTfaCtl1Mansconf)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_tfa9894_write_reg(bus, addr7, kTfaRegSysControl0, kTfaCtl0Ampe)) != TB371FC_I2C_OK) return st;

    if ((st = tb371fc_tfa9894_read_reg(bus, addr7, kTfaRegStatusFlags0, &s.flags0)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_tfa9894_read_reg(bus, addr7, kTfaRegStatusFlags2, &s.flags2)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_tfa9894_read_reg(bus, addr7, kTfaRegStatusFlags4, &s.flags4)) != TB371FC_I2C_OK) return st;

    s.manstate = static_cast<uint8_t>((s.flags4 >> 3) & 0x0fu);
    if ((s.flags0 & kTfaSt0ReadyMask) != kTfaSt0ReadyMask || s.manstate != 9u) {
        return TB371FC_I2C_ERR_PROTOCOL;
    }
    *out_status = s;
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_tfa9894_bringup_quad(
    tb371fc_tlmm_t *tlmm,
    tb371fc_geni_i2c_t *bus,
    tb371fc_tfa9894_status_t out_status[TB371FC_TFA9894_COUNT]) {
    if (out_status == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    tb371fc_i2c_status_t st = tb371fc_board_reset_quad_tfa9894(tlmm);
    if (st != TB371FC_I2C_OK) {
        return st;
    }
    for (uint8_t i = 0; i < TB371FC_TFA9894_COUNT; ++i) {
        st = tb371fc_tfa9894_bringup_channel(
            bus, static_cast<uint8_t>(TB371FC_TFA9894_BASE_ADDR + i), &out_status[i]);
        if (st != TB371FC_I2C_OK) {
            return st;
        }
    }
    return TB371FC_I2C_OK;
}

/* --- Parade PS5169 Bound Type-C / DP Alt-Mode Redriver (SE9, 0x28) --- */

static tb371fc_i2c_status_t ps5169_run_seq(
    tb371fc_geni_i2c_t *bus,
    const Ps5169Tuple *seq,
    size_t count) {
    for (size_t i = 0u; i < count; ++i) {
        if (seq[i].delay_ms != 0u) {
            bus_delay(bus, static_cast<uint32_t>(seq[i].delay_ms) * 1000u);
        } else {
            tb371fc_i2c_status_t st = i2c_write_u8(bus, TB371FC_PS5169_I2C_ADDR, seq[i].reg, seq[i].val);
            if (st != TB371FC_I2C_OK) {
                return st;
            }
        }
    }
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_ps5169_probe(
    tb371fc_geni_i2c_t *bus,
    uint16_t *out_chip_id,
    uint16_t *out_chip_rev) {
    if (bus == nullptr || out_chip_id == nullptr || out_chip_rev == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    uint8_t reg_id = TB371FC_PS5169_REG_CHIP_ID;
    uint8_t rx_id[2] = {0u, 0u};
    tb371fc_i2c_status_t st = tb371fc_geni_i2c_write_read(
        bus, TB371FC_PS5169_I2C_ADDR, &reg_id, 1u, rx_id, 2u);
    if (st != TB371FC_I2C_OK) {
        return st;
    }
    uint16_t chip_id = static_cast<uint16_t>(rx_id[0]) | (static_cast<uint16_t>(rx_id[1]) << 8);
    if (chip_id != TB371FC_PS5169_CHIP_ID_VAL) {
        return TB371FC_I2C_ERR_PROTOCOL;
    }
    uint8_t reg_rev = TB371FC_PS5169_REG_CHIP_REV;
    uint8_t rx_rev[2] = {0u, 0u};
    st = tb371fc_geni_i2c_write_read(
        bus, TB371FC_PS5169_I2C_ADDR, &reg_rev, 1u, rx_rev, 2u);
    if (st != TB371FC_I2C_OK) {
        return st;
    }
    *out_chip_id = chip_id;
    *out_chip_rev = static_cast<uint16_t>(rx_rev[0]) | (static_cast<uint16_t>(rx_rev[1]) << 8);
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_ps5169_soft_reset(tb371fc_geni_i2c_t *bus) {
    if (bus == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    return ps5169_run_seq(bus, kPs5169DefaultSeq, 3u);
}

tb371fc_i2c_status_t tb371fc_ps5169_init_default(tb371fc_geni_i2c_t *bus) {
    if (bus == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    uint16_t chip_id = 0u, chip_rev = 0u;
    tb371fc_i2c_status_t st = tb371fc_ps5169_probe(bus, &chip_id, &chip_rev);
    if (st != TB371FC_I2C_OK) {
        return st;
    }
    return ps5169_run_seq(bus, kPs5169DefaultSeq, TB371FC_PS5169_DEFAULT_SEQ_LEN);
}

tb371fc_i2c_status_t tb371fc_ps5169_set_mode(
    tb371fc_geni_i2c_t *bus,
    tb371fc_ps5169_mode_t mode) {
    if (bus == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    switch (mode) {
        case TB371FC_PS5169_MODE_USB:
            return ps5169_run_seq(bus, kPs5169UsbSeq, sizeof(kPs5169UsbSeq) / sizeof(kPs5169UsbSeq[0]));
        case TB371FC_PS5169_MODE_USB_FLIP:
            return ps5169_run_seq(bus, kPs5169UsbFlipSeq, sizeof(kPs5169UsbFlipSeq) / sizeof(kPs5169UsbFlipSeq[0]));
        case TB371FC_PS5169_MODE_USB_REMOVE:
            return ps5169_run_seq(bus, kPs5169UsbRemoveSeq, sizeof(kPs5169UsbRemoveSeq) / sizeof(kPs5169UsbRemoveSeq[0]));
        case TB371FC_PS5169_MODE_DP:
            return ps5169_run_seq(bus, kPs5169DpSeq, sizeof(kPs5169DpSeq) / sizeof(kPs5169DpSeq[0]));
        case TB371FC_PS5169_MODE_DP_FLIP:
            return ps5169_run_seq(bus, kPs5169DpFlipSeq, sizeof(kPs5169DpFlipSeq) / sizeof(kPs5169DpFlipSeq[0]));
        case TB371FC_PS5169_MODE_DP_REMOVE:
            return ps5169_run_seq(bus, kPs5169DpRemoveSeq, sizeof(kPs5169DpRemoveSeq) / sizeof(kPs5169DpRemoveSeq[0]));
        case TB371FC_PS5169_MODE_USB_AND_DP:
            return ps5169_run_seq(bus, kPs5169UsbDpSeq, sizeof(kPs5169UsbDpSeq) / sizeof(kPs5169UsbDpSeq[0]));
        case TB371FC_PS5169_MODE_USB_AND_DP_FLIP:
            return ps5169_run_seq(bus, kPs5169UsbDpFlipSeq, sizeof(kPs5169UsbDpFlipSeq) / sizeof(kPs5169UsbDpFlipSeq[0]));
        case TB371FC_PS5169_MODE_USB_AND_DP_REMOVE:
            return ps5169_run_seq(bus, kPs5169UsbDpRemoveSeq, sizeof(kPs5169UsbDpRemoveSeq) / sizeof(kPs5169UsbDpRemoveSeq[0]));
        default:
            return TB371FC_I2C_ERR_INVALID;
    }
}

/* --- ON Semi NB7VPQ904M Type-C / DP Alt-Mode Redriver (SE15, 0x1c) --- */

tb371fc_i2c_status_t tb371fc_nb7vpq904m_read_version(
    tb371fc_geni_i2c_t *bus,
    uint8_t *out_version) {
    if (out_version == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    return i2c_read_u8(bus, TB371FC_NB7VPQ904M_I2C_ADDR, TB371FC_NB7_REG_CHIP_VERSION, out_version);
}

tb371fc_i2c_status_t tb371fc_nb7vpq904m_configure(
    tb371fc_geni_i2c_t *bus,
    tb371fc_nb7_mode_t mode) {
    /* Follows Linux 6.12 drivers/usb/typec/mux/nb7vpq904m.c with normal data-lanes <0 1 2 3>. */
    tb371fc_i2c_status_t st;
    uint8_t gen_val = 0u;
    uint8_t aux_val = 0x02u;
    bool ch_dp[4] = {false, false, false, false};
    bool ch_cfg[4] = {true, true, true, true};

    switch (mode) {
        case TB371FC_NB7_MODE_SAFE:
            gen_val = kNb7ChipEn | kNb7ChnAEn | kNb7ChnBEn | kNb7ChnCEn | kNb7ChnDEn | kNb7OpUsb;
            aux_val = 0x02u;
            break;
        case TB371FC_NB7_MODE_USB_CC1:
            gen_val = kNb7ChipEn | kNb7ChnCEn | kNb7ChnDEn | kNb7OpUsb;
            ch_cfg[0] = false; ch_cfg[1] = false;
            aux_val = 0x02u;
            break;
        case TB371FC_NB7_MODE_USB_CC2:
            gen_val = kNb7ChipEn | kNb7ChnAEn | kNb7ChnBEn | kNb7OpUsb;
            ch_cfg[2] = false; ch_cfg[3] = false;
            aux_val = 0x02u;
            break;
        case TB371FC_NB7_MODE_DP_4LANE_CC1:
            gen_val = kNb7ChipEn | kNb7ChnAEn | kNb7ChnBEn | kNb7ChnCEn | kNb7ChnDEn | kNb7OpDp4Lane;
            ch_dp[0] = ch_dp[1] = ch_dp[2] = ch_dp[3] = true;
            aux_val = 0x00u;
            break;
        case TB371FC_NB7_MODE_DP_4LANE_CC2:
            gen_val = kNb7ChipEn | kNb7ChnAEn | kNb7ChnBEn | kNb7ChnCEn | kNb7ChnDEn | kNb7OpDp4Lane;
            ch_dp[0] = ch_dp[1] = ch_dp[2] = ch_dp[3] = true;
            aux_val = 0x01u;
            break;
        case TB371FC_NB7_MODE_DP_2LANE_USB_CC1:
            gen_val = kNb7ChipEn | kNb7ChnAEn | kNb7ChnBEn | kNb7ChnCEn | kNb7ChnDEn | kNb7OpDpCc1;
            ch_dp[2] = ch_dp[3] = true;
            aux_val = 0x00u;
            break;
        case TB371FC_NB7_MODE_DP_2LANE_USB_CC2:
            gen_val = kNb7ChipEn | kNb7ChnAEn | kNb7ChnBEn | kNb7ChnCEn | kNb7ChnDEn | kNb7OpDpCc2;
            ch_dp[0] = ch_dp[1] = true;
            aux_val = 0x01u;
            break;
        default:
            return TB371FC_I2C_ERR_INVALID;
    }

    if ((st = i2c_write_u8(bus, TB371FC_NB7VPQ904M_I2C_ADDR, TB371FC_NB7_REG_AUX_CC, aux_val)) != TB371FC_I2C_OK) return st;
    if ((st = i2c_write_u8(bus, TB371FC_NB7VPQ904M_I2C_ADDR, TB371FC_NB7_REG_GEN_DEV_SET, gen_val)) != TB371FC_I2C_OK) return st;
    for (uint8_t ch = 0u; ch < 4u; ++ch) {
        if (ch_cfg[ch]) {
            if ((st = nb7_set_channel(bus, ch, ch_dp[ch])) != TB371FC_I2C_OK) return st;
        }
    }
    uint8_t rb = 0u;
    if ((st = i2c_read_u8(bus, TB371FC_NB7VPQ904M_I2C_ADDR, TB371FC_NB7_REG_GEN_DEV_SET, &rb)) != TB371FC_I2C_OK) return st;
    if (rb != gen_val) {
        return TB371FC_I2C_ERR_PROTOCOL;
    }
    return TB371FC_I2C_OK;
}

/* --- DIO4480 / FSA4480 Type-C SBU Switch (SE19, 0x42) --- */

tb371fc_i2c_status_t tb371fc_dio4480_probe(
    tb371fc_geni_i2c_t *bus,
    uint8_t *out_device_id) {
    if (out_device_id == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    uint8_t id = 0u;
    tb371fc_i2c_status_t st = i2c_read_u8(bus, TB371FC_FSA4480_I2C_ADDR, kDioRegDeviceId, &id);
    if (st != TB371FC_I2C_OK) {
        return st;
    }
    if (id != TB371FC_DIO4480_DEVICE_ID && id != TB371FC_FSA4480_DEVICE_ID) {
        return TB371FC_I2C_ERR_PROTOCOL;
    }
    *out_device_id = id;
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_dio4480_set_mode(
    tb371fc_geni_i2c_t *bus,
    tb371fc_sbu_mode_t mode) {
    uint8_t enable_val = 0x98u;
    uint8_t select_val = 0x18u;
    switch (mode) {
        case TB371FC_SBU_MODE_USB_DEFAULT:
            enable_val = 0x98u;  /* Device EN + DN_L + DP_R */
            select_val = 0x18u;  /* USB2 DN/DP */
            break;
        case TB371FC_SBU_MODE_DP_NORMAL:
            enable_val = 0xf8u;  /* EN + SBU1/2 + USB2 */
            select_val = 0x18u;  /* SBU normal orientation */
            break;
        case TB371FC_SBU_MODE_DP_FLIPPED:
            enable_val = 0xf8u;
            select_val = 0x78u;  /* SBU flipped orientation */
            break;
        case TB371FC_SBU_MODE_ANALOG_AUDIO:
            enable_val = 0x9fu;  /* EN + audio L/R + sense */
            select_val = 0x00u;  /* Route L/R audio */
            break;
        default:
            return TB371FC_I2C_ERR_INVALID;
    }
    tb371fc_i2c_status_t st;
    if ((st = i2c_write_u8(bus, TB371FC_FSA4480_I2C_ADDR, kDioRegSwitchSelect, select_val)) != TB371FC_I2C_OK) return st;
    if ((st = i2c_write_u8(bus, TB371FC_FSA4480_I2C_ADDR, kDioRegSwitchEnable, enable_val)) != TB371FC_I2C_OK) return st;
    uint8_t st0 = 0u, st1 = 0u;
    if ((st = i2c_read_u8(bus, TB371FC_FSA4480_I2C_ADDR, kDioRegSwitchStatus0, &st0)) != TB371FC_I2C_OK) return st;
    if ((st = i2c_read_u8(bus, TB371FC_FSA4480_I2C_ADDR, kDioRegSwitchStatus1, &st1)) != TB371FC_I2C_OK) return st;
    if (st0 == 0u && (enable_val & 0x18u) != 0u) {
        return TB371FC_I2C_ERR_PROTOCOL;
    }
    return TB371FC_I2C_OK;
}

}  // extern "C"

#endif /* XNU_ROUTE_A_TB371FC_TLMM_PERIPH */
