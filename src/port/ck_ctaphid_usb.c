/*
 * ck_ctaphid_usb.c — KeyNex USB device + CTAPHID transport for canokey-core.
 *
 * USBD boilerplate (device/descriptor/config/VBUS handling) is carried over
 * from the v1 transport_usb.c. The data path changes:
 *   - OUT reports are queued to a k_msgq; canokey-core's CTAPHID_Loop()
 *     drains it via USBD_CTAPHID_ServiceReceive() → CTAPHID_OutEvent().
 *   - IN reports go through ck_ctaphid_send_report(), the callback handed to
 *     CTAPHID_Init(); completion is tracked with the input_report_done() HID
 *     op backing USBD_CTAPHID_IsIdle()/WaitIdle().
 *
 * FIDO HID descriptor: Usage Page 0xF1D0, 64-byte IN + 64-byte OUT, no
 * report ID (identical to v1).
 */
#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/drivers/usb/udc_buf.h>
#include <zephyr/usb/usbd.h>
#include <zephyr/usb/class/usbd_hid.h>
#include <zephyr/logging/log.h>
#include <string.h>

#include "usbd_def.h"
#include "ck_port.h"
#include "led.h"
#include "watchdog.h"

LOG_MODULE_REGISTER(ck_ctaphid, LOG_LEVEL_INF);

/* canokey-core CTAPHID entry points (interfaces/USB/class/ctaphid) */
uint8_t CTAPHID_OutEvent(uint8_t *data);

#define HID_PKT_SIZE 64U

/* ── USBD device, descriptors and configuration ─────────────────────────── */

USBD_DEVICE_DEFINE(keynex_usbd,
                   DEVICE_DT_GET(DT_NODELABEL(zephyr_udc0)),
                   0x1209U, 0x5070U);

USBD_DESC_LANG_DEFINE(keynex_lang);
USBD_DESC_MANUFACTURER_DEFINE(keynex_mfr, "KeyNex");
USBD_DESC_PRODUCT_DEFINE(keynex_product, "KeyNex Security Key");
USBD_DESC_SERIAL_NUMBER_DEFINE(keynex_sn);

USBD_DESC_CONFIG_DEFINE(keynex_fs_cfg_desc, "KeyNex FIDO2+CCID");
USBD_CONFIGURATION_DEFINE(keynex_fs_config,
                           0x80, /* bus-powered */
                           100,  /* bMaxPower: 200 mA */
                           &keynex_fs_cfg_desc);

/* ── State ──────────────────────────────────────────────────────────────── */

/* Dummy ST-style device handle; canokey protocol code passes it around but
 * only ever dereferences dev_state in code paths we replaced. */
USBD_HandleTypeDef usb_device = { .dev_state = 0 };

static const struct device *g_hid_dev;
static volatile bool        g_usb_ready;
static volatile bool        g_in_busy;
static int                  g_init_ok;

K_MSGQ_DEFINE(g_ctap_rxq, HID_PKT_SIZE, 8, 4);

/* Aligned send buffer required by UDC DMA */
UDC_STATIC_BUF_DEFINE(g_tx_buf, HID_PKT_SIZE);

/* FIDO Alliance HID report descriptor (identical to v1) */
static const uint8_t g_fido_hid_desc[] = {
    0x06, 0xD0, 0xF1,   /* Usage Page: FIDO Alliance 0xF1D0 */
    0x09, 0x01,         /* Usage: U2FHID */
    0xA1, 0x01,         /* Collection: Application */
    0x09, 0x20,         /*   Usage: Input Report Data */
    0x15, 0x00,         /*   Logical Min: 0 */
    0x26, 0xFF, 0x00,   /*   Logical Max: 255 */
    0x75, 0x08,         /*   Report Size: 8 bits */
    0x95, 0x40,         /*   Report Count: 64 */
    0x81, 0x02,         /*   Input: Data, Variable, Absolute */
    0x09, 0x21,         /*   Usage: Output Report Data */
    0x15, 0x00,         /*   Logical Min: 0 */
    0x26, 0xFF, 0x00,   /*   Logical Max: 255 */
    0x75, 0x08,         /*   Report Size: 8 bits */
    0x95, 0x40,         /*   Report Count: 64 */
    0x91, 0x02,         /*   Output: Data, Variable, Absolute */
    0xC0,               /* End Collection */
};

/* ── HID device callbacks (USB thread — must not block) ─────────────────── */

static void fido_iface_ready(const struct device *dev, const bool ready)
{
    ARG_UNUSED(dev);
    g_usb_ready = ready;
    usb_device.dev_state = ready ? USBD_STATE_CONFIGURED : USBD_STATE_DEFAULT;
    LOG_INF("FIDO HID interface %s", ready ? "ready" : "not ready");
}

static void fido_output_report(const struct device *dev, const uint16_t len,
                               const uint8_t *const buf)
{
    ARG_UNUSED(dev);
    if (len != HID_PKT_SIZE) {
        LOG_WRN("HID OUT unexpected len %u", len);
        return;
    }
    /* TEMP RX trace: bit7 of byte4 → INIT frame (cmd), else CONT (seq) */
    if (buf[4] & 0x80U) {
        LOG_INF("RX INIT cid=%02x%02x%02x%02x cmd=%02x bcnt=%u",
                buf[0], buf[1], buf[2], buf[3], buf[4],
                ((unsigned)buf[5] << 8) | buf[6]);
    } else {
        LOG_INF("RX CONT cid=%02x%02x%02x%02x seq=%u",
                buf[0], buf[1], buf[2], buf[3], buf[4]);
    }
    if (k_msgq_put(&g_ctap_rxq, buf, K_NO_WAIT) != 0) {
        LOG_WRN("CTAPHID rx queue full — packet dropped");
    }
}

static void fido_input_report_done(const struct device *dev,
                                   const uint8_t *const report)
{
    ARG_UNUSED(dev);
    ARG_UNUSED(report);
    g_in_busy = false;
}

static int fido_get_report(const struct device *dev, const uint8_t type,
                           const uint8_t id, const uint16_t len,
                           uint8_t *const buf)
{
    ARG_UNUSED(dev);
    ARG_UNUSED(id);
    if (type == HID_REPORT_TYPE_INPUT && len >= HID_PKT_SIZE) {
        memset(buf, 0, HID_PKT_SIZE);
        return HID_PKT_SIZE;
    }
    return -ENOTSUP;
}

static int fido_set_report(const struct device *dev, const uint8_t type,
                           const uint8_t id, const uint16_t len,
                           const uint8_t *const buf)
{
    ARG_UNUSED(dev);
    ARG_UNUSED(id);
    if (type == HID_REPORT_TYPE_OUTPUT && len == HID_PKT_SIZE) {
        fido_output_report(dev, len, buf);
        return 0;
    }
    return -ENOTSUP;
}

static const struct hid_device_ops g_fido_hid_ops = {
    .iface_ready       = fido_iface_ready,
    .get_report        = fido_get_report,
    .set_report        = fido_set_report,
    .output_report     = fido_output_report,
    .input_report_done = fido_input_report_done,
};

/* ── USBD message callback (VBUS handling, identical policy to v1) ──────── */

static void usbd_msg_cb(struct usbd_context *const ctx,
                        const struct usbd_msg *const msg)
{
    LOG_DBG("USBD message: %s", usbd_msg_type_string(msg->type));

    if (msg->type == USBD_MSG_VBUS_READY) {
        int ret = usbd_enable(ctx);
        if (ret == 0 || ret == -EALREADY) {
            g_init_ok = 1;
        } else {
            LOG_ERR("Failed to enable USB on VBUS ready: %d", ret);
        }
    } else if (msg->type == USBD_MSG_VBUS_REMOVED) {
        if (usbd_disable(ctx) != 0) {
            LOG_ERR("Failed to disable USB");
        }
        g_usb_ready = false;
        usb_device.dev_state = USBD_STATE_DEFAULT;
        g_init_ok = 0;
    }
}

/* ── APPLICATION-level SYS_INIT (same VBUS-deferred enable as v1) ───────── */

static int ck_usb_init(void)
{
    int ret;

    g_hid_dev = DEVICE_DT_GET_ONE(zephyr_hid_device);
    if (!device_is_ready(g_hid_dev)) {
        LOG_ERR("HID device not ready");
        return -ENODEV;
    }

    ret = hid_device_register(g_hid_dev, g_fido_hid_desc,
                              sizeof(g_fido_hid_desc), &g_fido_hid_ops);
    if (ret != 0) {
        LOG_ERR("hid_device_register failed: %d", ret);
        return ret;
    }

    ret = usbd_add_descriptor(&keynex_usbd, &keynex_lang);
    ret |= usbd_add_descriptor(&keynex_usbd, &keynex_mfr);
    ret |= usbd_add_descriptor(&keynex_usbd, &keynex_product);
    ret |= usbd_add_descriptor(&keynex_usbd, &keynex_sn);
    if (ret != 0) {
        LOG_ERR("Failed to add USB descriptors: %d", ret);
        return ret;
    }

    ret = usbd_add_configuration(&keynex_usbd, USBD_SPEED_FS, &keynex_fs_config);
    if (ret != 0) {
        LOG_ERR("usbd_add_configuration failed: %d", ret);
        return ret;
    }

    ret = usbd_register_all_classes(&keynex_usbd, USBD_SPEED_FS, 1, NULL);
    if (ret != 0) {
        LOG_ERR("usbd_register_all_classes failed: %d", ret);
        return ret;
    }

    ret = usbd_msg_register_cb(&keynex_usbd, usbd_msg_cb);
    if (ret != 0) {
        LOG_ERR("usbd_msg_register_cb failed: %d", ret);
        return ret;
    }

    ret = usbd_init(&keynex_usbd);
    if (ret != 0) {
        LOG_ERR("usbd_init failed: %d", ret);
        return ret;
    }

    g_init_ok = 1;
    LOG_INF("USB device initialised — waiting for VBUS");
    return 0;
}

SYS_INIT(ck_usb_init, APPLICATION, CONFIG_APPLICATION_INIT_PRIORITY);

/* ── canokey-core CTAPHID shims (usbd_ctaphid.h contract) ───────────────── */

void USBD_CTAPHID_ServiceReceive(void)
{
    uint8_t pkt[HID_PKT_SIZE];

    while (k_msgq_get(&g_ctap_rxq, pkt, K_NO_WAIT) == 0) {
        (void)CTAPHID_OutEvent(pkt);
    }
}

uint8_t USBD_CTAPHID_IsIdle(void)
{
    return g_in_busy ? USBD_BUSY : USBD_OK;
}

uint8_t USBD_CTAPHID_WaitIdle(void)
{
    /* 2 s cap, mirrors upstream usbd_ctaphid.c behaviour */
    for (int i = 0; i < 2000; i++) {
        if (!g_in_busy) {
            return USBD_OK;
        }
        k_msleep(1);
    }
    return USBD_BUSY;
}

uint8_t ck_ctaphid_send_report(USBD_HandleTypeDef *pdev, uint8_t *report,
                               uint16_t len)
{
    ARG_UNUSED(pdev);

    /* canokey's wait_for_user_presence() busy-spins on CTAPHID_Loop without
     * ever returning to main()'s watchdog_feed(); it does send a keepalive
     * every 100 ms through here. Feed the watchdog on TX (still main-thread)
     * or any touch prompt longer than the 5 s timeout reboots the device. */
    watchdog_feed();

    if (len != HID_PKT_SIZE) {
        return USBD_FAIL;
    }
    if (!g_usb_ready || g_hid_dev == NULL) {
        return USBD_FAIL;
    }
    if (USBD_CTAPHID_WaitIdle() != USBD_OK) {
        return USBD_BUSY;
    }

    /* v1-style LED feedback: on the initial frame of a response
     * (byte 4 bit 7 set), a CBOR message carries the CTAP status in byte 7 —
     * flash blue on success, red on error (keepalives 0xBB are ignored). */
    if ((report[4] & 0x80U) != 0U) {
        if (report[4] == 0x90U) {          /* CTAPHID_CBOR */
            led_set_state(report[7] == 0x00U ? LED_SUCCESS : LED_ERROR);
        } else if (report[4] == 0xBFU) {   /* CTAPHID_ERROR */
            led_set_state(LED_ERROR);
        }
    }

    /* TEMP TX trace: dump each outgoing frame so the response CBOR can be
     * reconstructed and decoded on the host side. */
    if (report[4] & 0x80U) {
        LOG_INF("TX INIT cid=%02x%02x%02x%02x cmd=%02x bcnt=%u "
                "%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
                report[0], report[1], report[2], report[3], report[4],
                ((unsigned)report[5] << 8) | report[6],
                report[7], report[8], report[9], report[10], report[11],
                report[12], report[13], report[14], report[15], report[16],
                report[17], report[18], report[19], report[20], report[21],
                report[22], report[23]);
    } else {
        LOG_INF("TX CONT cid=%02x%02x%02x%02x seq=%u "
                "%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
                report[0], report[1], report[2], report[3], report[4],
                report[5], report[6], report[7], report[8], report[9],
                report[10], report[11], report[12], report[13], report[14],
                report[15], report[16], report[17], report[18], report[19]);
    }

    memcpy(g_tx_buf, report, HID_PKT_SIZE);
    g_in_busy = true;

    int ret = hid_device_submit_report(g_hid_dev, HID_PKT_SIZE, g_tx_buf);
    if (ret != 0) {
        LOG_WRN("hid_device_submit_report failed: %d", ret);
        g_in_busy = false;
        return USBD_FAIL;
    }
    return USBD_OK;
}
