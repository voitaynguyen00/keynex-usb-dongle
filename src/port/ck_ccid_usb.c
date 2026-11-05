/*
 * ck_ccid_usb.c — USB CCID (smart card) class for Zephyr USBD_NEXT, bridging
 * to canokey-core's portable CCID protocol layer (ccid.c).
 *
 * Modeled on zephyr/subsys/usb/device_next/class/loopback.c. The CCID
 * functional descriptor values are copied from canokey-core
 * interfaces/USB/device/usbd_desc.c (CCID 1.10, one slot, T=1, 4 MHz,
 * dwMaxIFSD = ABDATA_SIZE, dwMaxCCIDMessageLength = ABDATA_SIZE + 10).
 *
 * Data flow:
 *   bulk OUT completion → CCID_OutEvent()   (assembles command, sets state)
 *   main loop           → CCID_Loop()        (via device_loop(); runs applet)
 *   protocol layer      → CCID_Response_SendData() → usbd_ep_enqueue(IN)
 *   bulk IN completion  → ZLP if needed, then CCID_InFinished()
 */
#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/usb/usbd.h>
#include <zephyr/drivers/usb/udc.h>
#include <zephyr/logging/log.h>
#include <string.h>

#include <ccid.h>        /* canokey-core: ABDATA_SIZE, CCID_* entry points */
#include <usbd_ccid.h>   /* CCID_STATE_*, CCID_Response_SendData contract */
#include "usbd_def.h"

LOG_MODULE_REGISTER(ck_ccid, LOG_LEVEL_INF);

#define CCID_EP_MPS 64U

struct ccid_func_desc {
    uint8_t  bLength;
    uint8_t  bDescriptorType;
    uint16_t bcdCCID;
    uint8_t  bMaxSlotIndex;
    uint8_t  bVoltageSupport;
    uint32_t dwProtocols;
    uint32_t dwDefaultClock;
    uint32_t dwMaximumClock;
    uint8_t  bNumClockSupported;
    uint32_t dwDataRate;
    uint32_t dwMaxDataRate;
    uint8_t  bNumDataRatesSupported;
    uint32_t dwMaxIFSD;
    uint32_t dwSynchProtocols;
    uint32_t dwMechanical;
    uint32_t dwFeatures;
    uint32_t dwMaxCCIDMessageLength;
    uint8_t  bClassGetResponse;
    uint8_t  bClassEnvelope;
    uint16_t wLcdLayout;
    uint8_t  bPINSupport;
    uint8_t  bMaxCCIDBusySlots;
} __packed;

BUILD_ASSERT(sizeof(struct ccid_func_desc) == 0x36, "CCID functional descriptor must be 54 bytes");

struct ccid_desc {
    struct usb_if_descriptor if0;
    struct ccid_func_desc    ccid_fn;
    struct usb_ep_descriptor if0_out_ep;
    struct usb_ep_descriptor if0_in_ep;
    struct usb_desc_header   nil_desc;
};

struct ccid_data {
    struct ccid_desc *const desc;
    const struct usb_desc_header **const fs_desc;
    atomic_t enabled;
    volatile uint8_t bulk_in_state;   /* CCID_STATE_* (usbd_ccid.h) */
};

static struct ccid_desc ccid_desc_0 = {
    .if0 = {
        .bLength = sizeof(struct usb_if_descriptor),
        .bDescriptorType = USB_DESC_INTERFACE,
        .bInterfaceNumber = 0,          /* assigned by the stack */
        .bAlternateSetting = 0,
        .bNumEndpoints = 2,
        .bInterfaceClass = 0x0B,        /* smart card (CCID); no Zephyr macro */
        .bInterfaceSubClass = 0,
        .bInterfaceProtocol = 0,
        .iInterface = 0,
    },
    .ccid_fn = {
        .bLength = sizeof(struct ccid_func_desc),   /* 0x36 */
        .bDescriptorType = 0x21,                    /* CCID functional */
        .bcdCCID = sys_cpu_to_le16(0x0110),
        .bMaxSlotIndex = CCID_NUMBER_OF_SLOTS - 1,
        .bVoltageSupport = 0x07,                    /* 5.0/3.3/1.8 V */
        .dwProtocols = sys_cpu_to_le32(0x00000002), /* T=1 */
        .dwDefaultClock = sys_cpu_to_le32(4000),
        .dwMaximumClock = sys_cpu_to_le32(4000),
        .bNumClockSupported = 0,
        .dwDataRate = sys_cpu_to_le32(307200),
        .dwMaxDataRate = sys_cpu_to_le32(307200),
        .bNumDataRatesSupported = 0,
        .dwMaxIFSD = sys_cpu_to_le32(ABDATA_SIZE),
        .dwSynchProtocols = sys_cpu_to_le32(0),
        .dwMechanical = sys_cpu_to_le32(0),
        .dwFeatures = sys_cpu_to_le32(0x000400FE),  /* auto params, short+ext APDU */
        .dwMaxCCIDMessageLength =
            sys_cpu_to_le32(ABDATA_SIZE + CCID_CMD_HEADER_SIZE),
        .bClassGetResponse = 0xFF,
        .bClassEnvelope = 0xFF,
        .wLcdLayout = sys_cpu_to_le16(0),
        .bPINSupport = 0,
        .bMaxCCIDBusySlots = CCID_NUMBER_OF_SLOTS,
    },
    .if0_out_ep = {
        .bLength = sizeof(struct usb_ep_descriptor),
        .bDescriptorType = USB_DESC_ENDPOINT,
        .bEndpointAddress = 0x01,       /* assigned by the stack */
        .bmAttributes = USB_EP_TYPE_BULK,
        .wMaxPacketSize = sys_cpu_to_le16(CCID_EP_MPS),
        .bInterval = 0,
    },
    .if0_in_ep = {
        .bLength = sizeof(struct usb_ep_descriptor),
        .bDescriptorType = USB_DESC_ENDPOINT,
        .bEndpointAddress = 0x81,       /* assigned by the stack */
        .bmAttributes = USB_EP_TYPE_BULK,
        .wMaxPacketSize = sys_cpu_to_le16(CCID_EP_MPS),
        .bInterval = 0,
    },
    .nil_desc = {
        .bLength = 0,
        .bDescriptorType = 0,
    },
};

static const struct usb_desc_header *ccid_fs_desc_0[] = {
    (struct usb_desc_header *)&ccid_desc_0.if0,
    (struct usb_desc_header *)&ccid_desc_0.ccid_fn,
    (struct usb_desc_header *)&ccid_desc_0.if0_out_ep,
    (struct usb_desc_header *)&ccid_desc_0.if0_in_ep,
    (struct usb_desc_header *)&ccid_desc_0.nil_desc,
    NULL,
};

static struct ccid_data ccid_data_0 = {
    .desc = &ccid_desc_0,
    .fs_desc = ccid_fs_desc_0,
};
static struct usbd_class_data *g_ccid_cdata;

/* ── OUT path ────────────────────────────────────────────────────────────── */

static int ccid_submit_out(struct usbd_class_data *const c_data)
{
    struct ccid_data *data = usbd_class_get_private(c_data);
    struct net_buf *buf;
    int err;

    buf = usbd_ep_buf_alloc(c_data, data->desc->if0_out_ep.bEndpointAddress,
                            CCID_EP_MPS);
    if (buf == NULL) {
        LOG_ERR("CCID: OUT buffer alloc failed");
        return -ENOMEM;
    }
    err = usbd_ep_enqueue(c_data, buf);
    if (err) {
        LOG_ERR("CCID: OUT enqueue failed: %d", err);
        net_buf_unref(buf);
    }
    return err;
}

/* ── transfer completion ─────────────────────────────────────────────────── */

static int ccid_request_handler(struct usbd_class_data *const c_data,
                                struct net_buf *const buf, const int err)
{
    struct ccid_data *data = usbd_class_get_private(c_data);
    struct udc_buf_info *bi = (struct udc_buf_info *)net_buf_user_data(buf);
    const uint8_t out_ep = data->desc->if0_out_ep.bEndpointAddress;
    const uint8_t in_ep = data->desc->if0_in_ep.bEndpointAddress;
    const uint8_t ep = bi->ep;

    if (ep == out_ep) {
        if (err == 0 && buf->len > 0) {
            (void)CCID_OutEvent(buf->data, (uint8_t)buf->len);
        }
        net_buf_unref(buf);
        if (atomic_get(&data->enabled)) {
            (void)ccid_submit_out(c_data);
        }
    } else if (ep == in_ep) {
        net_buf_unref(buf);
        if (err != 0) {
            data->bulk_in_state = CCID_STATE_IDLE;
            return 0;
        }
        if (data->bulk_in_state == CCID_STATE_DATA_IN_WITH_ZLP) {
            data->bulk_in_state = CCID_STATE_DATA_IN;
            struct net_buf *zlp = usbd_ep_buf_alloc(c_data, in_ep, 0);
            if (zlp != NULL && usbd_ep_enqueue(c_data, zlp) == 0) {
                return 0;
            }
            if (zlp != NULL) {
                net_buf_unref(zlp);
            }
            data->bulk_in_state = CCID_STATE_IDLE;
            CCID_InFinished(0);
        } else {
            uint8_t was_time_ext =
                (data->bulk_in_state == CCID_STATE_DATA_IN_TIME_EXTENSION);
            data->bulk_in_state = CCID_STATE_IDLE;
            CCID_InFinished(was_time_ext);
        }
    } else {
        net_buf_unref(buf);
    }
    return 0;
}

/* ── class lifecycle ─────────────────────────────────────────────────────── */

static void *ccid_get_desc(struct usbd_class_data *const c_data,
                           const enum usbd_speed speed)
{
    struct ccid_data *data = usbd_class_get_private(c_data);

    ARG_UNUSED(speed);   /* nRF52840 is full-speed only */
    return data->fs_desc;
}

static void ccid_enable(struct usbd_class_data *const c_data)
{
    struct ccid_data *data = usbd_class_get_private(c_data);

    LOG_INF("CCID interface enabled");
    data->bulk_in_state = CCID_STATE_IDLE;
    /* APDU shared-buffer wiring is handled by canokey's apdu.c */
    if (!atomic_set(&data->enabled, 1)) {
        CCID_Init();
    }
    (void)ccid_submit_out(c_data);
}

static void ccid_disable(struct usbd_class_data *const c_data)
{
    struct ccid_data *data = usbd_class_get_private(c_data);

    atomic_set(&data->enabled, 0);
    LOG_INF("CCID interface disabled");
}

static int ccid_class_init(struct usbd_class_data *c_data)
{
    g_ccid_cdata = c_data;
    return 0;
}

struct usbd_class_api ccid_api = {
    .request = ccid_request_handler,
    .get_desc = ccid_get_desc,
    .enable = ccid_enable,
    .disable = ccid_disable,
    .init = ccid_class_init,
};

USBD_DEFINE_CLASS(ccid_0, &ccid_api, (void *)&ccid_data_0, NULL);

/* ── canokey-core transmit shim (replaces upstream usbd_ccid.c) ─────────── */

uint8_t CCID_Response_SendData(USBD_HandleTypeDef *pdev, const uint8_t *buf,
                               uint16_t len, uint8_t is_time_extension_request)
{
    ARG_UNUSED(pdev);
    struct ccid_data *data = &ccid_data_0;

    if (!atomic_get(&data->enabled) || g_ccid_cdata == NULL) {
        return USBD_FAIL;
    }

    /* Wait for the IN pipe to go idle (2 s cap, mirrors upstream). Time
     * extension requests never wait — they are best-effort. */
    for (uint32_t wait_ms = 0; data->bulk_in_state != CCID_STATE_IDLE; wait_ms++) {
        if (is_time_extension_request) {
            return USBD_OK;
        }
        if (wait_ms >= 2000U) {
            return USBD_BUSY;
        }
        k_msleep(1);
    }

    data->bulk_in_state = is_time_extension_request
                              ? CCID_STATE_DATA_IN_TIME_EXTENSION
                          : (len % CCID_EP_MPS == 0U) ? CCID_STATE_DATA_IN_WITH_ZLP
                                                      : CCID_STATE_DATA_IN;

    struct net_buf *nb = usbd_ep_buf_alloc(
        g_ccid_cdata, data->desc->if0_in_ep.bEndpointAddress, len);
    if (nb == NULL) {
        data->bulk_in_state = CCID_STATE_IDLE;
        return USBD_BUSY;
    }
    net_buf_add_mem(nb, buf, len);
    if (usbd_ep_enqueue(g_ccid_cdata, nb) != 0) {
        net_buf_unref(nb);
        data->bulk_in_state = CCID_STATE_IDLE;
        return USBD_FAIL;
    }
    return USBD_OK;
}
