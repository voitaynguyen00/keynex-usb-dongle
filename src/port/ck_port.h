/* ck_port.h — KeyNex-side init entry points for the canokey-core port. */
#pragma once

#include <stdint.h>
#include "usbd_def.h"

int ck_fs_init(void);
int ck_device_init(void);
/* canokey-core's own device_init() (touch/session reset + resting LED state);
 * wrapped in ck_core_init.c to dodge the Zephyr device_init() name clash.
 * Call after ck_fs_init() — it reads the platform config. */
void ck_core_device_init(void);

/* send_report callback passed to CTAPHID_Init() (implemented over Zephyr HID) */
uint8_t ck_ctaphid_send_report(USBD_HandleTypeDef *pdev, uint8_t *report,
                               uint16_t len);
