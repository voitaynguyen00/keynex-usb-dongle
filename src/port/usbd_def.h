/* Minimal ST-USBD-compatible types so canokey-core's portable protocol files
 * (ctaphid.c, ccid.c) compile without the vendored ST device core. */
#ifndef KEYNEX_USBD_DEF_H
#define KEYNEX_USBD_DEF_H

#include <stdint.h>

typedef enum { USBD_OK = 0U, USBD_BUSY, USBD_FAIL } USBD_StatusTypeDef;

#define USBD_STATE_DEFAULT    1U
#define USBD_STATE_ADDRESSED  2U
#define USBD_STATE_CONFIGURED 3U
#define USBD_STATE_SUSPENDED  4U

/* Tag name must match canokey's forward declaration
 * (ctaphid.h: `typedef struct _USBD_HandleTypeDef USBD_HandleTypeDef;`) */
typedef struct _USBD_HandleTypeDef { uint8_t dev_state; } USBD_HandleTypeDef;

typedef struct {
    uint8_t  bmRequest;
    uint8_t  bRequest;
    uint16_t wValue;
    uint16_t wIndex;
    uint16_t wLength;
} USBD_SetupReqTypedef;

#endif
