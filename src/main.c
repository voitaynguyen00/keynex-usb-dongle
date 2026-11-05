/*
 * main.c — KeyNex v2 main entry point (canokey-core engine)
 *
 * Board: Nordic nRF52840 Dongle (PCA10059)
 * SDK:   nRF Connect SDK v3.3.0 / Zephyr 4.x
 *
 * Boot sequence:
 *   1. psa_crypto_init()   — must be first; all crypto (and the RNG the
 *                            applets use) goes through PSA
 *   2. watchdog_init()
 *   3. ck_device_init()    — button/LED GPIO + 10 ms touch/LED tick
 *   4. ck_fs_init()        — mount littlefs; on failure ERASE the whole
 *                            storage partition and format (v1→v2 reset)
 *   5. applets_install()   — canokey-core: ctap/piv/oath/openpgp/admin
 *   6. CTAPHID_Init()      — register the Zephyr HID send callback
 *   7. Main loop           — device_loop() drives CCID_Loop + CTAPHID_Loop
 *
 * USB itself is initialised at APPLICATION SYS_INIT (src/port/ck_ctaphid_usb.c)
 * and enabled on VBUS detection, same policy as v1.
 */

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <psa/crypto.h>

#include <applets.h>
#include <ctaphid.h>

#include "ck_port.h"
#include "watchdog.h"
#include "version.h"

LOG_MODULE_REGISTER(keynex, LOG_LEVEL_INF);

/* canokey-core main pump (src/device.c): CCID_Loop() + CTAPHID_Loop(0) */
void device_loop(void);

static void fatal(const char *what, int err)
{
    LOG_ERR("FATAL: %s failed (%d) — halting", what, err);
    while (1) {
        k_msleep(1000);
    }
}

int main(void)
{
    LOG_INF("KeyNex " KEYNEX_VERSION_STRING " booting (canokey-core)");

    psa_status_t status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        fatal("psa_crypto_init", (int)status);
    }

    watchdog_init();

    int rc = ck_device_init();
    if (rc != 0) {
        fatal("ck_device_init", rc);
    }

    rc = ck_fs_init();
    if (rc != 0) {
        fatal("ck_fs_init", rc);
    }

    rc = applets_install();
    if (rc != 0) {
        fatal("applets_install", rc);
    }

    /* Resets canokey touch/session state and applies the resting LED state
     * (steady green by default via CONFIG_FLAG_LED_NORMALLY_ON). */
    ck_core_device_init();

    (void)CTAPHID_Init(ck_ctaphid_send_report);

    LOG_INF("KeyNex ready — waiting for USB host");

    int64_t last_heartbeat = k_uptime_get();

    while (1) {
        watchdog_feed();
        device_loop();

        int64_t now = k_uptime_get();
        if (now - last_heartbeat >= 30000) {
            LOG_INF("heartbeat — uptime %lld s", now / 1000);
            last_heartbeat = now;
        }

        k_msleep(1);
    }

    return 0;
}
