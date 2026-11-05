#include "watchdog.h"
#include <zephyr/drivers/watchdog.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>

LOG_MODULE_REGISTER(watchdog, LOG_LEVEL_INF);

#define WDT_TIMEOUT_MS 5000U

static const struct device *g_wdt;
static int                  g_wdt_channel = -1;

void watchdog_init(void)
{
    g_wdt = DEVICE_DT_GET(DT_NODELABEL(wdt0));
    if (!device_is_ready(g_wdt)) {
        LOG_ERR("WDT device not ready — watchdog disabled");
        return;
    }

    struct wdt_timeout_cfg cfg = {
        .window  = { .min = 0U, .max = WDT_TIMEOUT_MS },
        .callback = NULL,
        .flags    = WDT_FLAG_RESET_SOC,
    };

    g_wdt_channel = wdt_install_timeout(g_wdt, &cfg);
    if (g_wdt_channel < 0) {
        LOG_ERR("wdt_install_timeout failed: %d", g_wdt_channel);
        g_wdt = NULL;
        return;
    }

    int rc = wdt_setup(g_wdt, WDT_OPT_PAUSE_HALTED_BY_DBG);
    if (rc != 0) {
        LOG_ERR("wdt_setup failed: %d", rc);
        g_wdt = NULL;
        return;
    }

    LOG_INF("Watchdog: armed, timeout=%u ms", WDT_TIMEOUT_MS);
}

void watchdog_feed(void)
{
    if (g_wdt != NULL && g_wdt_channel >= 0) {
        wdt_feed(g_wdt, g_wdt_channel);
    }
}
