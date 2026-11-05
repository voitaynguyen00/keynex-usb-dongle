/*
 * led.c — LED state machine for KeyNex (PCA10059)
 *
 * PCA10059 RGB LED GPIO mapping (all active-low):
 *   led0-red   → led1_red  on gpio0 pin 8  (P0.08)
 *   led0-green → led0_green on gpio0 pin 6  (P0.06)
 *   led0-blue  → led1_blue on gpio0 pin 12 (P0.12)
 *
 * DTS aliases led0-red, led0-green, led0-blue are added in the board overlay
 * (boards/nrf52840dongle_nrf52840.overlay) since they are not present in the
 * upstream board DTS.
 *
 * gpio_pin_set_dt() with value 1 asserts the logical level. Because the DTS
 * nodes carry GPIO_ACTIVE_LOW, asserting 1 drives the physical pin LOW (LED on).
 * No manual polarity inversion is needed.
 *
 * Call led_tick() every 50 ms from the main loop to advance animations.
 */

#include "led.h"

#include <zephyr/drivers/gpio.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>

LOG_MODULE_REGISTER(led, LOG_LEVEL_DBG);

/* PCA10059 RGB LED — active-low; aliases defined in board overlay */
static const struct gpio_dt_spec g_r = GPIO_DT_SPEC_GET(DT_ALIAS(led0_red),   gpios);
static const struct gpio_dt_spec g_g = GPIO_DT_SPEC_GET(DT_ALIAS(led0_green), gpios);
static const struct gpio_dt_spec g_b = GPIO_DT_SPEC_GET(DT_ALIAS(led0_blue),  gpios);

static enum led_state g_state       = LED_IDLE;
static int            g_tick        = 0;
static int            g_flash_count = 0;

/*
 * set_rgb — assert/deassert logical LED levels.
 * r/g/b: 1 = LED on, 0 = LED off.
 * gpio_pin_set_dt() handles the active-low inversion via the DTS flags.
 */
static void set_rgb(int r, int g, int b)
{
    gpio_pin_set_dt(&g_r, r);
    gpio_pin_set_dt(&g_g, g);
    gpio_pin_set_dt(&g_b, b);
}

void led_init(void)
{
    __ASSERT(device_is_ready(g_r.port), "LED red GPIO port not ready");
    __ASSERT(device_is_ready(g_g.port), "LED green GPIO port not ready");
    __ASSERT(device_is_ready(g_b.port), "LED blue GPIO port not ready");

    gpio_pin_configure_dt(&g_r, GPIO_OUTPUT_INACTIVE);
    gpio_pin_configure_dt(&g_g, GPIO_OUTPUT_INACTIVE);
    gpio_pin_configure_dt(&g_b, GPIO_OUTPUT_INACTIVE);

    LOG_INF("LED: R=P0.%d G=P0.%d B=P0.%d (active-low)",
            g_r.pin, g_g.pin, g_b.pin);
}

void led_set_state(enum led_state state)
{
    g_state       = state;
    g_tick        = 0;
    g_flash_count = 0;
    /* Immediately turn off all LEDs on state change to avoid ghost colours. */
    set_rgb(0, 0, 0);
}

void led_tick(void)  /* call every 50 ms */
{
    g_tick++;

    switch (g_state) {
    case LED_IDLE:
        /* Green: on 500 ms (10 ticks @50 ms), off 1500 ms (30 ticks).
         * Total cycle: 40 ticks = 2000 ms. */
        set_rgb(0, (g_tick % 40) < 10 ? 1 : 0, 0);
        break;

    case LED_WAITING_UP:
        /* Yellow (R+G): 200 ms on / 200 ms off → 4-tick cycle. */
        {
            int on = (g_tick % 4) < 2 ? 1 : 0;
            set_rgb(on, on, 0);
        }
        break;

    case LED_SUCCESS:
        /* Blue 2× flash: each flash = 2 ticks on + 2 ticks off (4-tick unit).
         * 2 flashes → 4 half-periods (g_flash_count 0..3), then idle. */
        if (g_flash_count < 4) {
            set_rgb(0, 0, (g_flash_count % 2 == 0) ? 1 : 0);
            if (g_tick % 2 == 0) {
                g_flash_count++;
            }
        } else {
            led_set_state(LED_IDLE);
        }
        break;

    case LED_ERROR:
        /* Red 3× flash: each flash = 2 ticks on + 2 ticks off (4-tick unit).
         * 3 flashes → 6 half-periods (g_flash_count 0..5), then idle. */
        if (g_flash_count < 6) {
            set_rgb((g_flash_count % 2 == 0) ? 1 : 0, 0, 0);
            if (g_tick % 2 == 0) {
                g_flash_count++;
            }
        } else {
            led_set_state(LED_IDLE);
        }
        break;

    case LED_DFU:
        /* Purple (R+B) solid. */
        set_rgb(1, 0, 1);
        break;
    }
}
