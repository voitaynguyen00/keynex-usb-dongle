/*
 * ck_device.c — canokey-core device.h port for nRF52840 / Zephyr.
 *
 * Touch model: SW1 (P1.06 via DT alias sw0, active-low) is sampled every
 * 10 ms by a k_timer; on release, <500 ms held → TOUCH_SHORT, >=500 ms →
 * TOUCH_LONG (matches canokey-stm32 semantics).
 *
 * LED model: the v1 RGB state machine (src/platform/led.c) owns the LEDs.
 * canokey-core's own blink engine is neutered — led_on()/led_off() are
 * no-ops — and its blink *state* is mapped onto v1 states every 50 ms:
 *   device_is_blinking()  → LED_WAITING_UP (yellow fast blink)
 *   otherwise             → LED_IDLE       (green slow pulse)
 * LED_SUCCESS/LED_ERROR are set from the CTAPHID send path
 * (ck_ctaphid_usb.c) based on the response status byte, like v1's
 * blue/red flashes. device_update_led() is still called so canokey's
 * blink-timeout bookkeeping keeps running.
 */
#include <zephyr/kernel.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/logging/log.h>

#include "led.h"
#include "watchdog.h"

/* canokey-core's <device.h> declares `void device_init(void)` which clashes
 * with the Zephyr device_init() syscall pulled in via <zephyr/drivers/gpio.h>
 * (exactly the conflict v1 had with solo1). Declare the few core symbols this
 * TU needs instead of including the header. Definitions live in
 * canokey-core/src/device.c; values match include/device.h. */
#define TOUCH_NO    0
#define TOUCH_SHORT 1
#define TOUCH_LONG  2
void set_touch_result(uint8_t result);
void device_update_led(void);
uint8_t device_is_blinking(void);

LOG_MODULE_REGISTER(ck_device, LOG_LEVEL_INF);

#define TOUCH_LONG_MS 500
#define TICK_MS       10

static const struct gpio_dt_spec g_button =
    GPIO_DT_SPEC_GET(DT_ALIAS(sw0), gpios);

static void (*g_timeout_cb)(void);
static struct k_timer g_timeout_timer;
static struct k_timer g_tick_timer;
static uint32_t g_press_ms;

/* ---- timing ------------------------------------------------------------- */

/* canokey-core spins on device_delay() inside every blocking wait (user
 * presence, keepalive loops), never returning to main()'s watchdog_feed().
 * Feed here too, or any touch prompt longer than the 5 s watchdog timeout
 * reboots the device mid-command. */
void device_delay(int ms)
{
    watchdog_feed();
    k_msleep(ms);
}

uint32_t device_get_tick(void) { return k_uptime_get_32(); }

/* ---- locking ------------------------------------------------------------ */

int device_spinlock_lock(volatile uint32_t *lock, uint32_t blocking)
{
    while (!atomic_cas((atomic_t *)lock, 0, 1)) {
        if (!blocking) {
            return -1;
        }
        k_yield();
    }
    return 0;
}

void device_spinlock_unlock(volatile uint32_t *lock)
{
    atomic_set((atomic_t *)lock, 0);
}

int device_atomic_compare_and_swap(volatile uint32_t *var, uint32_t expect,
                                   uint32_t update)
{
    return atomic_cas((atomic_t *)var, expect, update) ? 0 : -1;
}

/* ---- LED: canokey's binary hooks are no-ops — v1 led.c renders instead -- */

void led_on(void)  {}
void led_off(void) {}

/* ---- one-shot timeout used by canokey-core ------------------------------ */

static void timeout_expiry(struct k_timer *t)
{
    ARG_UNUSED(t);
    if (g_timeout_cb) {
        g_timeout_cb();
    }
}

void device_set_timeout(void (*callback)(void), uint16_t timeout)
{
    g_timeout_cb = callback;
    if (timeout == 0) {
        k_timer_stop(&g_timeout_timer);
    } else {
        k_timer_start(&g_timeout_timer, K_MSEC(timeout), K_NO_WAIT);
    }
}

/* ---- 10 ms tick: LED pattern engine + touch sampling --------------------- */

static void tick_expiry(struct k_timer *t)
{
    ARG_UNUSED(t);
    static uint32_t subtick;
    static bool was_blinking;

    device_update_led();   /* canokey blink-timeout bookkeeping only */

    /* v1 LED state machine runs at its native 50 ms cadence */
    if (++subtick >= 5) {
        subtick = 0;
        bool blinking = device_is_blinking() != 0;
        if (blinking != was_blinking) {
            /* Transition-only updates so SUCCESS/ERROR flash animations
             * (set from the CTAPHID send path) play out untouched. */
            led_set_state(blinking ? LED_WAITING_UP : LED_IDLE);
            was_blinking = blinking;
        }
        led_tick();
    }

    bool pressed = gpio_pin_get_dt(&g_button) > 0;
    if (pressed) {
        g_press_ms += TICK_MS;
    } else if (g_press_ms > 0) {
        set_touch_result(g_press_ms >= TOUCH_LONG_MS ? TOUCH_LONG : TOUCH_SHORT);
        g_press_ms = 0;
    }
}

int ck_device_init(void)
{
    if (!gpio_is_ready_dt(&g_button)) {
        return -ENODEV;
    }
    int rc = gpio_pin_configure_dt(&g_button, GPIO_INPUT);
    if (rc) {
        return rc;
    }

    led_init();
    led_set_state(LED_IDLE);

    k_timer_init(&g_timeout_timer, timeout_expiry, NULL);
    k_timer_init(&g_tick_timer, tick_expiry, NULL);
    k_timer_start(&g_tick_timer, K_MSEC(TICK_MS), K_MSEC(TICK_MS));

    LOG_INF("ck_device: button P1.%02d, RGB LED ready (v1 patterns)", g_button.pin);
    return 0;
}

/* ---- test-mode hooks: real firmware always answers "not test mode" ------ */

int testmode_emulate_user_presence(void) { return 0; }
int testmode_get_is_nfc_mode(void) { return 0; }
void testmode_set_initial_ticks(uint32_t ticks) { ARG_UNUSED(ticks); }
void testmode_inject_error(uint8_t p1, uint8_t p2, uint16_t len, const uint8_t *data)
{
    ARG_UNUSED(p1); ARG_UNUSED(p2); ARG_UNUSED(len); ARG_UNUSED(data);
}
bool testmode_err_triggered(const char *filename, bool file_wr)
{
    ARG_UNUSED(filename); ARG_UNUSED(file_wr);
    return false;
}
