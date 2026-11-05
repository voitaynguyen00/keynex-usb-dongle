#pragma once

/*
 * led.h — LED state machine for KeyNex (PCA10059 RGB LED)
 *
 * HW: PCA10059 has two LEDs sharing GPIO with the RGB designations below:
 *   led0-red   → led1_red  on P0.08, active-low
 *   led0-green → led0_green on P0.06, active-low
 *   led0-blue  → led1_blue on P0.12, active-low
 *
 * Aliases led0-red, led0-green, led0-blue are defined in the board overlay.
 *
 * Call led_tick() every 50 ms from the main loop to advance animations.
 */

enum led_state {
    LED_IDLE,        /* green slow pulse: 500 ms on / 1500 ms off */
    LED_WAITING_UP,  /* yellow fast blink: 200 ms on / 200 ms off (awaiting button) */
    LED_SUCCESS,     /* blue 2x flash then return to idle */
    LED_ERROR,       /* red 3x flash then return to idle */
    LED_DFU,         /* purple solid */
};

void led_init(void);
void led_set_state(enum led_state state);
void led_tick(void);  /* call every 50 ms */
