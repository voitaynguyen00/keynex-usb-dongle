/*
 * ck_core_init.c — calls canokey-core's device_init() from a translation
 * unit free of Zephyr headers.
 *
 * canokey's <device.h> declares `void device_init(void)`, which conflicts
 * with the Zephyr `device_init(const struct device *)` syscall declared in
 * <zephyr/device.h> — the same clash v1 had with solo1, solved the same way
 * (dedicated TU, see the v1 device_init.c history).
 *
 * canokey's device_init() resets touch/session state and applies the
 * resting LED state via stop_blinking() (steady on when the config default
 * CONFIG_FLAG_LED_NORMALLY_ON is set). It reads the platform config, so it
 * must run AFTER ck_fs_init().
 */
#include <apdu.h>     /* canokey-core header — init_apdu_buffer() */
#include <device.h>   /* canokey-core header, NOT zephyr/device.h */

void ck_core_device_init(void)
{
    device_init();

    /* Wire shared_io_buffer to the CCID bulk-IN staging area (via
     * ccid_init_apdu_buffer). canokey's device_init() does NOT do this, and
     * the Zephyr CCID class's CCID_Init() doesn't either; without this call
     * shared_io_buffer stays NULL, CTAP responses are "written" to flash
     * address 0 (silently ignored) and the CTAPHID TX path streams the
     * bootloader vector table at 0x0 back to the host instead of the CBOR
     * response. */
    init_apdu_buffer();
}
