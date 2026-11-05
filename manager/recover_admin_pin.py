#!/usr/bin/env python3
"""Recover a BLOCKED admin PIN by running the firmware factory reset.

The admin PIN has no PUK; a successful admin_factory_reset is the only way to
restore it to the default 123456 (it also wipes all applet data). Factory
reset requires the admin PIN to already be blocked AND a 5-tap strong-user-
presence test — your PIN is already blocked, so this goes straight to the taps.

IMPORTANT: run this on macOS (or Linux without pcscd claiming the reader). The
factory-reset command blocks the card for ~15-20s while you tap; that survives
over the raw-CCID transport (used on macOS) but times out over PC/SC (Windows).

    source .venv/bin/activate
    python manager/recover_admin_pin.py
"""
import sys

from keynex_manager.transport import detect
from keynex_manager.transport.base import send_apdu

ADMIN_AID = bytes.fromhex("F000000000")

t = detect.find_transport()
print(f"transport: {t.name}")
if t.name != "raw-ccid":
    print("WARNING: not on the raw-CCID transport — the long factory-reset")
    print("command will likely time out here. Run this on macOS instead.\n")
if hasattr(t, "read_timeout"):
    t.read_timeout = 30000  # allow up to 30s for the 5-tap sequence

try:
    send_apdu(t, 0x00, 0xA4, 0x04, 0x00, ADMIN_AID)  # SELECT admin
    print("Admin applet selected. The admin PIN is already blocked, so the")
    print("reset skips the PIN check and goes to the touch test.\n")
    print(">>> Watch the LED. Each time it fast-blinks, give the button ONE")
    print(">>> quick tap (do not hold). Do this 5 times over ~15-20 seconds.\n")
    _, sw = send_apdu(t, 0x00, 0x50, 0x00, 0x00, b"RESET", check=False)
    if sw == 0x9000:
        print("SUCCESS — device wiped clean, admin PIN reset to 123456.")
    elif sw == 0x6982:
        print("Touch test failed (SW 0x6982): the 5 quick taps weren't")
        print("completed in time. Just run this script again and retry.")
    else:
        print(f"factory reset failed: SW=0x{sw:04X}")
        sys.exit(1)
finally:
    t.close()
