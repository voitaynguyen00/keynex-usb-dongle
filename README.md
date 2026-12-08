# KeyNex

**Your key to passwordless.**

KeyNex is a FIDO2/WebAuthn hardware security key built on the [Nordic nRF52840 USB Dongle (PCA10059)](https://www.nordicsemi.com/Products/Development-hardware/nRF52840-Dongle). Custom C firmware on off-the-shelf hardware — no proprietary silicon, no black-box stack.

[![Build](https://github.com/voitaynguyen00/keynex-usb-dongle/actions/workflows/build.yml/badge.svg)](https://github.com/voitaynguyen00/keynex-usb-dongle/actions/workflows/build.yml)

> **Before you use it.** KeyNex is a DIY key for personal use and learning. It is
> *FIDO2/WebAuthn compatible* but **not FIDO Certified**, and the nRF52840 Dongle has
> no separate secure element. Keep another way to sign in to every account.
> The PIV applet ships with default credentials (PIN `123456`, PUK `12345678`,
> default admin key) — change them before real use.

---

## What it does

- **FIDO2 / WebAuthn (CTAP 2.1)** — passkeys for Google, GitHub, Microsoft, Dropbox, and any WebAuthn-compatible service, with credential management, credProtect, hmac-secret, and Ed25519
- **FIDO U2F** — backward-compatible with legacy two-factor authentication flows
- **PIV smart card (NIST SP 800-73-4)** — certificate-based login, SSH via PKCS#11/OpenSC, S/MIME — over a standard USB CCID interface (ECC P-256/P-384; RSA planned)
- **OATH (TOTP/HOTP)** and **OpenPGP Card** applets over CCID
- **USB HID + CCID composite** — plug in and it just works; no driver installation needed
- **Hardware crypto** — ECDSA P-256 signing, AES, SHA-256, and TRNG via the ARM CryptoCell CC310 accelerator built into the nRF52840
- **Physical user presence** — button press required to authorize operations
- **littlefs storage** — credentials, PIV/OATH objects and certificates in a 128 KB wear-levelled flash filesystem

> **Upgrading from v1.x: BREAKING.** The first boot of v2 firmware **erases all
> stored data** — every passkey, resident credential, and the FIDO2 PIN
> (storage moved from NVS to littlefs; there is no migration). Remove KeyNex
> as a security key from your accounts before updating and re-enroll after.

---

## Hardware

| | |
|---|---|
| **Board** | Nordic nRF52840 Dongle — PCA10059 |
| **MCU** | nRF52840 · ARM Cortex-M4F @ 64 MHz |
| **Flash** | 1 MB internal |
| **RAM** | 256 KB |
| **Connector** | USB-A |
| **Crypto HW** | ARM CryptoCell CC310 |
| **User input** | Button SW1 (P1.06) |
| **LED** | RGB LED (R: P0.08, G: P0.06, B: P0.12) |
| **Where to buy** | [DigiKey](https://www.digikey.com) · [Mouser](https://www.mouser.com) · [SparkFun](https://www.sparkfun.com) · Amazon (about US$10–20 depending on the store) |

---

## Firmware stack

```
┌───────────────────────────────────────────────┐
│              KeyNex Application               │
├───────────────────────────────────────────────┤
│  canokey-core                                 │
│  · CTAP 2.1  · PIV  · OATH  · OpenPGP  · admin│
│  · tinycbor  · littlefs  · canokey-crypto     │
├───────────────┬───────────────────────────────┤
│  USB HID      │  Port layer (src/port/)       │
│  0xF1D0       │  · PSA Crypto (CC310/Oberon)  │
│  + USB CCID   │  · littlefs on flash-map      │
│  (smart card) │  · GPIO button / LED / timers │
├───────────────┴───────────────────────────────┤
│        nRF Connect SDK v3.3.0                 │
│        Zephyr RTOS 4.x                        │
├───────────────────────────────────────────────┤
│        Nordic nRF52840 PCA10059               │
└───────────────────────────────────────────────┘
```

| Component | Source |
|---|---|
| CTAP2.1 / PIV / OATH / OpenPGP applets | [canokeys/canokey-core](https://github.com/canokeys/canokey-core) (Apache 2.0) |
| CBOR encode/decode | tinycbor (bundled with canokey-core) |
| Asymmetric crypto | PSA Crypto → CC310 (P-256) / nrf_oberon (P-384, Ed25519, X25519) |
| Symmetric/hash crypto | canokey-crypto (software) |
| Storage | littlefs on the 128 KB storage partition |
| USB | Zephyr USBD_NEXT: HID class + custom CCID class (`src/port/ck_ccid_usb.c`) |
| RTOS | Zephyr via nRF Connect SDK v3.3.0 |

---

## LED states

| State | Behavior |
|---|---|
| Idle | Green slow pulse |
| Waiting for touch | Yellow fast blink |
| Success | Blue 2× flash |
| Error | Red 3× flash |
| DFU mode | Purple solid |

---

## Quick start (no build needed)

You need a Nordic nRF52840 Dongle (PCA10059), a computer, and about 15 minutes.

1. **Download** `zephyr.hex` from the [latest release](https://github.com/voitaynguyen00/keynex-usb-dongle/releases/latest).
2. **Install** [nRF Connect for Desktop](https://www.nordicsemi.com/Products/Development-tools/nRF-Connect-for-Desktop) and open the **Programmer** app.
3. **Enter the bootloader:** plug the dongle in and press its small sideways **RESET** button. The LED pulses red.
4. **Flash:** select the dongle in Programmer, click **Add file** → `zephyr.hex`, then **Write**. Unplug and plug it back in: a slow green pulse means KeyNex is running.
5. **Provision attestation (one time):** registering a passkey needs an attestation certificate. Clone this repo and run
   ```bash
   pip install pyusb cryptography      # plus `brew install libusb` on macOS
   python3 lib/provision_fido_attestation.py
   ```
   It creates your own attestation identity under `keys/` on your computer. Keep it private and never commit it.
6. **Set a FIDO2 PIN** (Chrome → Settings → Privacy and security → Security → Manage security keys; on Windows, Settings → Accounts → Sign-in options → Security key), then add the key as a passkey on GitHub, Google or Microsoft.

If you use PIV, change the default PIN `123456`, PUK `12345678` and admin key first.

---

## Build

### Prerequisites

- [Zephyr SDK 0.17.4](https://github.com/zephyrproject-rtos/sdk-ng/releases/tag/v0.17.4) — ARM toolchain (`arm-zephyr-eabi`)
- `west` — `pip install west`
- CMake ≥ 3.20, Ninja

### Clone and fetch dependencies

```bash
git clone --recurse-submodules https://github.com/voitaynguyen00/keynex-usb-dongle.git
cd keynex-usb-dongle

# Fetch NCS v3.3.0 dependencies (zephyr, nrf, modules, …)
west init -l .
west update
```

### Build firmware

```bash
./build.sh build
```

Output: `build/zephyr/zephyr.hex`

### Build size (v1)

| Region | Used | Total |
|---|---|---|
| FLASH | 163 KB | 1020 KB (16%) |
| RAM | 53 KB | 256 KB (21%) |

### Run unit tests

```bash
brew install cmocka       # one-time prerequisite
./build.sh test           # canokey-core cmocka suite on the host
```

### Run CTAP2 conformance tests

[CTAP2-test-tool](https://github.com/google/CTAP2-test-tool) is Google's reference
CTAP2 spec-conformance suite, vendored as a submodule at `lib/ctap2-test-tool`. It
complements `tests/e2e/` (fast functional checks) with a much heavier, occasional
protocol-conformance pass.

```bash
brew install bazelisk       # one-time prerequisite
./build.sh test-conformance
```

:warning: **This irreversibly deletes all credentials on the attached device.**
Only run it against a disposable/test KeyNex — never your daily-use key. The
wrapper refuses to run unless exactly one device matching KeyNex's VID/PID
(`1209:5070`) is attached, and requires you to type `yes` to confirm before
anything destructive happens.

### Developer mode (`KEY_NEX_DEV`)

Set `KEY_NEX_DEV=1` to enable developer mode. This applies the debug Kconfig
overlay which disables APPROTECT (SWD stays open), enables Segger RTT logging,
and routes the flash/build tasks through J-Link instead of the DFU bootloader.

```bash
KEY_NEX_DEV=1 ./build.sh flash   # build debug firmware + flash via J-Link SWD
KEY_NEX_DEV=1 ./build.sh debug   # build debug firmware only (no flash)
```

Once flashed, open **JLinkRTTClient** to read real-time logs over the SWD cable.

### All build tasks

```
./build.sh build                          # production firmware
./build.sh flash                          # build + flash (DFU bootloader)
KEY_NEX_DEV=1 ./build.sh flash            # build + flash (J-Link SWD, dev mode)
KEY_NEX_DEV=1 ./build.sh debug            # build debug firmware only
./build.sh dfu                            # build + generate nrfutil DFU package
./build.sh test                           # canokey-core unit tests (host)
./build.sh clean                          # remove build directories
```

---

## Flash

### Production (DFU bootloader)

The PCA10059 ships with the Nordic USB bootloader:

```bash
# Already running KeyNex: hold the button while plugging in — LED turns purple
# Stock dongle (first flash): press the sideways RESET button — LED pulses red
./build.sh flash   # builds, packages, and flashes automatically
```

Or step by step:

```bash
./build.sh dfu     # generates keynex-v<version>.zip
nrfutil dfu usb-serial -pkg keynex-v1.0.0.zip -p /dev/tty.usbmodem*
```

### After flashing: provision an attestation identity

A freshly flashed key has no FIDO attestation key or certificate, so registering a
passkey fails until you install one. `lib/provision_fido_attestation.py` generates a
local attestation identity under `keys/` (never commit it) and installs it over CCID:

```bash
pip install pyusb cryptography      # plus `brew install libusb` on macOS
python3 lib/provision_fido_attestation.py
```

### Developer / debug (J-Link SWD)

Requires a J-Link probe connected over SWD. APPROTECT is automatically disabled
in developer builds so the SWD port stays accessible:

```bash
KEY_NEX_DEV=1 ./build.sh flash   # build debug firmware + flash via J-Link
```

After flashing, open **JLinkRTTClient** for real-time RTT log output.

---

## Repository structure

```
keynex-usb-dongle/
├── src/
│   ├── main.c                    # Boot + device_loop() main pump
│   ├── port/                     # canokey-core port layer
│   │   ├── ck_fs.c               # littlefs on flash-map, first-boot wipe, RNG
│   │   ├── ck_device.c           # device.h port: timing, locks, LED, touch
│   │   ├── ck_crypto.c           # PSA/CC310 overrides for asymmetric crypto
│   │   ├── ck_ctaphid_usb.c      # USB device + CTAPHID over Zephyr HID
│   │   ├── ck_ccid_usb.c         # Custom Zephyr USBD CCID (smart card) class
│   │   └── usbd_def.h            # ST-type shims for canokey protocol layers
│   └── platform/
│       └── watchdog.c            # Hardware watchdog
├── lib/
│   ├── canokey-core/             # git submodule: canokeys/canokey-core
│   └── canokey/                  # Build integration (CMake, BUILD_NOTES.md)
├── boards/
│   ├── nrf52840dongle_nrf52840.overlay         # Storage partition (128 KB littlefs), LED aliases
│   └── nrf52840dongle_nrf52840_debug.conf      # Debug Kconfig overlay (RTT, no APPROTECT)
├── tests/
│   └── e2e/                      # Python end-to-end tests (real hardware)
├── cmake/
│   └── clion-zephyr-toolchain.cmake  # Cross-compilation toolchain for CLion
├── .github/workflows/build.yml   # CI: build on every push
├── build.sh                      # Task runner: build, test, dfu, flash, clean
├── CMakeLists.txt
├── CMakePresets.json             # cmake presets (firmware configuration)
└── prj.conf                      # Kconfig: USB, PSA Crypto, flash map
```

---

## USB identifiers

| | |
|---|---|
| **VID** | `0x1209` (pid.codes open-source VID) |
| **PID** | `0x5070` |
| **HID Usage Page** | `0xF1D0` (FIDO Alliance) |

---

## Roadmap

| Version | Status | Features |
|---|---|---|
| **v1** | ✅ Complete | FIDO2 + U2F · USB HID · 50 resident credentials · PIN support |
| **v2** | ✅ Complete | canokey-core engine · PIV · OATH · OpenPGP applets · USB CCID · littlefs storage |
| **Next** | In progress | KeyNex V2 hardware: custom STM32U585 board with an NXP SE050 secure element and a fingerprint sensor — follow along on [Patreon](https://www.patreon.com/AllaTran) |

---

## Support the project

KeyNex is built in spare time. Build logs, guides and the KeyNex V2 hardware series are on [Patreon](https://www.patreon.com/AllaTran). If this firmware saved you a few hours, a coffee helps the next board happen.

---

## License

Firmware: MIT — see [LICENSE](LICENSE).
Third-party components (canokey-core, canokey-crypto, littlefs, tinycbor, Zephyr / nRF Connect SDK, CTAP2 test tool) keep their own licenses — see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
