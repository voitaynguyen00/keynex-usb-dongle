# KeyNex E2e Tests

Integration tests using python-fido2 against a real KeyNex device.

For CTAP2 spec-conformance testing (heavier, occasional, destructive — wipes all
credentials), see `./build.sh test-conformance` in the top-level README instead.

## Requirements

- Python 3.9+
- KeyNex device connected via USB (VID=0x1209, PID=0x5070)
- On Linux: add udev rule or run as root

## Setup

```bash
cd tests/e2e
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
pytest test_fido2.py -v
```

Tests that require a button press will prompt you in the terminal.
The UP timeout test (test 6) takes ~30 seconds — do not press the button.

## Linux udev rule

```
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="5070", TAG+="uaccess"
```

Save to `/etc/udev/rules.d/99-keynex.rules` and run `udevadm control --reload`.
