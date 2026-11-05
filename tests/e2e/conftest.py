import pytest
from fido2.hid import CtapHidDevice
from fido2.ctap2 import Ctap2
from fido2.client import Fido2Client, UserInteraction

KEYNEX_VID = 0x1209
KEYNEX_PID = 0x5070
TEST_ORIGIN = "https://keynex.test"


class ButtonInteraction(UserInteraction):
    """Prompts the user to press the hardware button."""

    def __init__(self, pin=None):
        self._pin = pin

    def prompt_up(self):
        input("\n>>> Press button on KeyNex, then press Enter: ")

    def request_uv(self, permissions, rp_id):
        return True

    def request_pin(self, permissions, rp_id):
        return self._pin


@pytest.fixture(scope="session")
def hid_device():
    devs = [
        d for d in CtapHidDevice.list_devices()
        if d.descriptor.vid == KEYNEX_VID and d.descriptor.pid == KEYNEX_PID
    ]
    if not devs:
        pytest.skip(
            "KeyNex device not found — connect device with VID=0x1209 PID=0x5070"
        )
    return devs[0]


@pytest.fixture(scope="session")
def ctap2(hid_device):
    return Ctap2(hid_device)


@pytest.fixture(scope="session")
def fido2_client(hid_device):
    return Fido2Client(hid_device, TEST_ORIGIN,
                       user_interaction=ButtonInteraction())


@pytest.fixture(scope="session")
def fido2_client_with_pin(hid_device):
    return Fido2Client(hid_device, TEST_ORIGIN,
                       user_interaction=ButtonInteraction(pin="123456"))
