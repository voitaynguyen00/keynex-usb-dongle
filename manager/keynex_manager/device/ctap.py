"""FIDO2/CTAP2 wrapper over python-fido2. Talks CTAPHID to the HID
interface directly — the CCID transport layer is not involved."""

import sys
from dataclasses import dataclass

from ..transport.base import DeviceNotFound

VID, PID = 0x1209, 0x5070


@dataclass
class Passkey:
    rp_id: str
    user_name: str
    user_id: bytes
    credential_id: dict  # PublicKeyCredentialDescriptor for delete_cred


def _list_devices():
    from fido2.hid import CtapHidDevice
    return CtapHidDevice.list_devices()


def find_device():
    for dev in _list_devices():
        if dev.descriptor.vid == VID and dev.descriptor.pid == PID:
            return dev
        else:
            dev.close()
    return None


def windows_needs_admin() -> bool:
    if sys.platform != "win32":
        return False
    import ctypes
    try:
        return not bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return True


class FidoSession:
    def __init__(self):
        from fido2.ctap2 import Ctap2

        dev = find_device()
        if dev is None:
            raise DeviceNotFound("no KeyNex FIDO interface found")
        self._dev = dev
        self.ctap = Ctap2(dev)

    def close(self) -> None:
        try:
            self._dev.close()
        except Exception:
            pass

    def info(self) -> dict:
        i = self.ctap.info
        return {
            "versions": list(i.versions),
            "aaguid": bytes(i.aaguid).hex(),
            "pin_set": bool(i.options.get("clientPin")),
            "resident_keys": bool(i.options.get("rk")),
        }

    def _client_pin(self):
        from fido2.ctap2.pin import ClientPin
        return ClientPin(self.ctap)

    def pin_retries(self) -> int:
        retries, _ = self._client_pin().get_pin_retries()
        return retries

    def set_pin(self, pin: str) -> None:
        self._client_pin().set_pin(pin)

    def change_pin(self, old: str, new: str) -> None:
        self._client_pin().change_pin(old, new)

    def _credman(self, pin: str):
        from fido2.ctap2.credman import CredentialManagement
        from fido2.ctap2.pin import ClientPin

        cp = ClientPin(self.ctap)
        token = cp.get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
        return CredentialManagement(self.ctap, cp.protocol, token)

    def list_passkeys(self, pin: str) -> list[Passkey]:
        from fido2.ctap2.credman import CredentialManagement as CM

        cm = self._credman(pin)
        out: list[Passkey] = []
        for rp in cm.enumerate_rps():
            rp_id = rp[CM.RESULT.RP]["id"]
            rp_hash = rp[CM.RESULT.RP_ID_HASH]
            for cred in cm.enumerate_creds(rp_hash):
                user = cred[CM.RESULT.USER]
                out.append(Passkey(
                    rp_id=rp_id,
                    user_name=user.get("name", ""),
                    user_id=user["id"],
                    credential_id=cred[CM.RESULT.CREDENTIAL_ID]))
        return out

    def delete_passkey(self, pin: str, credential_id: dict) -> None:
        self._credman(pin).delete_cred(credential_id)

    def reset(self) -> None:
        """Wipes all credentials and the PIN. The device only accepts this
        within ~10 s of power-up and requires a button press."""
        self.ctap.reset()
