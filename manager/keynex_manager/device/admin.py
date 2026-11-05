"""Client for the canokey admin applet (AID F000000000).

INS constants mirror lib/canokey-core/include/admin.h. Write operations
(resets, config, attestation writes) require verify_pin() first — the
firmware tracks validation per selected session."""

from dataclasses import dataclass

from ..transport.base import ApduTransport, send_apdu

AID = bytes.fromhex("F000000000")

_INS_WRITE_FIDO_KEY = 0x01
_INS_WRITE_FIDO_CERT = 0x02
_INS_RESET_OPENPGP = 0x03
_INS_RESET_PIV = 0x04
_INS_RESET_OATH = 0x05
_INS_RESET_CTAP = 0x09
_INS_RESET_PASS = 0x13
_INS_VERIFY = 0x20
_INS_CHANGE_PIN = 0x21
_INS_WRITE_SN = 0x30
_INS_READ_VERSION = 0x31
_INS_READ_SN = 0x32
_INS_FLASH_USAGE = 0x41
_INS_READ_CONFIG = 0x42

_FEATURE_PASS = 0x01
_FEATURE_OPENPGP_CCID = 0x02
_FEATURE_PIV_CCID = 0x08
_FEATURE_WEBAUTHN = 0x20


@dataclass
class DeviceConfig:
    led_normally_on: bool
    ndef_read_only: bool
    ndef_enabled: bool
    webusb_landing: bool
    features: int

    @property
    def piv_enabled(self) -> bool:
        return bool(self.features & _FEATURE_PIV_CCID)

    @property
    def webauthn_enabled(self) -> bool:
        return bool(self.features & _FEATURE_WEBAUTHN)

    @property
    def openpgp_enabled(self) -> bool:
        return bool(self.features & _FEATURE_OPENPGP_CCID)

    @property
    def pass_enabled(self) -> bool:
        return bool(self.features & _FEATURE_PASS)


class AdminApplet:
    def __init__(self, transport: ApduTransport):
        self.t = transport

    def select(self) -> None:
        send_apdu(self.t, 0x00, 0xA4, 0x04, 0x00, AID)

    def version(self) -> str:
        data, _ = send_apdu(self.t, 0x00, _INS_READ_VERSION, 0x00, 0x00)
        return data.decode(errors="replace")

    def hw_variant(self) -> str:
        data, _ = send_apdu(self.t, 0x00, _INS_READ_VERSION, 0x01, 0x00)
        return data.decode(errors="replace")

    def core_commit(self) -> str:
        data, _ = send_apdu(self.t, 0x00, _INS_READ_VERSION, 0x02, 0x00)
        return data.decode(errors="replace")

    def sn(self) -> str:
        data, _ = send_apdu(self.t, 0x00, _INS_READ_SN, 0x00, 0x00)
        return data.hex().upper()

    def flash_usage(self) -> tuple[int, int]:
        data, _ = send_apdu(self.t, 0x00, _INS_FLASH_USAGE, 0x00, 0x00)
        return data[0], data[1]

    def read_config(self) -> DeviceConfig:
        d, _ = send_apdu(self.t, 0x00, _INS_READ_CONFIG, 0x00, 0x00)
        return DeviceConfig(
            led_normally_on=bool(d[0]), ndef_read_only=bool(d[2]),
            ndef_enabled=bool(d[3]), webusb_landing=bool(d[4]), features=d[5])

    def verify_pin(self, pin: str) -> None:
        send_apdu(self.t, 0x00, _INS_VERIFY, 0x00, 0x00, pin.encode())

    def pin_retries(self) -> int | None:
        _, sw = send_apdu(self.t, 0x00, _INS_VERIFY, 0x00, 0x00, check=False)
        if sw == 0x9000:
            return None
        if (sw & 0xFFF0) == 0x63C0:
            return sw & 0x0F
        return 0

    def change_pin(self, new_pin: str) -> None:
        send_apdu(self.t, 0x00, _INS_CHANGE_PIN, 0x00, 0x00, new_pin.encode())

    def reset_ctap(self) -> None:
        send_apdu(self.t, 0x00, _INS_RESET_CTAP, 0x00, 0x00)

    def reset_piv(self) -> None:
        send_apdu(self.t, 0x00, _INS_RESET_PIV, 0x00, 0x00)

    def reset_openpgp(self) -> None:
        send_apdu(self.t, 0x00, _INS_RESET_OPENPGP, 0x00, 0x00)

    def reset_oath(self) -> None:
        send_apdu(self.t, 0x00, _INS_RESET_OATH, 0x00, 0x00)

    def reset_pass(self) -> None:
        send_apdu(self.t, 0x00, _INS_RESET_PASS, 0x00, 0x00)

    def write_sn(self, sn: bytes) -> None:
        send_apdu(self.t, 0x00, _INS_WRITE_SN, 0x00, 0x00, sn)

    def write_fido_key(self, priv: bytes) -> None:
        send_apdu(self.t, 0x00, _INS_WRITE_FIDO_KEY, 0x00, 0x00, priv)

    def write_fido_cert(self, der: bytes) -> None:
        send_apdu(self.t, 0x00, _INS_WRITE_FIDO_CERT, 0x00, 0x00, der)
