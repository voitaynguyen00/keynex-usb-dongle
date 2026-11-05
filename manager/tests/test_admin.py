import pytest

from keynex_manager.device.admin import AdminApplet
from keynex_manager.transport.base import ApduError
from conftest import MockTransport

AID = bytes.fromhex("F000000000")
SELECT = bytes.fromhex("00a4040005") + AID + b"\x00"


def test_select_and_version():
    t = MockTransport([
        (SELECT, b"", 0x9000),
        (bytes.fromhex("00310000") + b"\x00", b"2.0.2", 0x9000),
    ])
    a = AdminApplet(t)
    a.select()
    assert a.version() == "2.0.2"


def test_sn():
    t = MockTransport([(bytes.fromhex("00320000") + b"\x00", bytes.fromhex("00c0ffee"), 0x9000)])
    assert AdminApplet(t).sn() == "00C0FFEE"


def test_flash_usage():
    t = MockTransport([(bytes.fromhex("00410000") + b"\x00", bytes([37, 128]), 0x9000)])
    assert AdminApplet(t).flash_usage() == (37, 128)


def test_read_config():
    # led=1, reserved, ndef_ro=0, ndef_en=1, webusb=0, features: PIV|WEBAUTHN = 0x28
    t = MockTransport([(bytes.fromhex("00420000") + b"\x00",
                        bytes([1, 0, 0, 1, 0, 0x28]), 0x9000)])
    cfg = AdminApplet(t).read_config()
    assert cfg.led_normally_on and cfg.ndef_enabled and not cfg.webusb_landing
    assert cfg.piv_enabled and cfg.webauthn_enabled and not cfg.openpgp_enabled


def test_verify_pin_wrong_raises_with_sw():
    t = MockTransport([(bytes.fromhex("0020000006") + b"654321" + b"\x00", b"", 0x63C4)])
    with pytest.raises(ApduError) as ei:
        AdminApplet(t).verify_pin("654321")
    assert ei.value.sw == 0x63C4


def test_pin_retries():
    t = MockTransport([(bytes.fromhex("00200000") + b"\x00", b"", 0x63C3)])
    assert AdminApplet(t).pin_retries() == 3


def test_change_pin_sends_new_pin():
    # CHANGE_PIN (INS 0x21) carries only the NEW pin; the current PIN is
    # proven by a preceding VERIFY (firmware gates on pin.is_validated).
    t = MockTransport([(bytes.fromhex("0021000009") + b"newpin123" + b"\x00", b"", 0x9000)])
    AdminApplet(t).change_pin("newpin123")


def test_per_applet_resets():
    # FIDO2=0x09, PIV=0x04, OATH=0x05, OpenPGP=0x03, Pass=0x13; all no-data,
    # admin-PIN gated (verified separately), no strong-presence touch.
    t = MockTransport([
        (bytes.fromhex("00090000") + b"\x00", b"", 0x9000),
        (bytes.fromhex("00040000") + b"\x00", b"", 0x9000),
        (bytes.fromhex("00050000") + b"\x00", b"", 0x9000),
        (bytes.fromhex("00030000") + b"\x00", b"", 0x9000),
        (bytes.fromhex("00130000") + b"\x00", b"", 0x9000),
    ])
    a = AdminApplet(t)
    a.reset_ctap()
    a.reset_piv()
    a.reset_oath()
    a.reset_openpgp()
    a.reset_pass()


def test_write_fido_cert_chunks():
    der = bytes(300)
    t = MockTransport([
        (bytes([0x10, 0x02, 0, 0, 240]) + der[:240], b"", 0x9000),
        (bytes([0x00, 0x02, 0, 0, 60]) + der[240:] + b"\x00", b"", 0x9000),
    ])
    AdminApplet(t).write_fido_cert(der)
