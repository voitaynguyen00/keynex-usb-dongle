import pytest

from keynex_manager.device.piv import PivSession, DEFAULT_PIN
from keynex_manager.transport.base import ApduError
from conftest import MockTransport

AID = bytes.fromhex("A000000308000010000100")
SELECT = bytes.fromhex("00a40400") + bytes([len(AID)]) + AID + b"\x00"
PAD_PIN = b"123456\xff\xff"


def test_select():
    t = MockTransport([(SELECT, b"", 0x9000)])
    PivSession(t).select()


def test_verify_pin_pads_to_8():
    t = MockTransport([(bytes.fromhex("0020008008") + PAD_PIN + b"\x00", b"", 0x9000)])
    PivSession(t).verify_pin(DEFAULT_PIN)


def test_pin_retries_from_63cx():
    t = MockTransport([(bytes.fromhex("00200080") + b"\x00", b"", 0x63C2)])
    assert PivSession(t).pin_retries() == 2


def test_change_pin():
    t = MockTransport([(bytes.fromhex("0024008010") + PAD_PIN + b"654321\xff\xff" + b"\x00",
                        b"", 0x9000)])
    PivSession(t).change_pin("123456", "654321")


def test_change_puk_uses_p2_81():
    t = MockTransport([(bytes.fromhex("0024008110") + b"12345678" + b"87654321" + b"\x00",
                        b"", 0x9000)])
    PivSession(t).change_puk("12345678", "87654321")


def test_unblock_pin():
    t = MockTransport([(bytes.fromhex("002c008010") + b"12345678" + b"654321\xff\xff" + b"\x00",
                        b"", 0x9000)])
    PivSession(t).unblock_pin("12345678", "654321")


def test_reset():
    t = MockTransport([(bytes.fromhex("00fb0000") + b"\x00", b"", 0x9000)])
    PivSession(t).reset()


def test_block_pin_and_puk_loops_until_blocked():
    wrong_pin = bytes.fromhex("0020008008") + b"\x00" * 8 + b"\x00"
    wrong_unblock = bytes.fromhex("002c008010") + b"\x00" * 16 + b"\x00"
    t = MockTransport([
        (wrong_pin, b"", 0x63C1),
        (wrong_pin, b"", 0x63C0),
        (wrong_unblock, b"", 0x63C1),
        (wrong_unblock, b"", 0x63C0),
    ])
    PivSession(t).block_pin_and_puk()
    assert len(t.sent) == 4
