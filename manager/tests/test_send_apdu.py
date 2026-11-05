import pytest

from keynex_manager.transport.base import ApduError, send_apdu
from conftest import MockTransport


def test_simple_command_appends_le():
    t = MockTransport([(bytes.fromhex("00310000") + b"\x00", b"2.0.2", 0x9000)])
    data, sw = send_apdu(t, 0x00, 0x31, 0x00, 0x00)
    assert data == b"2.0.2" and sw == 0x9000


def test_command_with_data():
    t = MockTransport([(bytes.fromhex("0020000006") + b"123456" + b"\x00", b"", 0x9000)])
    data, _ = send_apdu(t, 0x00, 0x20, 0x00, 0x00, b"123456")
    assert data == b""


def test_error_raises():
    t = MockTransport([(bytes.fromhex("00200000") + b"\x00", b"", 0x63C5)])
    with pytest.raises(ApduError) as ei:
        send_apdu(t, 0x00, 0x20, 0x00, 0x00)
    assert ei.value.sw == 0x63C5


def test_error_no_check_returns_sw():
    t = MockTransport([(bytes.fromhex("00200000") + b"\x00", b"", 0x63C5)])
    _, sw = send_apdu(t, 0x00, 0x20, 0x00, 0x00, check=False)
    assert sw == 0x63C5


def test_command_chaining_over_240_bytes():
    payload = bytes(range(256)) + bytes(range(256))  # 512 bytes -> 240+240+32
    chunks = [payload[0:240], payload[240:480], payload[480:512]]
    t = MockTransport([
        (bytes([0x10, 0x02, 0, 0, 240]) + chunks[0], b"", 0x9000),
        (bytes([0x10, 0x02, 0, 0, 240]) + chunks[1], b"", 0x9000),
        (bytes([0x00, 0x02, 0, 0, 32]) + chunks[2] + b"\x00", b"", 0x9000),
    ])
    send_apdu(t, 0x00, 0x02, 0x00, 0x00, payload)
    assert len(t.sent) == 3


def test_get_response_chaining():
    t = MockTransport([
        (bytes.fromhex("00cb3fff05") + bytes.fromhex("5c035fc105") + b"\x00",
         b"A" * 256, 0x6180),
        (bytes.fromhex("00c0000080"), b"B" * 128, 0x9000),
    ])
    data, sw = send_apdu(t, 0x00, 0xCB, 0x3F, 0xFF, bytes.fromhex("5c035fc105"))
    assert data == b"A" * 256 + b"B" * 128 and sw == 0x9000
