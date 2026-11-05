import pytest

pytestmark = pytest.mark.hw


def test_find_transport_and_select_admin():
    from keynex_manager.transport.detect import find_transport
    from keynex_manager.transport.base import send_apdu

    t = find_transport()
    try:
        data, sw = send_apdu(t, 0x00, 0xA4, 0x04, 0x00, bytes.fromhex("F000000000"))
        assert sw == 0x9000
    finally:
        t.close()
