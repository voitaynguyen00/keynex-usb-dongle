"""PC-SC backend — the zero-setup path on Windows (built-in usbccid class
driver) and Linux. On stock macOS the system CCID driver ignores KeyNex,
so detect.py falls back to the raw-CCID backend there."""

from .base import ApduTransport

_NAME_HINTS = ("keynex", "canokey")

_readers = None
_load_error = None


def _load():
    global _readers, _load_error
    if _readers is None and _load_error is None:
        try:
            from smartcard.System import readers
        except Exception as e:
            _load_error = e
        else:
            _readers = readers


def import_error():
    """The exception pyscard raised on import, or None if it loaded.

    Lets detect.py distinguish "no reader present" from "smart-card support
    itself is broken" (e.g. a PyInstaller build missing smartcard.scard)."""
    _load()
    return _load_error


def find_reader():
    _load()
    if _readers is None:
        return None
    try:
        for r in _readers():
            if any(h in str(r).lower() for h in _NAME_HINTS):
                return r
    except Exception:
        return None
    return None


class PcscTransport(ApduTransport):
    name = "pcsc"

    def __init__(self, reader):
        self.conn = reader.createConnection()
        self.conn.connect()  # pyscard default: shared mode, T=1/T=0 auto

    def transmit(self, capdu: bytes) -> tuple[bytes, int]:
        data, sw1, sw2 = self.conn.transmit(list(capdu))
        return bytes(data), (sw1 << 8) | sw2

    def close(self) -> None:
        try:
            self.conn.disconnect()
        except Exception:
            pass
