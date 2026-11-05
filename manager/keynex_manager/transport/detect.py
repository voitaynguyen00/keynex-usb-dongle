import sys
import threading

from .base import ApduTransport, DeviceNotFound
from . import pcsc as _pcsc
from .rawccid import PID, VID, RawCcidTransport

# Serializes transport access process-wide: on raw-CCID a second
# claim_interface on the same USB interface fails outright, and on PC-SC
# shared mode two concurrent applet-select streams on one card interleave.
# One transport open at a time; released when it is closed (see
# find_transport/_wrap_close below).
_transport_lock = threading.Lock()


def _open_pcsc() -> ApduTransport | None:
    reader = _pcsc.find_reader()
    if reader is None:
        return None
    try:
        return _pcsc.PcscTransport(reader)
    except Exception:
        return None


def _open_rawccid() -> ApduTransport:
    return RawCcidTransport.open()


def _wrap_close(t: ApduTransport) -> None:
    """Make t.close() release _transport_lock exactly once, however many
    times close() itself is called."""
    original = t.close
    released = {"done": False}

    def close():
        try:
            original()
        finally:
            if not released["done"]:
                released["done"] = True
                _transport_lock.release()

    t.close = close


def find_transport() -> ApduTransport:
    _transport_lock.acquire()
    try:
        t = _open_pcsc()
        if t is None:
            # Raw CCID exists only for stock macOS, whose bundled smart-card
            # driver allowlist excludes KeyNex. Elsewhere PC-SC is the only
            # sane path: on Windows/Linux libusb would need a driver swap
            # (Zadig/WinUSB) that *detaches* the CCID interface from PC-SC,
            # and its NoBackendError would mask the real problem.
            if sys.platform == "darwin":
                t = _open_rawccid()
            else:
                err = _pcsc.import_error()
                if err is not None:
                    raise DeviceNotFound(
                        f"smart-card support failed to load (pyscard: {err}) "
                        "— reinstall the app")
                raise DeviceNotFound(
                    "no KeyNex smart-card reader found — is the key plugged in?")
        _wrap_close(t)
        return t
    except BaseException:
        _transport_lock.release()
        raise


def _usb_device():
    try:
        import usb.core
        return usb.core.find(idVendor=VID, idProduct=PID)
    except Exception:
        return None


def device_present() -> bool:
    if _pcsc.find_reader() is not None:
        return True
    return _usb_device() is not None


def product_info() -> dict:
    info = {"product": "KeyNex", "vid": VID, "pid": PID}
    dev = _usb_device()
    if dev is not None:
        try:
            if dev.product:
                info["product"] = dev.product
        except Exception:
            pass
    return info
