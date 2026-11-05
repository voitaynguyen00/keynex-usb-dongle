"""Raw CCID over libusb — the zero-setup backend on stock macOS, whose
bundled smart-card driver allowlist does not include KeyNex (0x1209:0x5070).
Ported from lib/provision_fido_attestation.py."""

import struct

from .base import ApduTransport, DeviceNotFound

VID, PID = 0x1209, 0x5070
CCID_INTERFACE = 0


class RawCcidTransport(ApduTransport):
    name = "raw-ccid"
    read_timeout = 5000  # class-level default; open() also sets it per-instance

    @classmethod
    def open(cls) -> "RawCcidTransport":
        import usb.core
        import usb.util

        dev = usb.core.find(idVendor=VID, idProduct=PID)
        if dev is None:
            raise DeviceNotFound("KeyNex (1209:5070) not found on USB")
        cfg = dev.get_active_configuration()
        intf = cfg[(CCID_INTERFACE, 0)]
        if intf.bInterfaceClass != 0x0B:
            raise DeviceNotFound(
                f"interface {CCID_INTERFACE} is not CCID (class {intf.bInterfaceClass})")

        self = cls.__new__(cls)
        self._dev = dev
        self.ep_out = usb.util.find_descriptor(
            intf, custom_match=lambda e:
            usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT
            and usb.util.endpoint_type(e.bmAttributes) == usb.util.ENDPOINT_TYPE_BULK)
        self.ep_in = usb.util.find_descriptor(
            intf, custom_match=lambda e:
            usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN
            and usb.util.endpoint_type(e.bmAttributes) == usb.util.ENDPOINT_TYPE_BULK)
        usb.util.claim_interface(dev, CCID_INTERFACE)
        self.seq = 0
        self.read_timeout = 5000
        try:
            self._xfer(0x62)  # PC_to_RDR_IccPowerOn -> ATR
        except Exception:
            usb.util.release_interface(dev, CCID_INTERFACE)
            usb.util.dispose_resources(dev)
            raise
        return self

    def _xfer(self, msg_type: int, payload: bytes = b"") -> bytes:
        hdr = struct.pack("<BIBBBBB", msg_type, len(payload), 0, self.seq, 0, 0, 0)
        self.ep_out.write(hdr + payload, timeout=3000)
        while True:
            resp = bytes(self.ep_in.read(64, timeout=self.read_timeout))
            want = struct.unpack("<I", resp[1:5])[0] + 10
            while len(resp) < want:
                resp += bytes(self.ep_in.read(64, timeout=self.read_timeout))
            # CCID time-extension keepalive (ccid.c CCID_TimeExtensionLoop):
            # RDR_TO_PC_DATABLOCK with dwLength=0, same bSeq, bStatus
            # b10xxxxxx (BM_COMMAND_STATUS_TIME_EXTN) — sent every ~1.5 s
            # during long commands (e.g. factory reset's 5-touch wait).
            # Discard it and keep waiting for the real response.
            if resp[0] == 0x80 and (resp[7] & 0xC0) == 0x80:
                continue
            break
        if resp[6] != self.seq:
            raise IOError("CCID sequence mismatch")
        self.seq = (self.seq + 1) & 0xFF
        return resp[10:want]

    def transmit(self, capdu: bytes) -> tuple[bytes, int]:
        r = self._xfer(0x6F, capdu)  # PC_to_RDR_XfrBlock
        if len(r) < 2:
            raise IOError(f"short APDU response: {r.hex()}")
        return r[:-2], (r[-2] << 8) | r[-1]

    def close(self) -> None:
        import usb.util

        try:
            usb.util.release_interface(self._dev, CCID_INTERFACE)
            usb.util.dispose_resources(self._dev)
        except Exception:
            pass
