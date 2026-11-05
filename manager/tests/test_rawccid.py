import struct

from keynex_manager.transport.rawccid import RawCcidTransport


class FakeEndpoints:
    """Simulates the device side of CCID bulk transfers.

    Each rdr_payloads entry corresponds to one host write and is either
    payload bytes (a single normal frame, bStatus=0) or a list of
    (payload, bstatus) tuples for multiple queued frames — e.g. a
    time-extension keepalive followed by the real response. Frames are
    kept as separate buffers so a read never crosses a frame boundary,
    matching USB bulk transfer delimiting."""

    def __init__(self, rdr_payloads):
        self.rdr_payloads = list(rdr_payloads)
        self.written = []
        self._pending = []  # per-frame byte buffers

    # ep_out interface
    def write(self, data, timeout=None):
        self.written.append(bytes(data))
        entry = self.rdr_payloads.pop(0)
        frames = [(entry, 0)] if isinstance(entry, bytes) else entry
        seq = data[6]
        self._pending = [
            struct.pack("<BIBBBBB", 0x80, len(p), 0, seq, bstatus, 0, 0) + p
            for p, bstatus in frames]

    # ep_in interface
    def read(self, size, timeout=None):
        buf = self._pending[0]
        out, rest = buf[:size], buf[size:]
        if rest:
            self._pending[0] = rest
        else:
            self._pending.pop(0)
        return out


def make_transport(rdr_payloads):
    t = RawCcidTransport.__new__(RawCcidTransport)
    fake = FakeEndpoints(rdr_payloads)
    t.ep_out = fake
    t.ep_in = fake
    t.seq = 0
    return t, fake


def test_transmit_parses_sw():
    t, fake = make_transport([b"\x2a\x90\x00"])
    data, sw = t.transmit(b"\x00\x31\x00\x00\x00")
    assert data == b"\x2a" and sw == 0x9000
    # sent one PC_to_RDR_XfrBlock (0x6F) with our APDU as payload
    assert fake.written[0][0] == 0x6F
    assert fake.written[0][10:] == b"\x00\x31\x00\x00\x00"


def test_transmit_multi_packet_response():
    t, _ = make_transport([b"C" * 300 + b"\x90\x00"])
    data, sw = t.transmit(b"\x00\xcb\x3f\xff\x00")
    assert data == b"C" * 300 and sw == 0x9000


def test_sequence_increments():
    t, fake = make_transport([b"\x90\x00", b"\x90\x00"])
    t.transmit(b"\x00\x00\x00\x00\x00")
    t.transmit(b"\x00\x00\x00\x00\x00")
    assert fake.written[0][6] == 0 and fake.written[1][6] == 1


def test_transmit_skips_time_extension_keepalive():
    # During long commands (e.g. factory reset's 5-touch wait) the firmware
    # (ccid.c CCID_TimeExtensionLoop) sends RDR_TO_PC_DATABLOCK frames with
    # dwLength=0, the same bSeq and bStatus=0x80 (BM_COMMAND_STATUS_TIME_EXTN)
    # every ~1.5 s. _xfer must discard them and wait for the real response.
    t, _ = make_transport([[(b"", 0x80), (b"", 0x80), (b"\x2a\x90\x00", 0)]])
    data, sw = t.transmit(b"\x00\x50\x00\x00\x05" + b"RESET" + b"\x00")
    assert data == b"\x2a" and sw == 0x9000
