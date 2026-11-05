"""APDU transport interface and the send_apdu helper.

All applet clients (admin, PIV) go through send_apdu, which handles:
 - command chaining (CLA | 0x10) for payloads over CHUNK_SIZE bytes — the
   device CCID transport caps one command at ~264 bytes;
 - response chaining via GET RESPONSE on SW 61XX;
 - Le: a 0x00 Le byte is appended to the final APDU only (continuation
   chunks carry none, matching lib/provision_fido_attestation.py).
"""

CHUNK_SIZE = 240
_GET_RESPONSE_INS = 0xC0

_SW_MESSAGES = {
    0x6982: "Security status not satisfied (verify PIN/authenticate first)",
    0x6983: "Blocked (no retries left)",
    0x6985: "Conditions not satisfied",
    0x6a82: "Not found",
    0x6a86: "Wrong P1/P2 parameters",
    0x6700: "Wrong length",
    0x6d00: "Instruction not supported",
}


def describe_sw(sw: int) -> str:
    if (sw & 0xFFF0) == 0x63C0:
        return f"Wrong PIN/PUK — {sw & 0x0F} attempt(s) left"
    return _SW_MESSAGES.get(sw, f"Command failed (SW=0x{sw:04X})")


class ApduError(Exception):
    def __init__(self, sw: int):
        self.sw = sw
        self.message = describe_sw(sw)
        super().__init__(self.message)


class DeviceNotFound(Exception):
    pass


class ApduTransport:
    name = "abstract"

    def transmit(self, capdu: bytes) -> tuple[bytes, int]:
        raise NotImplementedError

    def close(self) -> None:
        pass


def send_apdu(t: ApduTransport, cla: int, ins: int, p1: int, p2: int,
              data: bytes = b"", check: bool = True) -> tuple[bytes, int]:
    chunks = [data[i:i + CHUNK_SIZE] for i in range(0, len(data), CHUNK_SIZE)] or [b""]
    resp, sw = b"", 0x9000
    for i, chunk in enumerate(chunks):
        last = i == len(chunks) - 1
        capdu = bytes([cla | (0x00 if last else 0x10), ins, p1, p2])
        if chunk:
            capdu += bytes([len(chunk)]) + chunk
        if last:
            capdu += b"\x00"
        resp, sw = t.transmit(capdu)
        if not last and sw != 0x9000:
            break

    out = bytearray(resp)
    while (sw >> 8) == 0x61:
        resp, sw = t.transmit(bytes([0x00, _GET_RESPONSE_INS, 0x00, 0x00, sw & 0xFF]))
        out += resp

    if check and sw != 0x9000:
        raise ApduError(sw)
    return bytes(out), sw
