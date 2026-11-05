"""Minimal BER-TLV encode/decode for PIV and admin-applet payloads."""


def _encode_tag(tag: int) -> bytes:
    return tag.to_bytes((tag.bit_length() + 7) // 8 or 1, "big")


def _encode_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n <= 0xFF:
        return bytes([0x81, n])
    return b"\x82" + n.to_bytes(2, "big")


def build(tag: int, value: bytes) -> bytes:
    return _encode_tag(tag) + _encode_length(len(value)) + value


def parse(data: bytes) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    i = 0
    while i < len(data):
        tag = data[i]
        i += 1
        if tag & 0x1F == 0x1F:  # multi-byte tag
            while True:
                tag = (tag << 8) | data[i]
                i += 1
                if data[i - 1] & 0x80 == 0:
                    break
        length = data[i]
        i += 1
        if length == 0x81:
            length = data[i]
            i += 1
        elif length == 0x82:
            length = int.from_bytes(data[i:i + 2], "big")
            i += 2
        out[tag] = data[i:i + length]
        i += length
    return out
