from keynex_manager import tlv


def test_build_short():
    assert tlv.build(0x80, b"\x01\x02") == b"\x80\x02\x01\x02"


def test_build_empty():
    assert tlv.build(0x80, b"") == b"\x80\x00"


def test_build_long_length_81():
    out = tlv.build(0x70, b"\xaa" * 200)
    assert out[:3] == b"\x70\x81\xc8"


def test_build_long_length_82():
    out = tlv.build(0x70, b"\xaa" * 600)
    assert out[:4] == b"\x70\x82\x02\x58"


def test_build_multibyte_tag():
    assert tlv.build(0x7F49, b"\x01") == b"\x7f\x49\x01\x01"
    assert tlv.build(0x5FC105, b"") == b"\x5f\xc1\x05\x00"


def test_parse_roundtrip():
    data = tlv.build(0x80, b"abc") + tlv.build(0x7F49, b"\x01\x02")
    parsed = tlv.parse(data)
    assert parsed == {0x80: b"abc", 0x7F49: b"\x01\x02"}


def test_parse_long_length():
    inner = b"\xbb" * 300
    parsed = tlv.parse(tlv.build(0x53, inner))
    assert parsed[0x53] == inner
