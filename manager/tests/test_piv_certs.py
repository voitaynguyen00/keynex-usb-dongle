import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from keynex_manager import tlv
from keynex_manager.device.piv import ALG_P256, PivSession
from conftest import MockTransport


def _self_signed_der():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(__import__("cryptography.hazmat.primitives.serialization",
                                        fromlist=["Encoding"]).Encoding.DER)


def test_generate_key_parses_point():
    key = ec.generate_private_key(ec.SECP256R1())
    point = key.public_key().public_bytes(
        __import__("cryptography.hazmat.primitives.serialization",
                   fromlist=["Encoding"]).Encoding.X962,
        __import__("cryptography.hazmat.primitives.serialization",
                   fromlist=["PublicFormat"]).PublicFormat.UncompressedPoint)
    resp = tlv.build(0x7F49, tlv.build(0x86, point))
    cmd = bytes.fromhex("0047009a05") + tlv.build(0xAC, tlv.build(0x80, bytes([ALG_P256]))) + b"\x00"
    t = MockTransport([(cmd, resp, 0x9000)])
    pub = PivSession(t).generate_key(0x9A, ALG_P256)
    assert isinstance(pub, ec.EllipticCurvePublicKey)


def test_sign_roundtrip_tlv():
    digest = bytes(32)
    payload = tlv.build(0x7C, tlv.build(0x82, b"") + tlv.build(0x81, digest))
    cmd = bytes([0x00, 0x87, ALG_P256, 0x9A, len(payload)]) + payload + b"\x00"
    t = MockTransport([(cmd, tlv.build(0x7C, tlv.build(0x82, b"\x30\x06\x02\x01\x01\x02\x01\x01")), 0x9000)])
    sig = PivSession(t).sign(0x9A, ALG_P256, digest)
    assert sig.startswith(b"\x30")


def test_get_certificate_none_when_missing():
    cmd = bytes.fromhex("00cb3fff05") + tlv.build(0x5C, bytes.fromhex("5FC105")) + b"\x00"
    t = MockTransport([(cmd, b"", 0x6A82)])
    assert PivSession(t).get_certificate(0x9A) is None


def test_get_certificate_parses_der():
    der = _self_signed_der()
    obj = tlv.build(0x53, tlv.build(0x70, der) + tlv.build(0x71, b"\x00") + tlv.build(0xFE, b""))
    cmd = bytes.fromhex("00cb3fff05") + tlv.build(0x5C, bytes.fromhex("5FC105")) + b"\x00"
    t = MockTransport([(cmd, obj, 0x9000)])
    cert = PivSession(t).get_certificate(0x9A)
    assert cert.subject.rfc4514_string() == "CN=test"


def test_put_certificate_builds_object():
    der = b"\xde\xad" * 10
    inner = tlv.build(0x70, der) + tlv.build(0x71, b"\x00") + tlv.build(0xFE, b"")
    data = tlv.build(0x5C, bytes.fromhex("5FC105")) + tlv.build(0x53, inner)
    cmd = bytes([0x00, 0xDB, 0x3F, 0xFF, len(data)]) + data + b"\x00"
    t = MockTransport([(cmd, b"", 0x9000)])
    PivSession(t).put_certificate(0x9A, der)
