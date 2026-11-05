import pytest

from keynex_manager import tlv
from keynex_manager.device.piv import (AuthenticationError, DEFAULT_MGMT_KEY,
                                       PivSession)
from conftest import MockTransport

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:
    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes


def _enc(key, block):
    e = Cipher(TripleDES(key), modes.ECB()).encryptor()
    return e.update(block) + e.finalize()


def _script(key, challenge, card_response):
    witness_plain = bytes(range(8))
    witness_enc = _enc(key, witness_plain)
    step1_cmd = bytes.fromhex("0087039b04") + tlv.build(0x7C, tlv.build(0x80, b"")) + b"\x00"
    step1_resp = tlv.build(0x7C, tlv.build(0x80, witness_enc))
    step2_payload = tlv.build(0x7C, tlv.build(0x80, witness_plain)
                              + tlv.build(0x81, challenge) + tlv.build(0x82, b""))
    step2_cmd = bytes.fromhex("0087039b") + bytes([len(step2_payload)]) + step2_payload + b"\x00"
    step2_resp = tlv.build(0x7C, tlv.build(0x82, card_response))
    return [(step1_cmd, step1_resp, 0x9000), (step2_cmd, step2_resp, 0x9000)]


def test_mutual_auth_success():
    challenge = b"\x11" * 8
    t = MockTransport(_script(DEFAULT_MGMT_KEY, challenge,
                              _enc(DEFAULT_MGMT_KEY, challenge)))
    PivSession(t).authenticate(DEFAULT_MGMT_KEY, challenge=challenge)


def test_mutual_auth_bad_card_response_raises():
    challenge = b"\x11" * 8
    t = MockTransport(_script(DEFAULT_MGMT_KEY, challenge, b"\x00" * 8))
    with pytest.raises(AuthenticationError):
        PivSession(t).authenticate(DEFAULT_MGMT_KEY, challenge=challenge)
