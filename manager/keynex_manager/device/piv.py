"""In-house PIV client (NIST SP 800-73-4 + KeyNex's Yubico-compatible
extension INS). No yubikit dependency by design."""

import os

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from .. import tlv
from ..transport.base import ApduTransport, ApduError, send_apdu

AID = bytes.fromhex("A000000308000010000100")

SLOTS = {
    0x9A: "Authentication (9A)",
    0x9C: "Digital Signature (9C)",
    0x9D: "Key Management (9D)",
    0x9E: "Card Authentication (9E)",
}
# PIV data-object IDs holding each slot's certificate
CERT_OBJECTS = {
    0x9A: bytes.fromhex("5FC105"),
    0x9C: bytes.fromhex("5FC10A"),
    0x9D: bytes.fromhex("5FC10B"),
    0x9E: bytes.fromhex("5FC101"),
}

DEFAULT_PIN = "123456"
DEFAULT_PUK = "12345678"
DEFAULT_MGMT_KEY = bytes.fromhex(
    "010203040506070801020304050607080102030405060708")

ALG_TDEA = 0x03
ALG_P256 = 0x11
ALG_P384 = 0x14

_INS_VERIFY = 0x20
_INS_CHANGE_REFERENCE = 0x24
_INS_RESET_RETRY = 0x2C
_INS_GENERATE = 0x47
_INS_GENERAL_AUTH = 0x87
_INS_GET_DATA = 0xCB
_INS_PUT_DATA = 0xDB
_INS_GET_SERIAL = 0xF8
_INS_RESET = 0xFB
_INS_GET_VERSION = 0xFD


class AuthenticationError(Exception):
    pass


def _tdes_ecb(key: bytes):
    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    except ImportError:  # cryptography < 43
        from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
    from cryptography.hazmat.primitives.ciphers import Cipher, modes
    return Cipher(TripleDES(key), modes.ECB())


class PivSession:
    def __init__(self, transport: ApduTransport):
        self.t = transport

    @staticmethod
    def _pad(pin: str) -> bytes:
        raw = pin.encode()
        if not 1 <= len(raw) <= 8:
            raise ValueError("PIN/PUK must be 1-8 characters")
        return raw + b"\xff" * (8 - len(raw))

    def select(self) -> None:
        send_apdu(self.t, 0x00, 0xA4, 0x04, 0x00, AID)

    def version(self) -> str:
        data, _ = send_apdu(self.t, 0x00, _INS_GET_VERSION, 0x00, 0x00)
        return ".".join(str(b) for b in data)

    def serial(self) -> int:
        data, _ = send_apdu(self.t, 0x00, _INS_GET_SERIAL, 0x00, 0x00)
        return int.from_bytes(data, "big")

    # --- PIN / PUK -------------------------------------------------------
    def verify_pin(self, pin: str) -> None:
        send_apdu(self.t, 0x00, _INS_VERIFY, 0x00, 0x80, self._pad(pin))

    def pin_retries(self) -> int | None:
        """None means the PIN is already validated for this session."""
        _, sw = send_apdu(self.t, 0x00, _INS_VERIFY, 0x00, 0x80, check=False)
        if sw == 0x9000:
            return None
        if (sw & 0xFFF0) == 0x63C0:
            return sw & 0x0F
        return 0

    def change_pin(self, old: str, new: str) -> None:
        send_apdu(self.t, 0x00, _INS_CHANGE_REFERENCE, 0x00, 0x80,
                  self._pad(old) + self._pad(new))

    def change_puk(self, old: str, new: str) -> None:
        send_apdu(self.t, 0x00, _INS_CHANGE_REFERENCE, 0x00, 0x81,
                  self._pad(old) + self._pad(new))

    def unblock_pin(self, puk: str, new_pin: str) -> None:
        send_apdu(self.t, 0x00, _INS_RESET_RETRY, 0x00, 0x80,
                  self._pad(puk) + self._pad(new_pin))

    def authenticate(self, key: bytes = DEFAULT_MGMT_KEY,
                     challenge: bytes | None = None) -> None:
        """3DES mutual auth against the 9B management key (piv.c cases 4+5)."""
        cipher = _tdes_ecb(key)
        resp, _ = send_apdu(self.t, 0x00, _INS_GENERAL_AUTH, ALG_TDEA, 0x9B,
                            tlv.build(0x7C, tlv.build(0x80, b"")))
        witness_enc = tlv.parse(tlv.parse(resp)[0x7C])[0x80]
        d = cipher.decryptor()
        witness = d.update(witness_enc) + d.finalize()

        if challenge is None:
            challenge = os.urandom(8)
        payload = tlv.build(0x7C, tlv.build(0x80, witness)
                            + tlv.build(0x81, challenge) + tlv.build(0x82, b""))
        resp, _ = send_apdu(self.t, 0x00, _INS_GENERAL_AUTH, ALG_TDEA, 0x9B, payload)
        e = cipher.encryptor()
        expected = e.update(challenge) + e.finalize()
        if tlv.parse(tlv.parse(resp)[0x7C]).get(0x82) != expected:
            raise AuthenticationError("card failed mutual authentication")

    # --- keys and certificates ------------------------------------------
    def generate_key(self, slot: int, alg: int) -> "ec.EllipticCurvePublicKey":
        """Generate a keypair on-device. Requires authenticate() first."""
        data = tlv.build(0xAC, tlv.build(0x80, bytes([alg])))
        resp, _ = send_apdu(self.t, 0x00, _INS_GENERATE, 0x00, slot, data)
        point = tlv.parse(tlv.parse(resp)[0x7F49])[0x86]
        curve = ec.SECP256R1() if alg == ALG_P256 else ec.SECP384R1()
        return ec.EllipticCurvePublicKey.from_encoded_point(curve, point)

    def sign(self, slot: int, alg: int, digest: bytes) -> bytes:
        """ECDSA-sign a precomputed digest with the slot key (needs PIN)."""
        payload = tlv.build(0x7C, tlv.build(0x82, b"") + tlv.build(0x81, digest))
        resp, _ = send_apdu(self.t, 0x00, _INS_GENERAL_AUTH, alg, slot, payload)
        return tlv.parse(tlv.parse(resp)[0x7C])[0x82]

    def get_certificate(self, slot: int) -> "x509.Certificate | None":
        data = tlv.build(0x5C, CERT_OBJECTS[slot])
        try:
            resp, _ = send_apdu(self.t, 0x00, _INS_GET_DATA, 0x3F, 0xFF, data)
        except ApduError as e:
            if e.sw == 0x6A82:  # data object not found
                return None
            raise
        der = tlv.parse(tlv.parse(resp)[0x53])[0x70]
        return x509.load_der_x509_certificate(der)

    def put_certificate(self, slot: int, der: bytes) -> None:
        """Store a certificate. Requires authenticate() first."""
        inner = (tlv.build(0x70, der) + tlv.build(0x71, b"\x00")
                 + tlv.build(0xFE, b""))
        data = tlv.build(0x5C, CERT_OBJECTS[slot]) + tlv.build(0x53, inner)
        send_apdu(self.t, 0x00, _INS_PUT_DATA, 0x3F, 0xFF, data)

    # --- reset -----------------------------------------------------------
    def reset(self) -> None:
        """Firmware requires PIN and PUK retry counters both at 0."""
        send_apdu(self.t, 0x00, _INS_RESET, 0x00, 0x00)

    def block_pin_and_puk(self) -> None:
        wrong = b"\x00" * 8
        for _ in range(16):
            _, sw = send_apdu(self.t, 0x00, _INS_VERIFY, 0x00, 0x80, wrong,
                              check=False)
            if (sw & 0xFFF0) != 0x63C0 or sw == 0x63C0:
                break
        for _ in range(16):
            _, sw = send_apdu(self.t, 0x00, _INS_RESET_RETRY, 0x00, 0x80,
                              wrong + wrong, check=False)
            if (sw & 0xFFF0) != 0x63C0 or sw == 0x63C0:
                break
