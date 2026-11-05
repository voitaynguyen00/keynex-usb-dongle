"""Build X.509 certificates/CSRs whose signature comes from the device.

cryptography's builders insist on signing with a local private key, so we
sign with a throwaway key of the same curve, extract the TBS bytes, have
the device sign them, and reassemble the outer DER SEQUENCE manually."""

import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .piv import ALG_P256, ALG_P384

# ecdsa-with-SHA256 / ecdsa-with-SHA384 AlgorithmIdentifier DER
_ALG_DER = {
    ALG_P256: bytes.fromhex("300a06082a8648ce3d040302"),
    ALG_P384: bytes.fromhex("300a06082a8648ce3d040303"),
}
_HASH = {ALG_P256: hashes.SHA256, ALG_P384: hashes.SHA384}
_CURVE = {ALG_P256: ec.SECP256R1, ALG_P384: ec.SECP384R1}


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n <= 0xFF:
        return b"\x81" + bytes([n])
    return b"\x82" + n.to_bytes(2, "big")


def _der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _device_sign(sign_fn, alg: int, tbs: bytes) -> bytes:
    h = hashes.Hash(_HASH[alg]())
    h.update(tbs)
    return sign_fn(h.finalize())


def self_signed_cert(sign_fn, public_key, alg: int, subject_cn: str,
                     days: int = 3650) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    ephemeral = ec.generate_private_key(_CURVE[alg]())
    tmp = (x509.CertificateBuilder()
           .subject_name(name).issuer_name(name)
           .public_key(public_key)  # the DEVICE key goes into the TBS
           .serial_number(x509.random_serial_number())
           .not_valid_before(now - datetime.timedelta(days=1))
           .not_valid_after(now + datetime.timedelta(days=days))
           .sign(ephemeral, _HASH[alg]()))
    tbs = tmp.tbs_certificate_bytes
    sig = _device_sign(sign_fn, alg, tbs)
    der = _der(0x30, tbs + _ALG_DER[alg] + _der(0x03, b"\x00" + sig))
    return x509.load_der_x509_certificate(der)


def csr(sign_fn, public_key, alg: int, subject_cn: str) -> x509.CertificateSigningRequest:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    ephemeral = ec.generate_private_key(_CURVE[alg]())
    tmp = (x509.CertificateSigningRequestBuilder()
           .subject_name(name)
           .sign(ephemeral, _HASH[alg]()))
    # The CSR builder embeds the SIGNER's public key; swap the ephemeral
    # SubjectPublicKeyInfo for the device's (same curve => same length).
    eph_spki = ephemeral.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    dev_spki = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    tbs = tmp.tbs_certrequest_bytes.replace(eph_spki, dev_spki)
    sig = _device_sign(sign_fn, alg, tbs)
    der = _der(0x30, tbs + _ALG_DER[alg] + _der(0x03, b"\x00" + sig))
    return x509.load_der_x509_csr(der)
