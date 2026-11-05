from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from keynex_manager.device import certbuild
from keynex_manager.device.piv import ALG_P256


def _device():
    key = ec.generate_private_key(ec.SECP256R1())

    def sign_fn(digest):
        return key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))

    return key.public_key(), sign_fn


def test_self_signed_cert_valid_signature():
    pub, sign_fn = _device()
    cert = certbuild.self_signed_cert(sign_fn, pub, ALG_P256, "KeyNex PIV Test")
    assert cert.subject.rfc4514_string() == "CN=KeyNex PIV Test"
    pub.verify(cert.signature, cert.tbs_certificate_bytes,
               ec.ECDSA(hashes.SHA256()))  # raises on mismatch


def test_csr_valid_and_carries_device_key():
    pub, sign_fn = _device()
    req = certbuild.csr(sign_fn, pub, ALG_P256, "KeyNex PIV Test")
    assert req.is_signature_valid
    assert req.public_key().public_numbers() == pub.public_numbers()
