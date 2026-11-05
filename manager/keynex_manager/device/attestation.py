"""FIDO2 attestation identity management (DEVELOPMENT identities).

Same identity layout as lib/provision_fido_attestation.py: a KeyNex v2
attestation root CA plus a root-signed batch key/cert carrying the FIDO
AAGUID extension. Production provisioning must use per-batch certs from
the real KeyNex CA (docs/plan-prototype-to-product.md §3.3)."""

import datetime
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .admin import AdminApplet

# Must match aaguid[] in patches/canokey-core_keynex_fixes.patch
AAGUID = bytes.fromhex("0076631bd4a0427f57730ec71c9e0279")
AAGUID_OID = x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")

DEFAULT_OUT_DIR = os.path.join(os.path.expanduser("~"), ".keynex", "v2-attestation")


def _paths(out_dir):
    return {
        "root_key": os.path.join(out_dir, "root-key.pem"),
        "root_cert": os.path.join(out_dir, "root-cert.pem"),
        "att_key": os.path.join(out_dir, "att-key.pem"),
        "att_cert_pem": os.path.join(out_dir, "att-cert.pem"),
        "att_cert_der": os.path.join(out_dir, "att-cert.der"),
    }


def identity_exists(out_dir) -> bool:
    p = _paths(out_dir)
    return os.path.exists(p["att_key"]) and os.path.exists(p["att_cert_der"])


def ensure_identity(out_dir):
    """Returns (att_key, att_cert_der, root_cert_der)."""
    p = _paths(out_dir)
    if identity_exists(out_dir):
        with open(p["att_key"], "rb") as f:
            att_key = serialization.load_pem_private_key(f.read(), password=None)
        with open(p["att_cert_der"], "rb") as f:
            att_cert_der = f.read()
        with open(p["root_cert"], "rb") as f:
            root_der = x509.load_pem_x509_certificate(f.read()).public_bytes(
                serialization.Encoding.DER)
        return att_key, att_cert_der, root_der

    os.makedirs(out_dir, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)

    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "KeyNex"),
        x509.NameAttribute(NameOID.COMMON_NAME, "KeyNex v2 Attestation Root CA"),
    ])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name).issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=7300))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False,
            key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False), critical=True)
        .sign(root_key, hashes.SHA256()))

    att_key = ec.generate_private_key(ec.SECP256R1())
    att_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "KeyNex"),
        # OU MUST be exactly this for WebAuthn packed attestation certs
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME,
                           "Authenticator Attestation"),
        x509.NameAttribute(NameOID.COMMON_NAME, "KeyNex v2 Batch 1"),
    ])
    att_cert = (
        x509.CertificateBuilder()
        .subject_name(att_name).issuer_name(root_name)
        .public_key(att_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=7300))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False,
            key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False), critical=True)
        # extnValue is an OCTET STRING holding the 16-byte AAGUID
        .add_extension(x509.UnrecognizedExtension(AAGUID_OID, b"\x04\x10" + AAGUID),
                       critical=False)
        .sign(root_key, hashes.SHA256()))
    att_cert_der = att_cert.public_bytes(serialization.Encoding.DER)

    def _write_key(path, key):
        with open(path, "wb") as f:
            f.write(key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption()))
        os.chmod(path, 0o600)

    _write_key(p["root_key"], root_key)
    with open(p["root_cert"], "wb") as f:
        f.write(root_cert.public_bytes(serialization.Encoding.PEM))
    _write_key(p["att_key"], att_key)
    with open(p["att_cert_pem"], "wb") as f:
        f.write(att_cert.public_bytes(serialization.Encoding.PEM))
    with open(p["att_cert_der"], "wb") as f:
        f.write(att_cert_der)

    return att_key, att_cert_der, root_cert.public_bytes(serialization.Encoding.DER)


def install(transport, admin_pin: str, att_key, att_cert_der: bytes) -> None:
    """Write the attestation key + cert via the admin applet."""
    admin = AdminApplet(transport)
    admin.select()
    admin.verify_pin(admin_pin)
    priv = att_key.private_numbers().private_value.to_bytes(32, "big")
    admin.write_fido_key(priv)
    admin.write_fido_cert(att_cert_der)


def read_installed_cert(pin: str | None) -> "x509.Certificate":
    """Read back the attestation cert actually on the device by making a
    NON-resident dummy credential (requires a button touch)."""
    from fido2.ctap2 import Ctap2
    from .ctap import find_device

    dev = find_device()
    if dev is None:
        raise RuntimeError("no KeyNex FIDO interface found")
    ctap = Ctap2(dev)
    args = dict(
        client_data_hash=os.urandom(32),
        rp={"id": "attestation-check.local", "name": "check"},
        user={"id": b"\x01", "name": "check"},
        key_params=[{"type": "public-key", "alg": -7}],
    )
    if ctap.info.options.get("clientPin"):
        if not pin:
            raise ValueError("device has a FIDO2 PIN — enter it to run this check")
        from fido2.ctap2.pin import ClientPin
        cp = ClientPin(ctap)
        token = cp.get_pin_token(pin, ClientPin.PERMISSION.MAKE_CREDENTIAL,
                                 "attestation-check.local")
        args["pin_uv_param"] = cp.protocol.authenticate(token, args["client_data_hash"])
        args["pin_uv_protocol"] = cp.protocol.VERSION
    att = ctap.make_credential(**args)
    x5c = att.att_stmt["x5c"]
    return x509.load_der_x509_certificate(bytes(x5c[0]))
