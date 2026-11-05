#!/usr/bin/env python3
"""Provision the KeyNex FIDO2 attestation key + certificate.

After a littlefs wipe (or on a fresh device) the CTAP applet has no
attestation private key (KEY_ATTR on CTAP_CERT_FILE) and no certificate
body, so every makeCredential fails at sign_with_device_key() with
CTAP2_ERR_UNHANDLED_REQUEST (0xF1). This tool:

  1. generates (or reuses) the v2 attestation identity under
     keys/v2-attestation/ — the same layout lib/provision-attestation.sh
     defines: root-key.pem / root-cert.pem (KeyNex v2 Attestation Root CA)
     and att-key.pem / att-cert.der (root-signed batch key + cert carrying
     the FIDO AAGUID extension).
  2. installs the batch key + cert via the canokey admin applet
     (ADMIN_INS_WRITE_FIDO_PRIVATE_KEY / ADMIN_INS_WRITE_FIDO_CERT).

Transport: raw CCID over libusb (pyusb). lib/provision-attestation.sh uses
opensc-tool/PC-SC, which cannot see KeyNex on macOS (the bundled libccid
driver only claims allowlisted VID:PIDs), and it sends the cert as a single
extended APDU that exceeds the CCID transport's ~264-byte command buffer.
This tool talks CCID directly over libusb and chunks the cert write
(CLA 0x10 continuation chunks), which the device accepts.

Deps: pip install pyusb cryptography   (plus Homebrew libusb on macOS)

NOTE: this is still a DEVELOPMENT identity — production provisioning must
use per-batch certs from the real KeyNex attestation CA (see
docs/plan-prototype-to-product.md §3.3).
"""

import base64
import datetime
import os
import struct
import sys

import usb.core
import usb.util
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

VID, PID = 0x1209, 0x5070
CCID_INTERFACE = 0

# Must match aaguid[] in patches/canokey-core_keynex_fixes.patch and
# docs/keynex-metadata-statement.json
AAGUID = bytes.fromhex("0076631bd4a0427f57730ec71c9e0279")
# id-fido-gen-ce-aaguid
AAGUID_OID = x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")

ADMIN_AID = bytes.fromhex("F000000000")
ADMIN_PIN = os.environ.get("KEYNEX_ADMIN_PIN", "123456").encode()
INS_WRITE_FIDO_PRIVATE_KEY = 0x01
INS_WRITE_FIDO_CERT = 0x02
INS_VERIFY = 0x20

# v2 attestation identity — same layout lib/provision-attestation.sh creates:
# a KeyNex v2 root CA plus a root-signed per-batch attestation key/cert.
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(REPO_ROOT, "keys", "v2-attestation")
ROOT_KEY_PATH = os.path.join(OUT_DIR, "root-key.pem")
ROOT_CERT_PATH = os.path.join(OUT_DIR, "root-cert.pem")
ATT_KEY_PATH = os.path.join(OUT_DIR, "att-key.pem")
ATT_CERT_PEM_PATH = os.path.join(OUT_DIR, "att-cert.pem")
ATT_CERT_DER_PATH = os.path.join(OUT_DIR, "att-cert.der")


def _write_key(path, key):
    with open(path, "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))


def load_or_create_identity():
    """Returns (att_key, att_cert_der, root_cert_der)."""
    if os.path.exists(ATT_KEY_PATH) and os.path.exists(ATT_CERT_DER_PATH):
        with open(ATT_KEY_PATH, "rb") as f:
            att_key = serialization.load_pem_private_key(f.read(),
                                                         password=None)
        with open(ATT_CERT_DER_PATH, "rb") as f:
            att_cert_der = f.read()
        with open(ROOT_CERT_PATH, "rb") as f:
            root_cert_der = x509.load_pem_x509_certificate(
                f.read()).public_bytes(serialization.Encoding.DER)
        print(f"reusing v2 identity in {OUT_DIR} "
              "(delete the dir to regenerate)")
        return att_key, att_cert_der, root_cert_der

    os.makedirs(OUT_DIR, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)

    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "KeyNex"),
        x509.NameAttribute(NameOID.COMMON_NAME,
                           "KeyNex v2 Attestation Root CA"),
    ])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name).issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=7300))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0),
                       critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False,
            key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False), critical=True)
        .sign(root_key, hashes.SHA256())
    )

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
        .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                       critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False,
            key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False), critical=True)
        # extnValue is an OCTET STRING holding the 16-byte AAGUID; DER-encode
        # the inner OCTET STRING by hand (04 10 || aaguid).
        .add_extension(
            x509.UnrecognizedExtension(AAGUID_OID, b"\x04\x10" + AAGUID),
            critical=False)
        .sign(root_key, hashes.SHA256())
    )
    att_cert_der = att_cert.public_bytes(serialization.Encoding.DER)

    _write_key(ROOT_KEY_PATH, root_key)
    with open(ROOT_CERT_PATH, "wb") as f:
        f.write(root_cert.public_bytes(serialization.Encoding.PEM))
    _write_key(ATT_KEY_PATH, att_key)
    with open(ATT_CERT_PEM_PATH, "wb") as f:
        f.write(att_cert.public_bytes(serialization.Encoding.PEM))
    with open(ATT_CERT_DER_PATH, "wb") as f:
        f.write(att_cert_der)
    print(f"generated v2 identity in {OUT_DIR} "
          f"({len(att_cert_der)} byte batch cert)")
    return att_key, att_cert_der, root_cert.public_bytes(
        serialization.Encoding.DER)


class Ccid:
    """Minimal CCID (PC_to_RDR) host over libusb bulk endpoints."""

    def __init__(self):
        self.dev = usb.core.find(idVendor=VID, idProduct=PID)
        if self.dev is None:
            sys.exit("KeyNex (1209:5070) not found on USB")
        cfg = self.dev.get_active_configuration()
        intf = cfg[(CCID_INTERFACE, 0)]
        if intf.bInterfaceClass != 0x0B:
            sys.exit(f"interface {CCID_INTERFACE} is not CCID "
                     f"(class {intf.bInterfaceClass})")
        self.ep_out = usb.util.find_descriptor(
            intf, custom_match=lambda e:
            usb.util.endpoint_direction(e.bEndpointAddress)
            == usb.util.ENDPOINT_OUT
            and usb.util.endpoint_type(e.bmAttributes)
            == usb.util.ENDPOINT_TYPE_BULK)
        self.ep_in = usb.util.find_descriptor(
            intf, custom_match=lambda e:
            usb.util.endpoint_direction(e.bEndpointAddress)
            == usb.util.ENDPOINT_IN
            and usb.util.endpoint_type(e.bmAttributes)
            == usb.util.ENDPOINT_TYPE_BULK)
        usb.util.claim_interface(self.dev, CCID_INTERFACE)
        self.seq = 0

    def _xfer(self, msg_type: int, payload: bytes = b"") -> bytes:
        hdr = struct.pack("<BIBBBBB", msg_type, len(payload), 0, self.seq,
                          0, 0, 0)
        self.ep_out.write(hdr + payload, timeout=3000)
        # responses may span multiple 64-byte bulk packets
        resp = bytes(self.ep_in.read(64, timeout=5000))
        want = struct.unpack("<I", resp[1:5])[0] + 10
        while len(resp) < want:
            resp += bytes(self.ep_in.read(64, timeout=5000))
        assert resp[6] == self.seq, "CCID sequence mismatch"
        self.seq = (self.seq + 1) & 0xFF
        return resp[10:want]

    def power_on(self) -> bytes:
        return self._xfer(0x62)  # PC_to_RDR_IccPowerOn -> ATR

    def apdu(self, capdu: bytes) -> tuple[bytes, int]:
        r = self._xfer(0x6F, capdu)  # PC_to_RDR_XfrBlock
        if len(r) < 2:
            sys.exit(f"short APDU response: {r.hex()}")
        return r[:-2], (r[-2] << 8) | r[-1]


class PcscCcid:
    """Same .apdu() contract as Ccid, but over PC/SC (used when macOS's
    smart-card stack has claimed the CCID interface — libusb then gets
    'Access denied' and raw CCID is impossible)."""

    def __init__(self, reader):
        self.conn = reader.createConnection()
        self.conn.connect()

    def power_on(self) -> bytes:
        return bytes(self.conn.getATR())

    def apdu(self, capdu: bytes) -> tuple[bytes, int]:
        data, sw1, sw2 = self.conn.transmit(list(capdu))
        return bytes(data), (sw1 << 8) | sw2


def open_transport():
    try:
        from smartcard.System import readers
        for reader in readers():
            if "keynex" in str(reader).lower():
                print(f"using PC/SC reader: {reader}")
                return PcscCcid(reader)
    except Exception:
        pass
    print("using raw CCID over libusb")
    return Ccid()


def check(name: str, sw: int):
    status = "OK" if sw == 0x9000 else f"FAILED (SW={sw:04X})"
    print(f"  {name}: {status}")
    if sw != 0x9000:
        sys.exit(1)


def main():
    key, cert_der, root_cert_der = load_or_create_identity()
    priv = key.private_numbers().private_value.to_bytes(32, "big")

    ccid = open_transport()
    atr = ccid.power_on()
    print(f"ATR: {atr.hex()}")

    _, sw = ccid.apdu(bytes([0x00, 0xA4, 0x04, 0x00, len(ADMIN_AID)])
                      + ADMIN_AID)
    check("SELECT admin applet", sw)

    _, sw = ccid.apdu(bytes([0x00, INS_VERIFY, 0x00, 0x00, len(ADMIN_PIN)])
                      + ADMIN_PIN)
    check("VERIFY admin PIN", sw)

    _, sw = ccid.apdu(bytes([0x00, INS_WRITE_FIDO_PRIVATE_KEY, 0x00, 0x00,
                             len(priv)]) + priv)
    check("WRITE_FIDO_PRIVATE_KEY", sw)

    # The CCID transport caps a command at ~APDU_BUFFER_SIZE bytes, so send
    # the cert in short-APDU chunks: CLA 0x10 = more chunks follow, CLA 0x00
    # = last chunk (ctap_install_cert appends while chaining is active).
    CHUNK = 240
    chunks = [cert_der[i:i + CHUNK] for i in range(0, len(cert_der), CHUNK)]
    for i, chunk in enumerate(chunks):
        last = i == len(chunks) - 1
        cla = 0x00 if last else 0x10
        _, sw = ccid.apdu(bytes([cla, INS_WRITE_FIDO_CERT, 0x00, 0x00,
                                 len(chunk)]) + chunk)
        check(f"WRITE_FIDO_CERT chunk {i + 1}/{len(chunks)} "
              f"({len(chunk)} bytes)", sw)

    print("provisioning complete")
    print("\nattestationRootCertificates entry for "
          "docs/keynex-metadata-statement.json:")
    print(f'  "{base64.b64encode(root_cert_der).decode()}"')


if __name__ == "__main__":
    main()
