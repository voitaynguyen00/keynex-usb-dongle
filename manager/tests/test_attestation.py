from cryptography import x509

from keynex_manager.device import attestation


def test_ensure_identity_generates_and_reuses(tmp_path):
    key1, cert_der1, root_der1 = attestation.ensure_identity(tmp_path)
    cert = x509.load_der_x509_certificate(cert_der1)
    # WebAuthn packed attestation requirements
    assert "OU=Authenticator Attestation" in cert.subject.rfc4514_string()
    ext = cert.extensions.get_extension_for_oid(attestation.AAGUID_OID)
    assert ext.value.value == b"\x04\x10" + attestation.AAGUID
    # root signs batch
    root = x509.load_der_x509_certificate(root_der1)
    assert cert.issuer == root.subject
    # second call reuses the same identity
    _, cert_der2, _ = attestation.ensure_identity(tmp_path)
    assert cert_der2 == cert_der1


def test_install_writes_key_then_cert(tmp_path):
    from conftest import MockTransport

    key, cert_der, _ = attestation.ensure_identity(tmp_path)
    priv = key.private_numbers().private_value.to_bytes(32, "big")

    select = bytes.fromhex("00a4040005f000000000") + b"\x00"
    verify = bytes.fromhex("0020000006") + b"123456" + b"\x00"
    wkey = bytes.fromhex("0001000020") + priv + b"\x00"
    script = [(select, b"", 0x9000), (verify, b"", 0x9000), (wkey, b"", 0x9000)]
    # cert chunks (240-byte chaining)
    chunks = [cert_der[i:i + 240] for i in range(0, len(cert_der), 240)]
    for i, c in enumerate(chunks):
        last = i == len(chunks) - 1
        cla = 0x00 if last else 0x10
        capdu = bytes([cla, 0x02, 0, 0, len(c)]) + c + (b"\x00" if last else b"")
        script.append((capdu, b"", 0x9000))

    t = MockTransport(script)
    attestation.install(t, "123456", key, cert_der)
    assert not t.script  # everything consumed
