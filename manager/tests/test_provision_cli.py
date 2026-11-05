import pytest

from keynex_manager import provision_cli
from keynex_manager.transport.base import DeviceNotFound


def test_install_wires_identity_to_device(monkeypatch, tmp_path):
    calls = {}

    class T:
        def close(self):
            calls["closed"] = True

    monkeypatch.setattr(provision_cli.attestation, "ensure_identity",
                        lambda d: ("KEY", b"CERT", b"ROOT"))
    monkeypatch.setattr(provision_cli.detect, "find_transport", lambda: T())
    monkeypatch.setattr(
        provision_cli.attestation, "install",
        lambda t, pin, key, cert: calls.update(pin=pin, key=key, cert=cert))

    rc = provision_cli.main(["install", "--dir", str(tmp_path),
                             "--admin-pin", "123456"])
    assert rc == 0
    assert calls == {"pin": "123456", "key": "KEY", "cert": b"CERT",
                     "closed": True}


def test_install_closes_transport_on_failure(monkeypatch, tmp_path):
    calls = {}

    class T:
        def close(self):
            calls["closed"] = True

    def bad_install(t, pin, key, cert):
        raise RuntimeError("wrong admin PIN")

    monkeypatch.setattr(provision_cli.attestation, "ensure_identity",
                        lambda d: ("KEY", b"CERT", b"ROOT"))
    monkeypatch.setattr(provision_cli.detect, "find_transport", lambda: T())
    monkeypatch.setattr(provision_cli.attestation, "install", bad_install)

    rc = provision_cli.main(["install", "--dir", str(tmp_path),
                             "--admin-pin", "1"])
    assert rc == 1
    assert calls == {"closed": True}


def test_install_reports_missing_device(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(provision_cli.attestation, "ensure_identity",
                        lambda d: ("KEY", b"CERT", b"ROOT"))

    def no_dev():
        raise DeviceNotFound("no KeyNex smart-card reader found")

    monkeypatch.setattr(provision_cli.detect, "find_transport", no_dev)
    rc = provision_cli.main(["install", "--dir", str(tmp_path),
                             "--admin-pin", "1"])
    assert rc == 1
    assert "no KeyNex smart-card reader" in capsys.readouterr().err


def test_show_prints_cert_fields(monkeypatch, capsys):
    class Name:
        def __init__(self, s):
            self._s = s

        def rfc4514_string(self):
            return self._s

    class Cert:
        subject = Name("CN=KeyNex v2 Batch 1,OU=Authenticator Attestation")
        issuer = Name("CN=KeyNex v2 Attestation Root CA")
        serial_number = 0xABC

    monkeypatch.setattr(provision_cli.attestation, "read_installed_cert",
                        lambda pin: Cert())
    rc = provision_cli.main(["show", "--fido-pin", "1234"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "KeyNex v2 Batch 1" in out
    assert "abc" in out
