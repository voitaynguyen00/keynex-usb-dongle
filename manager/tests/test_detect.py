import pytest

from keynex_manager.transport import detect
from keynex_manager.transport.base import DeviceNotFound


class DummyTransport:
    name = "dummy"

    def close(self):
        pass


def test_prefers_pcsc(monkeypatch):
    monkeypatch.setattr(detect, "_open_pcsc", lambda: DummyTransport())
    monkeypatch.setattr(detect, "_open_rawccid",
                        lambda: (_ for _ in ()).throw(AssertionError("must not be called")))
    t = detect.find_transport()
    assert t.name == "dummy"
    t.close()  # releases detect._transport_lock for the next test


def test_falls_back_to_rawccid_on_macos(monkeypatch):
    monkeypatch.setattr(detect.sys, "platform", "darwin")
    monkeypatch.setattr(detect, "_open_pcsc", lambda: None)
    monkeypatch.setattr(detect, "_open_rawccid", lambda: DummyTransport())
    t = detect.find_transport()
    assert t.name == "dummy"
    t.close()  # releases detect._transport_lock for the next test


def test_raises_when_nothing_found_on_macos(monkeypatch):
    monkeypatch.setattr(detect.sys, "platform", "darwin")
    monkeypatch.setattr(detect, "_open_pcsc", lambda: None)

    def no_dev():
        raise DeviceNotFound("nope")

    monkeypatch.setattr(detect, "_open_rawccid", no_dev)
    with pytest.raises(DeviceNotFound):
        detect.find_transport()


def test_no_rawccid_fallback_on_windows(monkeypatch):
    monkeypatch.setattr(detect.sys, "platform", "win32")
    monkeypatch.setattr(detect, "_open_pcsc", lambda: None)
    monkeypatch.setattr(detect._pcsc, "import_error", lambda: None)
    monkeypatch.setattr(detect, "_open_rawccid",
                        lambda: (_ for _ in ()).throw(AssertionError("must not be called")))
    with pytest.raises(DeviceNotFound, match="reader"):
        detect.find_transport()


def test_windows_reports_broken_pyscard(monkeypatch):
    monkeypatch.setattr(detect.sys, "platform", "win32")
    monkeypatch.setattr(detect, "_open_pcsc", lambda: None)
    monkeypatch.setattr(detect._pcsc, "import_error",
                        lambda: ImportError("no module named smartcard.scard"))
    with pytest.raises(DeviceNotFound, match="pyscard"):
        detect.find_transport()
