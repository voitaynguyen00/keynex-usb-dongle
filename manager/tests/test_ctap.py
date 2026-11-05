import sys

from keynex_manager.device import ctap


class FakeDesc:
    def __init__(self, vid, pid):
        self.vid = vid
        self.pid = pid


class FakeDev:
    def __init__(self, vid, pid):
        self.descriptor = FakeDesc(vid, pid)
        self.closed = False

    def close(self):
        self.closed = True


def test_find_device_filters_by_vid_pid(monkeypatch):
    devs = [FakeDev(0x1050, 0x0407), FakeDev(0x1209, 0x5070)]
    monkeypatch.setattr(ctap, "_list_devices", lambda: iter(devs))
    found = ctap.find_device()
    assert found.descriptor.pid == 0x5070
    # non-matching devices are closed so HID handles don't leak; the match
    # is returned still open for the caller to use.
    assert devs[0].closed is True
    assert devs[1].closed is False


def test_find_device_none(monkeypatch):
    monkeypatch.setattr(ctap, "_list_devices", lambda: iter([]))
    assert ctap.find_device() is None


def test_windows_needs_admin_false_on_posix():
    if sys.platform != "win32":
        assert ctap.windows_needs_admin() is False
