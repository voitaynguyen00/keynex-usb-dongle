# -*- mode: python ; coding: utf-8 -*-
a = Analysis(
    ["launcher.py"],
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=[
        "fido2", "fido2.hid", "fido2.ctap2", "fido2.ctap2.pin",
        "fido2.ctap2.credman",
        "smartcard", "smartcard.System", "smartcard.pcsc", "smartcard.scard",
        "usb", "usb.core", "usb.util", "usb.backend.libusb1",
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="KeyNex Manager",
    console=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name="KeyNex Manager")
app = BUNDLE(coll, name="KeyNex Manager.app",
             bundle_identifier="dev.keynex.manager") if __import__("sys").platform == "darwin" else None
