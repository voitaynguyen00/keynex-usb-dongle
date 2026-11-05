import os

from PySide6.QtWidgets import (QGroupBox, QHBoxLayout, QInputDialog, QLabel,
                               QLineEdit, QMessageBox, QPushButton,
                               QVBoxLayout, QWidget)

from ..device import attestation
from ..device.admin import AdminApplet
from ..transport import detect
from ..transport.base import ApduError
from .asyncutil import run_async
from .dialogs import confirm_destructive


class DevTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        att_box = QGroupBox("Attestation cert manager — DEVELOPMENT identity only")
        att_l = QVBoxLayout(att_box)
        att_l.addWidget(QLabel(
            "Generates/installs the v2 development attestation identity\n"
            "(FIDO conformance + testing). Production devices must be\n"
            "provisioned from the real KeyNex CA."))
        self.att_status = QLabel("—")
        att_l.addWidget(self.att_status)
        row = QHBoxLayout()
        for text, handler in [
                ("Generate / load identity", self._ensure_identity),
                ("Install to device…", self._install),
                ("Read cert from device (touch)…", self._read_back)]:
            b = QPushButton(text)
            b.clicked.connect(handler)
            row.addWidget(b)
        att_l.addLayout(row)
        layout.addWidget(att_box)

        admin_box = QGroupBox("Admin PIN")
        admin_l = QHBoxLayout(admin_box)
        cap = QPushButton("Change admin PIN…")
        cap.clicked.connect(self._change_admin_pin)
        admin_l.addWidget(cap)
        admin_l.addStretch()
        layout.addWidget(admin_box)

        danger_box = QGroupBox("Danger zone")
        danger_l = QHBoxLayout(danger_box)
        fr = QPushButton("Reset all applets…")
        fr.clicked.connect(self._reset_all_applets)
        ws = QPushButton("Write serial number…")
        ws.clicked.connect(self._write_sn)
        danger_l.addWidget(fr)
        danger_l.addWidget(ws)
        layout.addWidget(danger_box)
        layout.addStretch()

        self._identity = None
        self._out_dir = self._default_dir()
        self._gen = 0

    @staticmethod
    def _default_dir():
        # inside the repo use keys/v2-attestation (same as the CLI tool)
        repo_keys = os.path.join(os.getcwd(), "keys", "v2-attestation")
        if os.path.isdir(os.path.dirname(repo_keys)):
            return repo_keys
        return attestation.DEFAULT_OUT_DIR

    def _err(self, msg):
        QMessageBox.warning(self, "Developer", msg)

    def _admin_pin(self):
        pin, ok = QInputDialog.getText(self, "Admin PIN",
                                       "Admin PIN (default 123456):",
                                       QLineEdit.Password)
        return pin if ok and pin else None

    def _change_admin_pin(self):
        old = self._admin_pin()
        if not old:
            return
        new, ok = QInputDialog.getText(self, "New admin PIN",
                                       "New admin PIN (6-64 characters):",
                                       QLineEdit.Password)
        if not ok or not new:
            return
        if len(new) < 6:
            self._err("New admin PIN must be at least 6 characters.")
            return
        confirm, ok = QInputDialog.getText(self, "New admin PIN",
                                           "Re-enter new admin PIN:",
                                           QLineEdit.Password)
        if not ok:
            return
        if confirm != new:
            self._err("The new PINs do not match.")
            return

        def do():
            t = detect.find_transport()
            try:
                a = AdminApplet(t)
                a.select()
                a.verify_pin(old)   # required before CHANGE_PIN is accepted
                a.change_pin(new)
            finally:
                t.close()

        self._run_op(do,
                     lambda _: QMessageBox.information(
                         self, "Developer",
                         "Admin PIN changed. Use the new PIN for admin "
                         "actions from now on."))

    def _run_op(self, fn, on_done):
        """Run one device op at a time: tab disabled while in flight,
        results discarded if the device state changed meanwhile."""
        self._gen += 1
        gen = self._gen

        def done(result):
            if gen == self._gen:
                self.setEnabled(True)
                on_done(result)

        def err(msg):
            if gen == self._gen:
                self.setEnabled(True)
                self._err(msg)

        self.setEnabled(False)
        run_async(self, fn, done, err)

    def refresh(self):
        exists = attestation.identity_exists(self._out_dir)
        self.att_status.setText(
            f"Local identity: {'present' if exists else 'not generated'} "
            f"({self._out_dir})")

    def clear(self):
        self._gen += 1
        self.setEnabled(True)

    def _ensure_identity(self):
        def do():
            return attestation.ensure_identity(self._out_dir)

        self._run_op(do, self._identity_ready)

    def _identity_ready(self, identity):
        self._identity = identity
        self.refresh()
        QMessageBox.information(self, "Developer", "Identity ready.")

    def _install(self):
        if not confirm_destructive(
                self, "Install attestation",
                "Overwrites the FIDO2 attestation key + certificate on the\n"
                "device with the DEVELOPMENT identity.", "install"):
            return
        pin = self._admin_pin()
        if not pin:
            return

        def do():
            key, cert_der, _ = attestation.ensure_identity(self._out_dir)
            t = detect.find_transport()
            try:
                attestation.install(t, pin, key, cert_der)
            finally:
                t.close()

        self._run_op(do,
                     lambda _: QMessageBox.information(self, "Developer",
                                                       "Attestation installed."))

    def _read_back(self):
        pin, ok = QInputDialog.getText(
            self, "FIDO2 PIN", "FIDO2 PIN (empty if none set):", QLineEdit.Password)
        if not ok:
            return

        def do():
            cert = attestation.read_installed_cert(pin or None)
            return cert.subject.rfc4514_string()

        QMessageBox.information(self, "Developer",
                                "Touch the key button when it blinks…")
        self._run_op(do,
                     lambda subj: QMessageBox.information(
                         self, "Developer", f"Device attestation cert:\n{subj}"))

    def _reset_all_applets(self):
        # Wipes every applet's data via the admin per-applet resets, each
        # gated by the admin PIN only — no button touches, no long-blocking
        # command. Unlike the firmware's admin_factory_reset (which needs a
        # blocked PIN + 5-touch strong-presence test and times out over
        # PC/SC), this works reliably on macOS and Windows/Linux. The admin
        # PIN and device config are preserved. A per-applet reset that the
        # firmware does not support (applet compiled out) is skipped, not
        # fatal.
        if not confirm_destructive(
                self, "Reset all applets",
                "Erases ALL data in every applet: FIDO2 passkeys, PIV keys\n"
                "and certificates, OATH accounts, and OpenPGP keys. Each\n"
                "applet's PIN returns to its default.\n\n"
                "Your admin PIN and device settings are kept.", "RESET"):
            return
        pin = self._admin_pin()
        if not pin:
            return

        def do():
            t = detect.find_transport()
            try:
                a = AdminApplet(t)
                a.select()
                a.verify_pin(pin)
                results = []
                # Pass and NDEF are compiled out (ENABLE_PASS/NDEF=0), so
                # they are not reset here; re-add if the firmware enables them.
                for name, fn in [
                        ("FIDO2", a.reset_ctap), ("PIV", a.reset_piv),
                        ("OATH", a.reset_oath), ("OpenPGP", a.reset_openpgp)]:
                    try:
                        fn()
                        results.append((name, None))
                    except ApduError as e:
                        results.append((name, e.sw))
                return results
            finally:
                t.close()

        self._run_op(do, self._after_reset_all)

    def _after_reset_all(self, results):
        done = [name for name, sw in results if sw is None]
        skipped = [f"{name} (0x{sw:04X})" for name, sw in results if sw is not None]
        msg = "Reset: " + (", ".join(done) or "none")
        if skipped:
            msg += "\nSkipped: " + ", ".join(skipped)
        QMessageBox.information(self, "Developer", msg)

    def _write_sn(self):
        sn_hex, ok = QInputDialog.getText(self, "Write SN",
                                          "Serial number (8 hex digits):")
        if not ok or len(sn_hex) != 8:
            return
        if not confirm_destructive(
                self, "Write serial number",
                f"Writes SN {sn_hex.upper()} permanently (one-time).", sn_hex.upper()):
            return
        pin = self._admin_pin()
        if not pin:
            return

        def do():
            t = detect.find_transport()
            try:
                a = AdminApplet(t)
                a.select()
                a.verify_pin(pin)
                a.write_sn(bytes.fromhex(sn_hex))
            finally:
                t.close()

        self._run_op(do,
                     lambda _: QMessageBox.information(self, "Developer", "SN written."))
