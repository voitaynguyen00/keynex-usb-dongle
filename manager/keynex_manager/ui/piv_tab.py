from PySide6.QtWidgets import (QFileDialog, QGroupBox, QHBoxLayout,
                               QInputDialog, QLabel, QLineEdit, QMessageBox,
                               QPushButton, QTableWidget, QTableWidgetItem,
                               QVBoxLayout, QWidget)
from cryptography.hazmat.primitives import serialization

from ..device import certbuild
from ..device.piv import (ALG_P256, ALG_P384, DEFAULT_MGMT_KEY, SLOTS,
                          PivSession)
from ..transport import detect
from .asyncutil import run_async
from .dialogs import confirm_destructive

_SLOT_ORDER = [0x9A, 0x9C, 0x9D, 0x9E]
_ALGS = {"ECC P-256": ALG_P256, "ECC P-384": ALG_P384}


def _with_piv(fn):
    """Open transport, SELECT PIV, run fn(piv), always close."""
    t = detect.find_transport()
    try:
        piv = PivSession(t)
        piv.select()
        return fn(piv)
    finally:
        t.close()


class PivTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        pin_box = QGroupBox("PIN / PUK")
        pin_l = QHBoxLayout(pin_box)
        self.retries_label = QLabel("—")
        pin_l.addWidget(self.retries_label)
        for text, handler in [("Change PIN…", self._change_pin),
                              ("Change PUK…", self._change_puk),
                              ("Unblock PIN…", self._unblock)]:
            b = QPushButton(text)
            b.clicked.connect(handler)
            pin_l.addWidget(b)
        layout.addWidget(pin_box)

        certs_box = QGroupBox("Certificates")
        certs_l = QVBoxLayout(certs_box)
        self.table = QTableWidget(len(_SLOT_ORDER), 4)
        self.table.setHorizontalHeaderLabels(["Slot", "Subject", "Expires", "Algorithm"])
        self.table.horizontalHeader().setStretchLastSection(True)
        for row, slot in enumerate(_SLOT_ORDER):
            self.table.setItem(row, 0, QTableWidgetItem(SLOTS[slot]))
        certs_l.addWidget(self.table)
        row_l = QHBoxLayout()
        for text, handler in [("Export PEM…", self._export),
                              ("Generate key + cert…", self._generate),
                              ("Import certificate…", self._import)]:
            b = QPushButton(text)
            b.clicked.connect(handler)
            row_l.addWidget(b)
        certs_l.addLayout(row_l)
        layout.addWidget(certs_box)

        reset_btn = QPushButton("Reset PIV (wipes PIV keys, certs, PINs)…")
        reset_btn.clicked.connect(self._reset)
        layout.addWidget(reset_btn)
        layout.addStretch()

        self._certs = {}
        self._gen = 0

    def _err(self, msg):
        QMessageBox.warning(self, "PIV", msg)

    def _ask(self, title, prompt, password=True):
        val, ok = QInputDialog.getText(
            self, title, prompt, QLineEdit.Password if password else QLineEdit.Normal)
        return val if ok and val else None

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

    # --- refresh ---------------------------------------------------------
    def refresh(self):
        def read():
            def fn(piv):
                retries = piv.pin_retries()
                certs = {slot: piv.get_certificate(slot) for slot in _SLOT_ORDER}
                return retries, certs
            return _with_piv(fn)

        self._run_op(read, self._apply)

    def _apply(self, result):
        retries, certs = result
        self._certs = certs
        if retries is None:
            self.retries_label.setText("PIN validated")
        elif retries == 0:
            self.retries_label.setText("PIN BLOCKED — unblock with PUK")
        else:
            self.retries_label.setText(f"PIN retries left: {retries}")
        for row, slot in enumerate(_SLOT_ORDER):
            cert = certs[slot]
            vals = ("(empty)", "", "") if cert is None else (
                cert.subject.rfc4514_string(),
                cert.not_valid_after_utc.date().isoformat(),
                cert.signature_algorithm_oid._name)
            for col, val in enumerate(vals, start=1):
                self.table.setItem(row, col, QTableWidgetItem(val))

    def clear(self):
        self._gen += 1
        self.setEnabled(True)
        self.retries_label.setText("—")
        for row in range(self.table.rowCount()):
            for col in range(1, 4):
                self.table.setItem(row, col, QTableWidgetItem(""))

    # --- PIN actions -----------------------------------------------------
    def _change_pin(self):
        old = self._ask("Change PIN", "Current PIN:")
        new = old and self._ask("Change PIN", "New PIN (6-8 chars):")
        if not new:
            return
        self._run_op(lambda: _with_piv(lambda p: p.change_pin(old, new)),
                     lambda _: self.refresh())

    def _change_puk(self):
        old = self._ask("Change PUK", "Current PUK:")
        new = old and self._ask("Change PUK", "New PUK (6-8 chars):")
        if not new:
            return
        self._run_op(lambda: _with_piv(lambda p: p.change_puk(old, new)),
                     lambda _: self.refresh())

    def _unblock(self):
        puk = self._ask("Unblock PIN", "PUK:")
        new = puk and self._ask("Unblock PIN", "New PIN:")
        if not new:
            return
        self._run_op(lambda: _with_piv(lambda p: p.unblock_pin(puk, new)),
                     lambda _: self.refresh())

    # --- certificate actions ---------------------------------------------
    def _selected_slot(self):
        row = self.table.currentRow()
        return _SLOT_ORDER[row] if 0 <= row < len(_SLOT_ORDER) else None

    def _export(self):
        slot = self._selected_slot()
        cert = self._certs.get(slot)
        if cert is None:
            self._err("Select a slot that has a certificate.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export certificate",
                                              f"keynex-piv-{slot:02x}.pem", "*.pem")
        if path:
            with open(path, "wb") as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM))

    def _mgmt_key(self):
        raw = self._ask("Management key",
                        "Management key (hex, empty = default):", password=False)
        if raw is None:
            return DEFAULT_MGMT_KEY
        raw = raw.strip()
        if not raw:
            return DEFAULT_MGMT_KEY
        try:
            key = bytes.fromhex(raw)
        except ValueError:
            self._err("Management key must be valid hex.")
            return None
        if len(key) != 24:
            self._err("Management key must be 24 bytes (3DES, 48 hex chars).")
            return None
        return key

    def _generate(self):
        slot = self._selected_slot()
        if slot is None:
            self._err("Select a slot first.")
            return
        alg_name, ok = QInputDialog.getItem(self, "Algorithm", "Key type:",
                                            list(_ALGS), 0, False)
        if not ok:
            return
        mode, ok = QInputDialog.getItem(self, "Certificate", "Create:",
                                        ["Self-signed certificate", "CSR (save to file)"],
                                        0, False)
        if not ok:
            return
        cn = self._ask("Subject", "Common Name (CN):", password=False)
        if not cn:
            return
        pin = self._ask("PIV PIN", "PIN (needed to sign):")
        if not pin:
            return
        alg = _ALGS[alg_name]
        mgmt = self._mgmt_key()
        if mgmt is None:
            return
        self_signed = mode.startswith("Self")

        def do():
            def fn(piv):
                piv.authenticate(mgmt)
                pub = piv.generate_key(slot, alg)
                piv.verify_pin(pin)
                sign_fn = lambda digest: piv.sign(slot, alg, digest)
                if self_signed:
                    cert = certbuild.self_signed_cert(sign_fn, pub, alg, cn)
                    piv.authenticate(mgmt)
                    piv.put_certificate(
                        slot, cert.public_bytes(serialization.Encoding.DER))
                    return None
                return certbuild.csr(sign_fn, pub, alg, cn)
            return _with_piv(fn)

        self._run_op(do, lambda req: self._after_generate(req, slot))

    def _after_generate(self, req, slot):
        if req is not None:  # CSR flow
            path, _ = QFileDialog.getSaveFileName(self, "Save CSR",
                                                  f"keynex-piv-{slot:02x}.csr", "*.csr")
            if path:
                with open(path, "wb") as f:
                    f.write(req.public_bytes(serialization.Encoding.PEM))
        self.refresh()

    def _import(self):
        slot = self._selected_slot()
        if slot is None:
            self._err("Select a slot first.")
            return
        path, _ = QFileDialog.getOpenFileName(self, "Import certificate", "",
                                              "Certificates (*.pem *.crt *.cer *.der)")
        if not path:
            return
        with open(path, "rb") as f:
            blob = f.read()
        from cryptography import x509
        try:
            try:
                der = x509.load_pem_x509_certificate(blob).public_bytes(
                    serialization.Encoding.DER)
            except ValueError:
                der = x509.load_der_x509_certificate(blob).public_bytes(
                    serialization.Encoding.DER)
        except ValueError:
            self._err("Not a valid PEM or DER certificate.")
            return
        mgmt = self._mgmt_key()
        if mgmt is None:
            return

        def do():
            def fn(piv):
                piv.authenticate(mgmt)
                piv.put_certificate(slot, der)
            return _with_piv(fn)

        self._run_op(do, lambda _: self.refresh())

    def _reset(self):
        if not confirm_destructive(
                self, "Reset PIV",
                "This ERASES all PIV keys and certificates and restores the\n"
                "default PIN (123456), PUK (12345678) and management key.\n"
                "It first deliberately blocks the current PIN and PUK.",
                "RESET"):
            return

        def do():
            def fn(piv):
                piv.block_pin_and_puk()
                piv.reset()
            return _with_piv(fn)

        self._run_op(do, lambda _: self.refresh())
