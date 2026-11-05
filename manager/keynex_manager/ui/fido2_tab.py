from PySide6.QtWidgets import (QGroupBox, QHBoxLayout, QInputDialog, QLabel,
                               QLineEdit, QMessageBox, QPushButton,
                               QTableWidget, QTableWidgetItem, QVBoxLayout,
                               QWidget)

from ..device import ctap
from .asyncutil import run_async
from .dialogs import confirm_destructive


class Fido2Tab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        self.banner = QLabel()
        self.banner.setStyleSheet("color: #b45309;")
        self.banner.setVisible(False)
        layout.addWidget(self.banner)

        info_box = QGroupBox("Device")
        info_l = QVBoxLayout(info_box)
        self.info_label = QLabel("—")
        info_l.addWidget(self.info_label)
        layout.addWidget(info_box)

        pin_box = QGroupBox("PIN")
        pin_l = QHBoxLayout(pin_box)
        self.pin_status = QLabel("—")
        pin_l.addWidget(self.pin_status)
        self.set_pin_btn = QPushButton("Set PIN…")
        self.set_pin_btn.clicked.connect(self._set_pin)
        self.change_pin_btn = QPushButton("Change PIN…")
        self.change_pin_btn.clicked.connect(self._change_pin)
        pin_l.addWidget(self.set_pin_btn)
        pin_l.addWidget(self.change_pin_btn)
        layout.addWidget(pin_box)

        keys_box = QGroupBox("Passkeys (resident credentials)")
        keys_l = QVBoxLayout(keys_box)
        self.table = QTableWidget(0, 2)
        self.table.setHorizontalHeaderLabels(["Website (RP)", "User"])
        self.table.horizontalHeader().setStretchLastSection(True)
        keys_l.addWidget(self.table)
        row = QHBoxLayout()
        load_btn = QPushButton("Load passkeys…")
        load_btn.clicked.connect(self._load_passkeys)
        self.delete_btn = QPushButton("Delete selected…")
        self.delete_btn.clicked.connect(self._delete_selected)
        row.addWidget(load_btn)
        row.addWidget(self.delete_btn)
        keys_l.addLayout(row)
        layout.addWidget(keys_box)

        reset_btn = QPushButton("Reset FIDO2 (wipes all passkeys and PIN)…")
        reset_btn.clicked.connect(self._reset)
        layout.addWidget(reset_btn)
        layout.addStretch()

        self._passkeys = []
        self._gen = 0

    # --- helpers ---------------------------------------------------------
    def _ask_pin(self, title="FIDO2 PIN"):
        pin, ok = QInputDialog.getText(self, title, "PIN:", QLineEdit.Password)
        return pin if ok and pin else None

    def _err(self, msg):
        QMessageBox.warning(self, "FIDO2", msg)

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
        if ctap.windows_needs_admin():
            self.banner.setText(
                "Windows blocks FIDO access for normal processes — restart "
                "KeyNex Manager as Administrator to use this tab.")
            self.banner.setVisible(True)
            return
        self.banner.setVisible(False)

        def read():
            s = ctap.FidoSession()
            try:
                info = s.info()
                info["retries"] = s.pin_retries() if info["pin_set"] else None
                return info
            finally:
                s.close()

        self._run_op(read, self._apply_info)

    def _apply_info(self, info):
        self.info_label.setText(
            f"Versions: {', '.join(info['versions'])}\nAAGUID: {info['aaguid']}")
        if info["pin_set"]:
            self.pin_status.setText(f"PIN is set — {info['retries']} retries left")
        else:
            self.pin_status.setText("No PIN set")
        self.set_pin_btn.setEnabled(not info["pin_set"])
        self.change_pin_btn.setEnabled(info["pin_set"])

    def clear(self):
        self._gen += 1
        self._passkeys = []
        self.info_label.setText("—")
        self.pin_status.setText("—")
        self.table.setRowCount(0)
        self.setEnabled(True)

    # --- actions ---------------------------------------------------------
    def _set_pin(self):
        pin = self._ask_pin("Set FIDO2 PIN")
        if not pin:
            return

        def do():
            s = ctap.FidoSession()
            try:
                s.set_pin(pin)
            finally:
                s.close()

        self._run_op(do, lambda _: self.refresh())

    def _change_pin(self):
        old = self._ask_pin("Current PIN")
        if not old:
            return
        new = self._ask_pin("New PIN")
        if not new:
            return

        def do():
            s = ctap.FidoSession()
            try:
                s.change_pin(old, new)
            finally:
                s.close()

        self._run_op(do, lambda _: self.refresh())

    def _load_passkeys(self):
        pin = self._ask_pin()
        if not pin:
            return

        def do():
            s = ctap.FidoSession()
            try:
                return s.list_passkeys(pin)
            finally:
                s.close()

        self._run_op(do, self._fill_table)

    def _fill_table(self, passkeys):
        self._passkeys = passkeys
        self.table.setRowCount(len(passkeys))
        for row, pk in enumerate(passkeys):
            self.table.setItem(row, 0, QTableWidgetItem(pk.rp_id))
            self.table.setItem(row, 1, QTableWidgetItem(pk.user_name))

    def _delete_selected(self):
        row = self.table.currentRow()
        if row < 0 or row >= len(self._passkeys):
            return
        pk = self._passkeys[row]
        if not confirm_destructive(
                self, "Delete passkey",
                f"Delete the passkey for '{pk.rp_id}' (user '{pk.user_name}')?\n"
                "The website will no longer accept this key.", "delete"):
            return
        pin = self._ask_pin()
        if not pin:
            return

        def do():
            s = ctap.FidoSession()
            try:
                s.delete_passkey(pin, pk.credential_id)
            finally:
                s.close()

        self._run_op(do, lambda _: self._load_after_delete(pin))

    def _load_after_delete(self, pin):
        def do():
            s = ctap.FidoSession()
            try:
                return s.list_passkeys(pin)
            finally:
                s.close()

        self._run_op(do, self._fill_table)

    def _reset(self):
        if not confirm_destructive(
                self, "Reset FIDO2",
                "This ERASES every passkey and the FIDO2 PIN.\n\n"
                "The device only accepts a reset within 10 seconds of being "
                "plugged in:\n  1. Unplug the key\n  2. Plug it back in\n"
                "  3. Click OK, then touch the button when the LED blinks",
                "RESET"):
            return

        def do():
            s = ctap.FidoSession()
            try:
                s.reset()
            finally:
                s.close()

        self._run_op(do, self._after_reset)

    def _after_reset(self, _):
        QMessageBox.information(self, "FIDO2", "Reset complete.")
        self.refresh()
