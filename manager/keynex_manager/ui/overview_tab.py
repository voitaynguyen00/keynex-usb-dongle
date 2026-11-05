from PySide6.QtWidgets import QFormLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from ..device.admin import AdminApplet
from ..transport import detect
from .asyncutil import run_async


class OverviewTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._labels = {}
        self._gen = 0
        form = QFormLayout()
        for key, title in [
            ("product", "Product"), ("version", "Firmware version"),
            ("sn", "Serial number"), ("memory", "Memory usage"),
            ("applets", "Enabled applets"),
        ]:
            self._labels[key] = QLabel("—")
            form.addRow(title + ":", self._labels[key])
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.refresh)
        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(refresh)
        layout.addStretch()

    def _read(self):
        info = detect.product_info()
        t = detect.find_transport()
        try:
            a = AdminApplet(t)
            a.select()
            used, total = a.flash_usage()
            cfg = a.read_config()
            applets = [n for n, on in [
                ("FIDO2", cfg.webauthn_enabled), ("PIV", cfg.piv_enabled),
                ("OpenPGP", cfg.openpgp_enabled), ("Pass", cfg.pass_enabled),
            ] if on]
            version = a.version().strip() or "(not reported)"
            return {
                "product": f"{info['product']} ({info['vid']:04X}:{info['pid']:04X})",
                "version": version,
                "sn": a.sn(),
                "memory": f"{used} / {total} KB",
                "applets": ", ".join(applets) or "none",
            }
        finally:
            t.close()

    def refresh(self):
        self._gen += 1
        gen = self._gen
        run_async(self, self._read,
                  lambda values: self._apply(values) if gen == self._gen else None,
                  lambda msg: self._labels["product"].setText(f"error: {msg}")
                  if gen == self._gen else None)

    def _apply(self, values: dict):
        for key, val in values.items():
            self._labels[key].setText(val)

    def clear(self):
        self._gen += 1
        for label in self._labels.values():
            label.setText("—")
