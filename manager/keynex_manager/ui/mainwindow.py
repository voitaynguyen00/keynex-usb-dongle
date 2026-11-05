from PySide6.QtCore import QSettings, QThread, QTimer
from PySide6.QtWidgets import QLabel, QMainWindow, QTabWidget

from ..transport import detect
from .overview_tab import OverviewTab


class MainWindow(QMainWindow):
    POLL_MS = 1500

    def __init__(self):
        super().__init__()
        self.setWindowTitle("KeyNex Manager")
        self.resize(720, 480)
        self.settings = QSettings("KeyNex", "Manager")

        self.tabs = QTabWidget()
        self.setCentralWidget(self.tabs)
        self.status = QLabel("Looking for KeyNex…")
        self.statusBar().addWidget(self.status)

        self.overview = OverviewTab()
        self.tabs.addTab(self.overview, "Overview")
        self._add_feature_tabs()

        view = self.menuBar().addMenu("&View")
        self.dev_action = view.addAction("Developer mode")
        self.dev_action.setCheckable(True)
        self.dev_action.setChecked(self.settings.value("devmode", False, bool))
        self.dev_action.toggled.connect(self._toggle_dev)
        self._apply_dev_mode(self.dev_action.isChecked())

        self._present = False
        # Re-read a tab's device state when the user switches to it, so a
        # change made elsewhere (e.g. Developer → Reset all applets clearing
        # the FIDO2 PIN) can't leave another tab showing stale buttons.
        # Connected after the initial addTab calls so construction doesn't
        # trigger a spurious refresh.
        self.tabs.currentChanged.connect(self._on_tab_changed)
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._poll)
        self._timer.start(self.POLL_MS)
        self._poll()

    def _on_tab_changed(self, index):
        if not self._present or index < 0:
            return
        widget = self.tabs.widget(index)
        if widget is not None and hasattr(widget, "refresh"):
            widget.refresh()

    def _add_feature_tabs(self):
        from .fido2_tab import Fido2Tab
        from .piv_tab import PivTab

        self.fido2 = Fido2Tab()
        self.piv = PivTab()
        self.tabs.addTab(self.fido2, "FIDO2")
        self.tabs.addTab(self.piv, "PIV")
        self.feature_tabs = [self.fido2, self.piv]

    def closeEvent(self, event):
        self._timer.stop()
        for worker in self.findChildren(QThread):
            worker.wait(10000)
        super().closeEvent(event)

    def _toggle_dev(self, on: bool):
        self.settings.setValue("devmode", on)
        self._apply_dev_mode(on)

    def _apply_dev_mode(self, on: bool):
        from .dev_tab import DevTab

        self.dev_enabled = on
        if on and not hasattr(self, "dev_tab"):
            self.dev_tab = DevTab()
            self.tabs.addTab(self.dev_tab, "Developer")
            self.dev_tab.refresh()
        elif not on and hasattr(self, "dev_tab"):
            for worker in self.dev_tab.findChildren(QThread):
                worker.wait(10000)
            self.tabs.removeTab(self.tabs.indexOf(self.dev_tab))
            self.dev_tab.deleteLater()
            del self.dev_tab

    def _poll(self):
        present = detect.device_present()
        if present == self._present:
            return
        self._present = present
        if present:
            self.status.setText("KeyNex connected")
            self.overview.refresh()
            for tab in self.feature_tabs:
                tab.refresh()
        else:
            self.status.setText("Plug in your KeyNex")
            self.overview.clear()
            for tab in self.feature_tabs:
                tab.clear()
