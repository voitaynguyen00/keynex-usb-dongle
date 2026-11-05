import sys


def main() -> int:
    from PySide6.QtWidgets import QApplication

    from .ui.mainwindow import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("KeyNex Manager")
    win = MainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
