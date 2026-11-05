from PySide6.QtCore import QThread, Signal


class _Worker(QThread):
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, fn, parent=None):
        super().__init__(parent)
        self._fn = fn

    def run(self):
        try:
            self.done.emit(self._fn())
        except Exception as e:  # surfaced to the user, never swallowed
            self.failed.emit(str(e))


def run_async(parent, fn, on_done, on_error):
    w = _Worker(fn, parent)
    if not hasattr(parent, "_workers"):
        parent._workers = []
    parent._workers.append(w)
    w.done.connect(on_done)
    w.failed.connect(on_error)
    w.finished.connect(lambda: parent._workers.remove(w))
    w.start()
