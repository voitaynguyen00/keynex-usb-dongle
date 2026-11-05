from PySide6.QtWidgets import QDialog, QDialogButtonBox, QLabel, QLineEdit, QVBoxLayout


def confirm_destructive(parent, title: str, text: str, must_type: str) -> bool:
    dlg = QDialog(parent)
    dlg.setWindowTitle(title)
    layout = QVBoxLayout(dlg)
    layout.addWidget(QLabel(text))
    layout.addWidget(QLabel(f"Type '{must_type}' to confirm:"))
    edit = QLineEdit()
    layout.addWidget(edit)
    buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
    ok = buttons.button(QDialogButtonBox.Ok)
    ok.setEnabled(False)
    edit.textChanged.connect(lambda s: ok.setEnabled(s == must_type))
    buttons.accepted.connect(dlg.accept)
    buttons.rejected.connect(dlg.reject)
    layout.addWidget(buttons)
    return dlg.exec() == QDialog.Accepted
