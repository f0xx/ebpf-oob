"""Demo settings window. It loads and saves the daemon JSON. It is not an installed KCM."""

import json
from pathlib import Path

from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QMessageBox,
    QVBoxLayout,
)

from ebpf_oob_tray.i18n import translate


def load_document(path):
    """Read a config object."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def save_mode(path, mode):
    """Write mode back and keep every other key."""
    document = load_document(path)
    document["mode"] = mode
    text = json.dumps(document, indent=2) + "\n"
    Path(path).write_text(text, encoding="utf-8")
    return document


class SettingsDialog(QDialog):
    """Small settings shell for the example tray."""

    def __init__(self, path, catalog_dir, parent=None):
        super().__init__(parent)
        self.path = path
        self.catalog_dir = catalog_dir
        self.setWindowTitle(translate(catalog_dir, "settings.title"))
        document = load_document(path)
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.mode = QComboBox()
        self.mode.addItems(["audit", "notify"])
        current = document.get("mode", "audit")
        index = self.mode.findText(current)
        if index >= 0:
            self.mode.setCurrentIndex(index)
        form.addRow(QLabel(translate(catalog_dir, "settings.mode")), self.mode)
        layout.addLayout(form)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Save).setText(translate(catalog_dir, "settings.save"))
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText(translate(catalog_dir, "settings.cancel"))
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _save(self):
        save_mode(self.path, self.mode.currentText())
        self.accept()


def about_text(catalog_dir):
    """About dialog body."""
    return translate(catalog_dir, "about.body")


def show_about(parent, catalog_dir):
    """Show the about box."""
    QMessageBox.about(parent, translate(catalog_dir, "about.title"), about_text(catalog_dir))
