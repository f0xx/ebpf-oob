"""Plasma tray example. Qt 6, Wayland via the platform theme, StatusNotifier through QSystemTrayIcon."""

import sys
from pathlib import Path

from PySide6.QtGui import QAction, QColor, QIcon, QPixmap
from PySide6.QtWidgets import QApplication, QMenu, QSystemTrayIcon

from ebpf_oob_tray.i18n import translate
from ebpf_oob_tray.settings import SettingsDialog, show_about


def catalog_dir():
    """Shared catalog next to the repository, or EBPF_OOB_I18N."""
    import os

    override = os.environ.get("EBPF_OOB_I18N")
    if override:
        return Path(override)
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "i18n" / "en.json"
        if candidate.is_file():
            return candidate.parent
    return Path("i18n")


def build_menu(catalog, config_path, quit_callback):
    """Context menu: settings, about, quit."""
    menu = QMenu()
    settings = QAction(translate(catalog, "menu.settings"), menu)
    about = QAction(translate(catalog, "menu.about"), menu)
    quit_action = QAction(translate(catalog, "menu.quit"), menu)

    def open_settings():
        dialog = SettingsDialog(config_path, catalog)
        dialog.exec()

    settings.triggered.connect(open_settings)
    about.triggered.connect(lambda: show_about(menu, catalog))
    quit_action.triggered.connect(quit_callback)
    menu.addAction(settings)
    menu.addAction(about)
    menu.addAction(quit_action)
    return menu


def main(argv=None):
    """Run the tray until quit."""
    argv = list(sys.argv if argv is None else argv)
    application = QApplication(argv)
    catalog = catalog_dir()
    config_path = argv[1] if len(argv) > 1 else "configs/ebpf-oob.example.json"
    pixmap = QPixmap(22, 22)
    pixmap.fill(QColor("#3a7bd5"))
    tray = QSystemTrayIcon(QIcon(pixmap))
    tray.setToolTip(translate(catalog, "about.title"))
    menu = build_menu(catalog, config_path, application.quit)
    tray.setContextMenu(menu)
    if QSystemTrayIcon.isSystemTrayAvailable():
        tray.show()
    return application.exec()
