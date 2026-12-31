"""Desktop application entrypoint for Cipher Book."""

from __future__ import annotations

import sys

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from cipherbook import APP_NAME, __version__
from cipherbook.core.i18n import set_language
from cipherbook.services.settings import SettingsManager
from cipherbook.ui.main_window import MainWindow
from cipherbook.ui.theme import apply_app_theme, configure_app_font, load_app_icon


def main() -> int:
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    configure_app_font(app)

    icon = load_app_icon()
    if not icon.isNull():
        app.setWindowIcon(icon)

    settings_manager = SettingsManager()
    set_language(settings_manager.settings.language)
    apply_app_theme(settings_manager.settings.theme)

    window = MainWindow(settings_manager)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
