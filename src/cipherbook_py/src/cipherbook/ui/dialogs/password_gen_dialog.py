"""Interactive strong password generator dialog."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QHBoxLayout, QLabel, QWidget
from qfluentwidgets import (
    BodyLabel,
    CaptionLabel,
    CheckBox,
    FluentIcon,
    InfoBar,
    InfoBarPosition,
    MessageBoxBase,
    ProgressBar,
    PushButton,
    Slider,
    SpinBox,
    SubtitleLabel,
    ToolButton,
)

from cipherbook.core.i18n import t
from cipherbook.core.password_gen import (
    PasswordOptions,
    evaluate_password_strength,
    generate_password,
)
from cipherbook.services.clipboard import (
    DEFAULT_SECRET_CLIPBOARD_SECONDS,
    SecureClipboard,
    get_shared_clipboard,
    mark_widget_secret_copy,
)


class PasswordGeneratorDialog(MessageBoxBase):
    """Fluent dialog for generating high-entropy random passwords."""

    def __init__(self, parent: QWidget | None = None, select_mode: bool = False) -> None:
        super().__init__(parent)
        self.selected_password: str = ""

        self.titleLabel = SubtitleLabel(t("pgen.title"), self)
        self.viewLayout.addWidget(self.titleLabel)

        # Generated output box
        self.outputLabel = QLabel("", self)
        self.outputLabel.setObjectName("MonospaceBadge")
        self.outputLabel.setWordWrap(True)
        self.outputLabel.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        mark_widget_secret_copy(self.outputLabel)
        self.viewLayout.addWidget(self.outputLabel)

        # Action row + strength meter
        meter_row = QHBoxLayout()
        self.strengthBar = ProgressBar(self)
        self.strengthBar.setRange(0, 100)
        self.strengthText = CaptionLabel("", self)
        self.regenBtn = ToolButton(FluentIcon.SYNC, self)
        self.regenBtn.setToolTip(t("pgen.regen_tip"))
        self.copyBtn = PushButton(FluentIcon.COPY, t("pgen.copy_btn"), self)

        meter_row.addWidget(self.strengthBar, 1)
        meter_row.addWidget(self.strengthText)
        meter_row.addWidget(self.regenBtn)
        meter_row.addWidget(self.copyBtn)
        self.viewLayout.addLayout(meter_row)

        # Length controls
        len_row = QHBoxLayout()
        len_row.addWidget(BodyLabel(t("pgen.length"), self))
        self.lenSlider = Slider(Qt.Orientation.Horizontal, self)
        self.lenSlider.setRange(8, 64)
        self.lenSlider.setValue(20)
        self.lenSpin = SpinBox(self)
        self.lenSpin.setRange(8, 64)
        self.lenSpin.setValue(20)
        len_row.addWidget(self.lenSlider, 1)
        len_row.addWidget(self.lenSpin)
        self.viewLayout.addLayout(len_row)

        # Character set checkboxes
        self.chkUpper = CheckBox(t("pgen.upper"), self)
        self.chkLower = CheckBox(t("pgen.lower"), self)
        self.chkDigits = CheckBox(t("pgen.digits"), self)
        self.chkSymbols = CheckBox(t("pgen.symbols"), self)
        self.chkAmbiguous = CheckBox(t("pgen.ambiguous"), self)

        for chk in (self.chkUpper, self.chkLower, self.chkDigits, self.chkSymbols, self.chkAmbiguous):
            chk.setChecked(True)
            self.viewLayout.addWidget(chk)

        self.widget.setMinimumWidth(560)
        if select_mode:
            self.yesButton.setText(t("pgen.use_btn"))
            self.cancelButton.setText(t("common.cancel"))
        else:
            self.yesButton.setText(t("common.close"))
            self.cancelButton.hide()

        self.lenSlider.valueChanged.connect(self._on_slider_changed)
        self.lenSpin.valueChanged.connect(self._on_spin_changed)
        self.regenBtn.clicked.connect(self._regenerate)
        self.copyBtn.clicked.connect(self._copy_current)
        for chk in (self.chkUpper, self.chkLower, self.chkDigits, self.chkSymbols, self.chkAmbiguous):
            chk.stateChanged.connect(self._regenerate)

        self._regenerate()

    def _on_slider_changed(self, value: int) -> None:
        if self.lenSpin.value() != value:
            self.lenSpin.setValue(value)
        self._regenerate()

    def _on_spin_changed(self, value: int) -> None:
        if self.lenSlider.value() != value:
            self.lenSlider.setValue(value)
        self._regenerate()

    def _current_options(self) -> PasswordOptions:
        return PasswordOptions(
            length=self.lenSpin.value(),
            use_upper=self.chkUpper.isChecked(),
            use_lower=self.chkLower.isChecked(),
            use_digits=self.chkDigits.isChecked(),
            use_symbols=self.chkSymbols.isChecked(),
            exclude_ambiguous=self.chkAmbiguous.isChecked(),
        )

    def _regenerate(self) -> None:
        opts = self._current_options()
        if not any((opts.use_upper, opts.use_lower, opts.use_digits, opts.use_symbols)):
            self.chkLower.setChecked(True)
            opts.use_lower = True

        pwd = generate_password(opts)
        self.selected_password = pwd
        self.outputLabel.setText(pwd)
        strength = evaluate_password_strength(pwd)
        self.strengthBar.setValue(strength.score)
        self.strengthText.setText(f"{strength.label} · {strength.entropy_bits} bits")

    def _copy_current(self) -> None:
        app = QApplication.instance()
        if app is not None and self.selected_password:
            clip = get_shared_clipboard(self)
            secs = getattr(
                getattr(getattr(clip.parent(), "_settings", None), "settings", None),
                "clipboard_clear_seconds",
                DEFAULT_SECRET_CLIPBOARD_SECONDS,
            )
            clip.copy_text(
                self.selected_password,
                is_secret=True,
                clear_after_seconds=secs,
            )
            InfoBar.success(
                title=t("common.copied_title"),
                content=t("pgen.copied_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
                duration=1800,
            )
