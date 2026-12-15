"""Local non-sensitive application preferences persisted in APPDATA."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

MAX_RECENT_FILES = 10
SETTINGS_VERSION = 2
DEFAULT_CLIPBOARD_CLEAR_SECONDS = 300


def default_settings_path() -> Path:
    base = Path(os.environ.get("APPDATA", Path.home()))
    return base / "CipherBook" / "settings.json"


@dataclass(slots=True)
class AppSettings:
    """User preferences stored outside encrypted vaults."""

    theme: str = "auto"
    language: str = "zh"
    recent_files: list[str] = field(default_factory=list)
    auto_lock_minutes: int = 10
    clipboard_clear_seconds: int = DEFAULT_CLIPBOARD_CLEAR_SECONDS
    backup_on_save: bool = True
    settings_version: int = SETTINGS_VERSION


class SettingsManager:
    """Load and save AppSettings JSON safely."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path is not None else default_settings_path()
        self.settings = self.load()

    def load(self) -> AppSettings:
        if not self.path.is_file():
            return AppSettings()
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return AppSettings()
            theme = str(raw.get("theme", "auto"))
            if theme not in {"auto", "light", "dark"}:
                theme = "auto"
            language = str(raw.get("language", "zh")).lower()
            if language not in {"zh", "en"}:
                language = "zh"
            recent_raw = raw.get("recent_files", [])
            recent = (
                [str(item) for item in recent_raw if isinstance(item, str)]
                if isinstance(recent_raw, list)
                else []
            )
            auto_lock = max(0, min(240, int(raw.get("auto_lock_minutes", 10))))
            stored_version = int(raw.get("settings_version", 1))
            clip_sec = max(
                0, min(600, int(raw.get("clipboard_clear_seconds", DEFAULT_CLIPBOARD_CLEAR_SECONDS)))
            )
            migrated = stored_version < SETTINGS_VERSION
            if migrated:
                # 统一将旧版本遗留的短剪贴板超时（如 15s/30s）平滑升级为 5 分钟（300s）
                clip_sec = DEFAULT_CLIPBOARD_CLEAR_SECONDS
            backup = bool(raw.get("backup_on_save", True))
            loaded = AppSettings(
                theme=theme,
                language=language,
                recent_files=recent[:MAX_RECENT_FILES],
                auto_lock_minutes=auto_lock,
                clipboard_clear_seconds=clip_sec,
                backup_on_save=backup,
                settings_version=SETTINGS_VERSION,
            )
            if migrated:
                try:
                    self.path.parent.mkdir(parents=True, exist_ok=True)
                    self.path.write_text(
                        json.dumps(asdict(loaded), ensure_ascii=False, indent=2),
                        encoding="utf-8",
                    )
                except OSError:
                    pass
            return loaded
        except Exception:
            return AppSettings()

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(asdict(self.settings), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def add_recent_file(self, file_path: Path | str) -> None:
        resolved = str(Path(file_path).resolve())
        updated = [resolved, *[item for item in self.settings.recent_files if item != resolved]]
        self.settings.recent_files = updated[:MAX_RECENT_FILES]
        self.save()

    def remove_recent_file(self, file_path: Path | str) -> None:
        target = str(Path(file_path))
        resolved = str(Path(file_path).resolve())
        self.settings.recent_files = [
            item for item in self.settings.recent_files if item not in {target, resolved}
        ]
        self.save()
