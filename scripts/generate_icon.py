"""Generate a multi-resolution Windows .ico file from app_icon.svg using PySide6."""

from __future__ import annotations

import os
import struct
from pathlib import Path

from PySide6.QtCore import QBuffer, QIODevice, Qt
from PySide6.QtGui import QGuiApplication, QImage, QPainter
from PySide6.QtSvg import QSvgRenderer

SIZES = (16, 32, 48, 64, 128, 256)


def build_ico(svg_path: Path, ico_path: Path) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    _app = QGuiApplication.instance() or QGuiApplication([])

    renderer = QSvgRenderer(str(svg_path))
    if not renderer.isValid():
        raise RuntimeError(f"Invalid SVG icon: {svg_path}")

    png_frames: list[tuple[int, bytes]] = []
    for size in SIZES:
        image = QImage(size, size, QImage.Format.Format_ARGB32)
        image.fill(Qt.GlobalColor.transparent)
        painter = QPainter(image)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        renderer.render(painter)
        painter.end()

        buf = QBuffer()
        buf.open(QIODevice.OpenModeFlag.WriteOnly)
        image.save(buf, "PNG")
        png_frames.append((size, bytes(buf.data())))
        buf.close()

    # ICONDIR header: reserved=0, type=1 (icon), count=len(frames)
    header = struct.pack("<HHH", 0, 1, len(png_frames))
    offset = 6 + 16 * len(png_frames)
    entries: list[bytes] = []
    payloads: list[bytes] = []

    for size, png_bytes in png_frames:
        dim = size if size < 256 else 0
        entry = struct.pack(
            "<BBBBHHII",
            dim,
            dim,
            0,
            0,
            1,
            32,
            len(png_bytes),
            offset,
        )
        entries.append(entry)
        payloads.append(png_bytes)
        offset += len(png_bytes)

    ico_path.parent.mkdir(parents=True, exist_ok=True)
    ico_path.write_bytes(header + b"".join(entries) + b"".join(payloads))


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    py_res_dir = root / "src" / "cipherbook_py" / "src" / "cipherbook" / "ui" / "resources"
    rust_assets_dir = root / "src" / "cipherbook" / "crates" / "cipherbook-app" / "assets"
    svg_path = py_res_dir / "app_icon.svg"
    py_ico_path = py_res_dir / "app_icon.ico"
    build_ico(svg_path, py_ico_path)
    rust_assets_dir.mkdir(parents=True, exist_ok=True)
    rust_ico_path = rust_assets_dir / "app_icon.ico"
    rust_svg_path = rust_assets_dir / "app_icon.svg"
    rust_ico_path.write_bytes(py_ico_path.read_bytes())
    rust_svg_path.write_bytes(svg_path.read_bytes())
    print(f"Generated icons: {py_ico_path} and {rust_ico_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
