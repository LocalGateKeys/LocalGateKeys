import ast
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]


def test_multires_icon_assets_are_valid():
    icons = ROOT / 'assets' / 'icons'
    for size in (16, 20, 24, 32, 40, 48, 64, 96, 128, 256):
        path = icons / f'app_{size}.png'
        assert path.exists()
        with Image.open(path) as im:
            assert im.size == (size, size)
    assert (icons / 'localgatekeys.ico').exists()


def test_changed_python_parses():
    for rel in (
        'src/localvault/agent.py',
        'src/localvault/settings_ui.py',
        'src/localvault/tray.py',
    ):
        ast.parse((ROOT / rel).read_text(encoding='utf-8'))
