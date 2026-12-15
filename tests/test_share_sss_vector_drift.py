"""The committed share and SSS vectors (read by the Kotlin and Swift cores) match what their generators write now."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

VECTORS = Path(__file__).resolve().parent / "vectors"


def _generator(kind: str):
    spec = importlib.util.spec_from_file_location(f"lgk_{kind}_vector_generator", VECTORS / kind / "generate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("kind", ["share", "sss"])
def test_generator_output_matches_the_committed_vectors(kind: str, tmp_path: Path) -> None:
    out = tmp_path / "v1.json"
    _generator(kind).main(out)
    assert out.read_bytes() == (VECTORS / kind / "v1.json").read_bytes()
