"""Late name lookup on a module, for code split out of a large module into helpers.

A module split into parts keeps re-exporting every name, and tests monkeypatch names on the
original module (``backup._derive``, ``vault_bridge.load_sync_state``, ...). Code that moved into a
part looks those names up through a ``ModuleLookup`` of the original module, so it sees the patched
value exactly as it did before the split.
"""
from __future__ import annotations

import importlib
from typing import Any


class ModuleLookup:
    """Resolves ``lookup.name`` as ``<module>.name`` each time it is used."""

    __slots__ = ("_module",)

    def __init__(self, module: str) -> None:
        self._module = module

    def __getattr__(self, name: str) -> Any:
        return getattr(importlib.import_module(self._module), name)
