"""Which features a device no longer accepts first-kind capability files for, per sync group (``attachment_flow``).

Once every other current member of a folder group has a valid second-kind capability file for a feature
(``.lgkcap2`` / ``.lgkcol2`` / ``.lgkicon2``), this device pins that feature for the group: from then on only
the second kind counts there, so a copied heartbeat or early view under a first-kind name no longer makes a member
look capable.

The pins live in ``sync-capability-pins.json`` in the data folder (like ``device_settings``), never in the vault:
the vault payload travels in backups and its sync state is parsed strictly by every app, and a pin must stay on
this device. Format::

    {"version": 1, "pins": {<group_id>: {<device_id>: [<feature>, ...]}}}

Everything fails soft: a missing, unreadable, oversized or damaged file, or a wrong-typed entry, reads as "no pin",
which is the behaviour before pins existed (first-kind files count). A failed write keeps the old file.

``ENABLED`` is False for now: every app writes and accepts second-kind files, but nothing is pinned or read as
pinned, so first-kind files keep counting everywhere. A pinned group counts a member whose app writes only
first-kind files as not capable, and every app released before second-kind files existed is such a member:
turn this on (here and in the Kotlin and Swift ``CapabilityPins``) only once every platform's released app has
written second-kind files for a while (``docs/PENDING.md``).
"""
from __future__ import annotations

import json
import threading
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from ..config import atomic_write_json, data_dir
from .engine import is_valid_id

FILENAME = "sync-capability-pins.json"
VERSION = 1
#: Features that have second-kind capability files (``attachment_flow.CAP_V2_FEATURES``).
FEATURES = frozenset({"documents", "collections", "icons"})
MAX_BYTES = 64 * 1024
#: At most this many (group, device) entries; past it no new pin is stored (the window stays open there).
MAX_ENTRIES = 256
#: Whether pins are stored and honoured (module docstring). Off: ``load`` is empty and ``add`` stores nothing.
ENABLED = False

_lock = threading.Lock()


def _path() -> Path:
    return data_dir() / FILENAME


def _read_all(path: Path) -> dict[str, dict[str, list[str]]]:
    try:
        if path.is_symlink() or not path.is_file():
            return {}
        with path.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            return {}
        doc: Any = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(doc, dict) or doc.get("version") != VERSION or not isinstance(doc.get("pins"), dict):
        return {}
    out: dict[str, dict[str, list[str]]] = {}
    for group_id, devices in doc["pins"].items():
        if not is_valid_id(group_id) or not isinstance(devices, dict):
            continue
        for device_id, features in devices.items():
            if not is_valid_id(device_id) or not isinstance(features, list):
                continue
            kept = sorted({f for f in features if isinstance(f, str) and f in FEATURES})
            if kept:
                out.setdefault(group_id, {})[device_id] = kept
    return out


def load(group_id: str, device_id: str) -> frozenset[str]:
    """The features *device_id* pinned in *group_id* (empty when none or when the file cannot be read)."""
    if not ENABLED:
        return frozenset()
    return frozenset(_read_all(_path()).get(group_id, {}).get(device_id, ()))


def add(group_id: str, device_id: str, features: Iterable[str]) -> bool:
    """Pin *features* for (*group_id*, *device_id*); whether the file now holds them. Never raises."""
    new = {f for f in features if f in FEATURES}
    if not ENABLED or not new or not is_valid_id(group_id) or not is_valid_id(device_id):
        return False
    with _lock:
        try:
            path = _path()
            pins = _read_all(path)
            have = set(pins.get(group_id, {}).get(device_id, ()))
            if new <= have:
                return True
            if not have and sum(len(d) for d in pins.values()) >= MAX_ENTRIES:
                return False
            pins.setdefault(group_id, {})[device_id] = sorted(have | new)
            atomic_write_json(path, {"version": VERSION, "pins": pins})
        except (OSError, ValueError):
            return False
    return True


__all__ = ["ENABLED", "FEATURES", "FILENAME", "add", "load"]
