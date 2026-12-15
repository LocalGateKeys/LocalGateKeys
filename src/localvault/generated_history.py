"""Recently generated passwords: the pure rules (contract 2026-12-01, sections G1 and G2).

A short, device-local list of the passwords the user took from the generator, so a new account's password is not
lost when the save prompt is missed. It lives in the vault's encrypted, never-synced preferences
(``payload["preferences"]["generated_history"]``, like ``travel_mode``) and is read and written by
``app/generated_history_store.py``. This module only parses, prunes, adds and deletes; it never stores or logs a
value. The shared vectors in ``tests/vectors/generated_history`` pin these rules for every platform.
"""
from __future__ import annotations

import re
import secrets
import unicodedata
from collections.abc import Iterable
from typing import Any

PREF_KEY = "generated_history"
SCHEMA = 1
MAX_ENTRIES = 20
MAX_AGE_SECONDS = 30 * 86400
FUTURE_SLACK_SECONDS = 86400
MAX_VALUE_UNITS = 4096
MAX_LABEL = 200
MAX_TIME = 2**53 - 1
_ID = re.compile(r"[0-9a-f]{16}")
_REQUIRED = frozenset({"id", "value", "created_at"})
_OPTIONAL = frozenset({"origin", "label"})


def new_id() -> str:
    """A random entry id (for delete): never derived from the password."""
    return secrets.token_hex(8)


def valid_id(text: Any) -> bool:
    return isinstance(text, str) and _ID.fullmatch(text) is not None


def utf16_units(text: str) -> int:
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def valid_value(value: Any) -> bool:
    """1..4096 UTF-16 code units, no NUL. Stored exactly as taken (no trimming)."""
    return isinstance(value, str) and "\x00" not in value and 1 <= utf16_units(value) <= MAX_VALUE_UNITS


def _entry(row: Any) -> dict[str, Any] | None:
    """The entry as stored, or None for anything malformed (dropped silently)."""
    if not isinstance(row, dict):
        return None
    keys = set(row)
    if not _REQUIRED <= keys or not keys <= _REQUIRED | _OPTIONAL:
        return None
    entry_id, value, created = row["id"], row["value"], row["created_at"]
    if not isinstance(entry_id, str) or not _ID.fullmatch(entry_id):
        return None
    if not valid_value(value):
        return None
    if type(created) is not int or not 0 <= created <= MAX_TIME:
        return None
    clean: dict[str, Any] = {"id": entry_id, "value": value, "created_at": created}
    if "origin" in row:
        if not isinstance(row["origin"], str) or canonical_origin(row["origin"]) != row["origin"]:
            return None
        clean["origin"] = row["origin"]
    if "label" in row:
        label = row["label"]
        if not isinstance(label, str) or not label or label != label.strip() or len(label) > MAX_LABEL:
            return None
        clean["label"] = label
    return clean


def entries_of(stored: Any) -> list[dict[str, Any]]:
    """The valid entries of a stored value (``{"schema": 1, "entries": [...]}`` or a bare list); else ``[]``."""
    rows = stored.get("entries") if isinstance(stored, dict) and stored.get("schema") == SCHEMA else stored
    if not isinstance(rows, list):
        return []
    return [entry for entry in (_entry(row) for row in rows) if entry is not None]


def stored_form(entries: list[dict[str, Any]]) -> dict[str, Any]:
    return {"schema": SCHEMA, "entries": [dict(entry) for entry in entries]}


def _nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def saved_set(passwords: Iterable[Any]) -> frozenset[str]:
    """The current passwords of the saved logins, NFC-normalised (G2: no trimming, no case folding)."""
    return frozenset(_nfc(value) for value in passwords if isinstance(value, str) and value)


def is_saved(value: str, saved: frozenset[str]) -> bool:
    return _nfc(value) in saved


def prune(rows: Any, now: int, saved: frozenset[str]) -> list[dict[str, Any]]:
    """G1 pruning, in order: malformed, older than 30 days, more than a day ahead, saved in a login, duplicates
    (newest kept), the first 20. Newest first, ties by id ascending."""
    now = int(now)
    entries = [entry for entry in (_entry(row) for row in rows) if entry is not None] if isinstance(rows, list) else []
    entries = [e for e in entries if e["created_at"] >= now - MAX_AGE_SECONDS]
    entries = [e for e in entries if e["created_at"] <= now + FUTURE_SLACK_SECONDS]
    entries = [e for e in entries if not is_saved(e["value"], saved)]
    entries.sort(key=lambda e: (-e["created_at"], e["id"]))
    seen: set[str] = set()
    kept: list[dict[str, Any]] = []
    for entry in entries:
        if entry["value"] in seen:
            continue
        seen.add(entry["value"])
        kept.append(entry)
    return kept[:MAX_ENTRIES]


def canonical_origin(raw: Any) -> str | None:
    """The canonical web origin for an address, or None when unknown, not http(s), plain http on a public host,
    or invalid (``import_workflow_rows.canonical_origin_for``)."""
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 4096:
        return None
    from .import_workflow_rows import canonical_origin_for
    from .origin import OriginError

    try:
        origin = canonical_origin_for(raw)
    except (OriginError, ValueError):
        return None
    return origin if origin.startswith(("https://", "http://")) else None


def clean_label(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    label = raw.strip()[:MAX_LABEL].strip()
    return label or None


def make_entry(value: str, now: int, *, origin: Any = None, label: Any = None,
               entry_id: str | None = None) -> dict[str, Any] | None:
    """A new entry, or None for an invalid value. The label is left out when an origin is known."""
    if not valid_value(value):
        return None
    entry: dict[str, Any] = {"id": entry_id or new_id(), "value": value, "created_at": int(now)}
    canonical = canonical_origin(origin)
    if canonical is not None:
        entry["origin"] = canonical
    else:
        text = clean_label(label)
        if text is not None:
            entry["label"] = text
    return entry if _entry(entry) is not None else None


def add(rows: Any, value: str, now: int, saved: frozenset[str], *, origin: Any = None, label: Any = None,
        entry_id: str | None = None) -> list[dict[str, Any]]:
    """The list with ``value`` taken now: appended, then pruned (a saved value is not kept; the same value again
    moves to the top under the new id). An invalid value adds nothing."""
    entries = [entry for entry in (_entry(row) for row in rows) if entry is not None] if isinstance(rows, list) else []
    entry = make_entry(value, now, origin=origin, label=label, entry_id=entry_id)
    if entry is not None:
        entries.append(entry)
    return prune(entries, now, saved)


def delete(rows: Any, entry_id: str) -> list[dict[str, Any]]:
    entries = [entry for entry in (_entry(row) for row in rows) if entry is not None] if isinstance(rows, list) else []
    return [entry for entry in entries if entry["id"] != entry_id]


def public_row(entry: dict[str, Any]) -> dict[str, Any]:
    """What the page may see: never the value."""
    row: dict[str, Any] = {"id": entry["id"], "created_at": entry["created_at"]}
    if "origin" in entry:
        row["origin"] = entry["origin"]
    if "label" in entry:
        row["label"] = entry["label"]
    return row
