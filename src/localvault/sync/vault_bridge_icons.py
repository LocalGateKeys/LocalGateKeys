"""Custom item icon states in sync (contract 2026-11-30 "custom item icons"; re-exported by vault_bridge).

One state per item with a custom icon: id ``ic:<item id>``, wrapper ``{"ns": "icon", "schema": 1,
"updated_at": <record.updated_at>, "record": <record>}``, record exactly ``kind`` ("icon"), ``item_id``,
``updated_at`` and one of ``png`` / ``logo`` / ``glyph``.  "Automatic icon" is the absence of a state (a
tombstone).  Icon states are only exchanged with peers that advertise the ``icons`` feature (LAN) or publish an
``.lgkicon`` capability file (folder); see ``vault_bridge`` "Custom item icons".
"""
from __future__ import annotations

import base64
import binascii
import copy
import re
from collections.abc import Mapping
from typing import Any

from .engine import ItemState
from .vault_bridge_types import (
    _MAX_INT53,
    ICON_ID_PREFIX,
    ICON_MAX_SIDE,
    ICON_NS,
    ICON_PNG_MAX_BYTES,
    ITEM_WRAPPER_SCHEMA,
    BridgeError,
)

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
#: Longest base64 text of ICON_PNG_MAX_BYTES bytes (checked before decoding).
_MAX_PNG_TEXT = 4 * ((ICON_PNG_MAX_BYTES + 2) // 3)
_LOGO = re.compile(r"[a-z0-9]{1,64}")
_GLYPH = re.compile(r"[a-z_]{1,32}")
_CHOICE_KEYS = ("png", "logo", "glyph")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def is_icon_state_id(item_id: Any) -> bool:
    """Whether *item_id* is in the icon state id space (``ic:`` prefix; reserved, never an entry or item)."""
    return isinstance(item_id, str) and item_id.startswith(ICON_ID_PREFIX)


def png_bytes_ok(raw: bytes) -> bool:
    """The raw-byte checks of a picture icon (I1): 1..32768 bytes, PNG signature, IHDR width and height 1..256."""
    if not 24 <= len(raw) <= ICON_PNG_MAX_BYTES or not raw.startswith(PNG_SIGNATURE):
        return False
    width, height = int.from_bytes(raw[16:20], "big"), int.from_bytes(raw[20:24], "big")
    return 1 <= width <= ICON_MAX_SIDE and 1 <= height <= ICON_MAX_SIDE


def png_text_ok(text: Any) -> bool:
    """Whether *text* is canonical standard base64 (padding, no whitespace) of bytes that pass ``png_bytes_ok``."""
    if not isinstance(text, str) or not 0 < len(text) <= _MAX_PNG_TEXT or not text.isascii():
        return False
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return False
    return base64.b64encode(raw).decode("ascii") == text and png_bytes_ok(raw)


def choice_ok(key: str, value: Any) -> bool:
    """Whether ``{key: value}`` is a well-formed icon choice (unknown but well-formed logos and glyphs pass)."""
    if not isinstance(value, str):
        return False
    if key == "png":
        return png_text_ok(value)
    if key == "logo":
        return _LOGO.fullmatch(value) is not None
    if key == "glyph":
        return _GLYPH.fullmatch(value) is not None
    return False


def _canonical_uuid(value: Any) -> bool:
    return isinstance(value, str) and _UUID.fullmatch(value) is not None


def _int53(value: Any) -> bool:
    return type(value) is int and 0 <= value <= _MAX_INT53


def check_icon_record(state_id: str, record: Any) -> dict[str, Any]:
    """A private copy of an icon state's record; ``BridgeError`` (bad-remote) unless it is exactly well formed."""
    bad = BridgeError(f"Sync state {state_id!r} is malformed")
    if not isinstance(record, dict):
        raise bad
    choice = [k for k in _CHOICE_KEYS if k in record]
    if len(choice) != 1 or set(record) != {"kind", "item_id", "updated_at", choice[0]}:
        raise bad
    if (record["kind"] != "icon" or not _canonical_uuid(record["item_id"])
            or state_id != ICON_ID_PREFIX + record["item_id"] or not _int53(record["updated_at"])
            or not choice_ok(choice[0], record[choice[0]])):
        raise bad
    return copy.deepcopy(record)


def icon_record(item_id: str, stored: Mapping[str, Any]) -> dict[str, Any]:
    """The synced record of one stored choice (``{"png"|"logo"|"glyph": value, "updated_at": int}``)."""
    (key,) = [k for k in _CHOICE_KEYS if k in stored]
    return {"kind": "icon", "item_id": item_id, "updated_at": stored.get("updated_at", 0), key: stored[key]}


def icon_wrapper(record: Mapping[str, Any]) -> dict[str, Any]:
    rec = copy.deepcopy(dict(record))
    return {"ns": ICON_NS, "schema": ITEM_WRAPPER_SCHEMA, "updated_at": rec["updated_at"], "record": rec}


def _icon_parts(payload: Mapping[str, Any], live: Mapping[str, Any],
                skipped: Mapping[str, str]) -> tuple[dict[str, dict[str, Any]], set[str]]:
    """(own, quiet) of this vault's icon states.

    *own*: state id -> wrapper for every live item (in *live*, not *skipped*) with a well-formed stored icon.
    *quiet*: ids to leave alone this run (no state, meta untouched): the item is in the vault but not synced
    now (unreadable, an unconfirmed passkey, a document while documents are off) or its stored icon is
    malformed.  An icon of an item that is not in the vault's items or logins at all counts as absent.
    """
    from ..item_icon_choice import live_ids, raw_map, valid_value

    present = live_ids(payload)
    own: dict[str, dict[str, Any]] = {}
    quiet: set[str] = set()
    for item_id, value in raw_map(payload).items():
        if not isinstance(item_id, str) or item_id not in present:
            continue
        sid = ICON_ID_PREFIX + item_id
        stored = valid_value(value)
        if item_id not in live or item_id in skipped or stored is None:
            quiet.add(sid)
            continue
        try:
            own[sid] = icon_wrapper(check_icon_record(sid, icon_record(item_id, stored)))
        except BridgeError:
            quiet.add(sid)  # an id that is not a canonical uuid: never published
    return own, quiet


def _unwrap_icon(state: ItemState, item: Mapping[str, Any], *, is_copy: bool) -> dict[str, Any]:
    """The checked record of an icon state (of a conflict copy: the record it was a copy of)."""
    record = item["record"]
    if is_copy:
        if item.get("id") != state.item_id or is_icon_state_id(state.item_id) or not isinstance(record, dict) \
                or not isinstance(record.get("item_id"), str):
            raise BridgeError(f"Sync conflict copy {state.item_id!r} is malformed")
        state_id = ICON_ID_PREFIX + record["item_id"]
    else:
        state_id = state.item_id
        if "id" in item or not is_icon_state_id(state_id):
            raise BridgeError(f"Sync state {state_id!r} is malformed")
    record = check_icon_record(state_id, record)
    if type(item["updated_at"]) is not int or item["updated_at"] != record["updated_at"]:
        raise BridgeError(f"Sync state {state.item_id!r} has a rank that does not match its record")
    return record
