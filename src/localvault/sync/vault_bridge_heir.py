"""Emergency access plan records in sync (re-exported by vault_bridge)."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, cast

from .engine import ItemState
from .vault_bridge_licences import _json_copy
from .vault_bridge_types import _HEIR_PREF, HEIR_NS, HEIR_STATE_ID, ITEM_WRAPPER_SCHEMA, BridgeError

# --- emergency access plan (namespace "heir") ----------------------------------------------


def _is_heir_id(item_id: Any) -> bool:
    return cast(bool, item_id == HEIR_STATE_ID)


def _heir_record(payload: Mapping[str, Any]) -> dict[str, Any] | None:
    prefs = payload.get("preferences")
    value = prefs.get(_HEIR_PREF) if isinstance(prefs, dict) else None
    return value if isinstance(value, dict) else None


def _heir_wrapper(synced: Mapping[str, Any]) -> dict[str, Any]:
    return {"ns": HEIR_NS, "schema": ITEM_WRAPPER_SCHEMA, "updated_at": synced["created"],
            "record": _json_copy(dict(synced))}


def _local_heir_wrapper(payload: Mapping[str, Any]) -> dict[str, Any] | None:
    """The synced wrapper of this vault's plan, ``None`` without one; a damaged plan raises ``BridgeError``."""
    from .. import heir

    record = _heir_record(payload)
    if record is None:
        return None
    try:
        return _heir_wrapper(heir.synced_record(record))
    except heir.HeirError:
        raise BridgeError("The emergency access plan is damaged") from None


def _unwrap_heir(state: ItemState, item: Mapping[str, Any], *, is_copy: bool) -> dict[str, Any]:
    """The checked synced plan record of a ``heir`` state (a conflict copy keeps its own id)."""
    from .. import heir

    if (not is_copy and ("id" in item or not _is_heir_id(state.item_id))) or (is_copy and _is_heir_id(state.item_id)):
        raise BridgeError(f"Emergency access state {state.item_id!r} is malformed")
    record = item["record"]
    try:
        heir.merge_synced(None, record)
    except (heir.HeirError, TypeError, ValueError):
        raise BridgeError(f"Emergency access state {state.item_id!r} is malformed") from None
    if type(item["updated_at"]) is not int or item["updated_at"] != record["created"]:
        raise BridgeError(f"Emergency access state {state.item_id!r} has a rank that does not match its record")
    return cast("dict[str, Any]", _json_copy(record))


def _store_heir(payload: dict[str, Any], incoming: Mapping[str, Any]) -> dict[str, Any]:
    """Merge a remote synced plan into this vault's plan; returns the stored record's synced wrapper."""
    from .. import heir

    try:
        stored = heir.merge_synced(_heir_record(payload), incoming)
    except heir.HeirError:
        raise BridgeError("The emergency access plan cannot be merged") from None
    prefs = payload.get("preferences")
    if not isinstance(prefs, dict):
        prefs = payload["preferences"] = {}
    prefs[_HEIR_PREF] = stored
    return _heir_wrapper(heir.synced_record(stored))
