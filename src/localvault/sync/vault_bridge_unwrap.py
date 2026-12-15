"""Checking and opening remote records before apply (re-exported by vault_bridge)."""
from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, cast

from localvault.module_lookup import ModuleLookup

from .. import licensing
from ..history import HistoryError, HistoryQuotaError
from ..item_schema import (
    ItemSchemaError,
)
from ..origin import OriginError
from ..totp import TotpError
from ..vault import (
    VaultError,
)
from .engine import ItemState
from .vault_bridge_collections import (
    _check_collection_record,
    _is_reserved_id,
    is_collection_state_id,
)
from .vault_bridge_documents import (
    DOCUMENT_KIND,
    _check_remote_document,
    _document_ref,
    _documents_on,
    _ns_of,
)
from .vault_bridge_entries import (
    _rank_updated_at,
    _Scope,
    _strip_entry_local,
    normal_form,
    wrapper_schema,
)
from .vault_bridge_heir import _unwrap_heir
from .vault_bridge_icons import _unwrap_icon
from .vault_bridge_licences import _is_license_id, _json_copy
from .vault_bridge_types import (
    CATALOG_ID_PREFIX,
    COLLECTION_NS,
    CONFLICT_SUFFIX,
    HEIR_NS,
    ICON_NS,
    ITEM_SCHEMA_MAX,
    ITEM_WRAPPER_SCHEMA,
    LICENSE_NS,
    LINK_ID_PREFIX,
    LOCAL_ONLY_ITEM_FIELDS,
    LOCAL_ONLY_ITEM_PAYLOAD_FIELDS,
    MEMBERSHIP_ID_PREFIX,
    SHARE_LOCAL_ONLY_ITEM_FIELDS,
    UNSYNCED_ITEM_KINDS,
    BridgeError,
)

if TYPE_CHECKING:
    from . import vault_bridge as _bridge
else:  # looked up on vault_bridge when used, so a monkeypatched vault_bridge.<name> reaches this code
    _bridge = ModuleLookup("localvault.sync.vault_bridge")


# --- apply -------------------------------------------------------------------------------


def _unwrap(state: ItemState, *, is_copy: bool) -> tuple[str, dict[str, Any]]:
    """Namespace and a private copy of the record carried by a live state."""
    item = state.item
    # The schema comes first: a newer schema may add wrapper fields, so it is
    # update-needed before the key set is checked (spec Part 1).  Only ``item`` states take schema 2
    # (custom fields on every kind, 2026-11-18): such a wrapper is accepted whatever its record holds, and
    # this device stores and publishes the record by ``wrapper_schema``.  Every other namespace takes 1 only.
    schema = item.get("schema") if isinstance(item, dict) else None
    newest = ITEM_SCHEMA_MAX if isinstance(item, dict) and item.get("ns") == "item" else ITEM_WRAPPER_SCHEMA
    if type(schema) is int and schema > newest:
        raise BridgeError(f"Sync state {state.item_id!r} was written by a newer LocalGateKeys",
                          reason="update-needed", item_id=state.item_id)
    required = {"ns", "schema", "updated_at", "record"}
    allowed = required | {"id"} if is_copy else required
    document = (_documents_on() and isinstance(item, dict) and isinstance(item.get("record"), dict)
                and item.get("ns") == "item" and item["record"].get("kind") == DOCUMENT_KIND)
    if document:
        required = required | {"attachment"}
        allowed = allowed | {"attachment"}
    if not isinstance(item, dict) or not required <= set(item) or set(item) - allowed:
        raise BridgeError(f"Sync state {state.item_id!r} is malformed")
    if type(schema) is not int or schema < 1:
        raise BridgeError(f"Sync state {state.item_id!r} is malformed")
    ns, record = item["ns"], item["record"]
    if ns == LICENSE_NS:
        return ns, _unwrap_license(state, item, is_copy=is_copy)
    if ns == COLLECTION_NS:
        return ns, _unwrap_collection(state, item, is_copy=is_copy)
    if ns == HEIR_NS:
        return ns, _unwrap_heir(state, item, is_copy=is_copy)
    if ns == ICON_NS:
        return ns, _unwrap_icon(state, item, is_copy=is_copy)
    if ns not in ("entry", "item") or not isinstance(record, dict) or _is_reserved_id(state.item_id):
        raise BridgeError(f"Sync state {state.item_id!r} is malformed")
    if item["updated_at"] != _rank_updated_at(record) or type(item["updated_at"]) is not int:
        raise BridgeError(f"Sync state {state.item_id!r} has a rank that does not match its record")
    record = copy.deepcopy(record)
    if is_copy:
        if item.get("id") != state.item_id:
            raise BridgeError(f"Sync conflict copy {state.item_id!r} is malformed")
        record["id"] = state.item_id
    elif record.get("id") != state.item_id:
        raise BridgeError(f"Sync state {state.item_id!r} does not match its record")
    if _ns_of(record) != ns:
        raise BridgeError(f"Sync state {state.item_id!r} is in the wrong namespace")
    if ns == "item" and record.get("kind") in UNSYNCED_ITEM_KINDS:
        if not document:
            raise BridgeError(f"Sync state {state.item_id!r} is a kind that does not sync")
        _check_remote_document(item, record, state.item_id)
    return ns, record


def _unwrap_collection(state: ItemState, item: Mapping[str, Any], *, is_copy: bool) -> dict[str, Any]:
    """The checked record of a collection state (of a conflict copy: the record it was a copy of)."""
    record = item["record"]
    if is_copy:
        if item.get("id") != state.item_id:
            raise BridgeError(f"Sync conflict copy {state.item_id!r} is malformed")
        kind = record.get("kind") if isinstance(record, dict) else None
        key = {"collection": ("collection_id", CATALOG_ID_PREFIX), "membership": ("item_id", MEMBERSHIP_ID_PREFIX),
               "share-link": ("collection_id", LINK_ID_PREFIX)}.get(kind) if isinstance(kind, str) else None
        if key is None or not isinstance(record.get(key[0]), str):
            raise BridgeError(f"Sync state {state.item_id!r} is malformed")
        state_id = key[1] + record[key[0]]
    else:
        state_id = state.item_id
        if not is_collection_state_id(state_id):
            raise BridgeError(f"Sync state {state_id!r} is malformed")
    record = _check_collection_record(state_id, record)
    if item["updated_at"] != _rank_updated_at(record) or type(item["updated_at"]) is not int:
        raise BridgeError(f"Sync state {state.item_id!r} has a rank that does not match its record")
    return record


def _without_local_fields(ns: str, record: Mapping[str, Any], scope: _Scope | None = None) -> dict[str, Any]:
    """A copy of a remote record without the fields ``apply`` replaces with this device's own.

    In a share the collection tag is kept: it is part of what the peer published (and checked).
    """
    rec = copy.deepcopy(dict(record))
    if ns == "entry":
        _strip_entry_local(rec)
        return rec
    for name in (LOCAL_ONLY_ITEM_FIELDS if scope is None else SHARE_LOCAL_ONLY_ITEM_FIELDS):
        rec.pop(name, None)
    payload = rec.get("payload")
    if isinstance(payload, dict):
        for name in LOCAL_ONLY_ITEM_PAYLOAD_FIELDS:
            payload.pop(name, None)
    return rec


def _check_share_record(state: ItemState, ns: str, record: Mapping[str, Any], scope: _Scope | None) -> None:
    """In a share, a remote record must be a typed item that claims exactly the share's collection."""
    if scope is None:
        return
    if ns != "item":
        raise BridgeError(f"Sync state {state.item_id!r} is not an item of the shared collection",
                          item_id=state.item_id)
    if record.get("collection_ids") != [scope.collection_id]:
        raise BridgeError(f"Sync state {state.item_id!r} claims another collection", item_id=state.item_id)


def _unwrap_remote(state: ItemState, scope: _Scope | None = None) -> tuple[str, dict[str, Any]]:
    """``_unwrap`` of a live remote upsert, with its record normalised as ``apply`` will store it.

    Local-only fields are stripped before the check: ``apply`` drops whatever a peer
    sent there (each device keeps its own), so a bad value in one never refuses the record.
    """
    ns, record = _unwrap(state, is_copy=False)
    _check_share_record(state, ns, record, scope)
    if ns not in (LICENSE_NS, COLLECTION_NS, HEIR_NS, ICON_NS):
        try:
            normal_form(ns, _without_local_fields(ns, record, scope), scope)
        except (VaultError, ItemSchemaError, TotpError, OriginError) as exc:
            raise BridgeError(f"Remote record {state.item_id!r} is invalid: {exc}") from None
    return ns, record


def check_remote_state(state: ItemState) -> str | None:
    """Why ``apply`` would refuse a remote upsert of *state*, else None.

    The reason is ``"bad-remote"`` or ``"update-needed"``, from the same checks
    ``apply`` runs before it stores the state.  Tombstones and licence states
    that ``apply`` drops quietly (no licence keys in this build, or revoked)
    give None.  ``apply`` may still refuse a record for reasons that depend on
    this vault (an id used by another kind of record), so callers keep
    handling its errors.
    """
    if state.deleted or _bridge._quiet_license(state):
        return None
    try:
        with _bridge._blame(state.item_id):
            _unwrap_remote(state)
    except BridgeError as exc:
        return exc.reason or "bad-remote"
    return None


def _unwrap_license(state: ItemState, item: Mapping[str, Any], *, is_copy: bool) -> dict[str, Any]:
    """The verified bundle of a licence state; its id must be ``sync_state_id`` of its licence."""
    record = item["record"]
    if is_copy or "id" in item or not _is_license_id(state.item_id):
        raise BridgeError(f"Licence state {state.item_id!r} is malformed")
    if type(item["updated_at"]) is not int or item["updated_at"] != 0:
        raise BridgeError(f"Licence state {state.item_id!r} is malformed")
    try:
        bundle = _json_copy(record)
        lic = licensing.verify_bundle(bundle)
    except licensing.LicenseError as exc:
        if exc.reason in ("unknown-key", "bad-alg") or licensing.newer_format(record):
            # Signed with a key or in a format only a newer LocalGateKeys knows.
            raise BridgeError(f"Licence state {state.item_id!r} needs a newer LocalGateKeys",
                              reason="update-needed", item_id=state.item_id) from None
        raise BridgeError(f"Licence state {state.item_id!r} does not verify ({exc.reason})") from None
    except (TypeError, ValueError, RecursionError):
        raise BridgeError(f"Licence state {state.item_id!r} is malformed") from None
    if licensing.sync_state_id(lic.license_id) != state.item_id:
        raise BridgeError(f"Licence state {state.item_id!r} does not match its licence")
    return cast("dict[str, Any]", bundle)


def _with_suffix(text: Any, limit: int) -> Any:
    if not isinstance(text, str) or text.endswith(CONFLICT_SUFFIX):
        return text
    return text[: max(0, limit - len(CONFLICT_SUFFIX))] + CONFLICT_SUFFIX


def _remote_wrapper(ns: str, record: Mapping[str, Any]) -> dict[str, Any]:
    out = {"ns": ns, "schema": wrapper_schema(ns, record), "updated_at": _rank_updated_at(record),
           "record": copy.deepcopy(dict(record))}
    if ns == "item" and record.get("kind") == DOCUMENT_KIND and _documents_on():
        out["attachment"] = _document_ref(record)
    return out


def _history_error(exc: HistoryError) -> BridgeError:
    if isinstance(exc, HistoryQuotaError):
        return BridgeError(f"Item history is full ({exc}); remove old versions and sync again",
                           reason="history-quota")
    return BridgeError(f"Item history could not be updated: {exc}", reason="history-error")
