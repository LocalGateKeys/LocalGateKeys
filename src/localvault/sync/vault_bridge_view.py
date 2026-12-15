"""The local view of the vault sent to peers (re-exported by vault_bridge)."""
from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from localvault.module_lookup import ModuleLookup

from .engine import EngineError, ItemState, bump, is_valid_id
from .vault_bridge_collections import _collection_view, _is_reserved_id, is_collection_state_id
from .vault_bridge_documents import (
    _documents,
    _live_meta,
    _live_records,
    _load_meta,
    _raw_meta,
    _store_meta,
    _tomb_meta,
    _view_wrapper,
    prune_tombstones,
)
from .vault_bridge_entries import (
    _check_device,
    _check_lease,
    _check_now,
    _Scope,
    _scope_for,
    _tagged,
    wrapper_digest,
)
from .vault_bridge_heir import _is_heir_id, _local_heir_wrapper
from .vault_bridge_icons import _icon_parts, is_icon_state_id
from .vault_bridge_licences import _is_license_id, _published_licenses
from .vault_bridge_types import (
    _MAX_INT53,
    HEIR_STATE_ID,
    LINK_ID_PREFIX,
    MAX_SYNC_RECORDS,
    UNSYNCED_ITEM_KINDS,
    BridgeError,
    LocalView,
)

if TYPE_CHECKING:
    from . import vault_bridge as _bridge
else:  # looked up on vault_bridge when used, so a monkeypatched vault_bridge.<name> reaches this code
    _bridge = ModuleLookup("localvault.sync.vault_bridge")


# --- local_view --------------------------------------------------------------------------

#: ``LocalView.skipped`` reason of an item whose stored vector cannot be bumped (audit M-6).
COUNTER_OVERFLOW = "version counter overflow"


def _bumped(vv: Mapping[str, int], device_id: str) -> dict[str, int] | None:
    """``bump(vv, device_id)``, or None when this device's counter would overflow."""
    if vv.get(device_id, 0) >= _MAX_INT53:
        return None
    return bump(vv, device_id)


def local_view(session: Any, lease: Any, *, device_id: str, now: int, collection_id: str | None = None,
               collections: bool = False, icons: bool = False) -> LocalView:
    """Engine states for every synced record and tombstone, documents included (``_local_view``).

    With *collection_id*: the view of that collection's share group (module docstring), no documents.
    With *collections* (personal group only, every peer of the run reads them): the collection
    states too (module docstring "Personal collections"); without, they are left alone.
    With *icons* (personal group only, every peer of the run reads them): the custom item icon states too
    (module docstring "Custom item icons"); without, they are left alone.
    """
    if collection_id is not None:
        _check_lease(session, lease)
    scope = _scope_for(session, collection_id)
    if scope is not None:
        return _local_view(session, lease, device_id=device_id, now=now, scope=scope)
    with _documents(session):
        return _local_view(session, lease, device_id=device_id, now=now, collections=collections, icons=icons)


def _shared_records(payload: Mapping[str, Any], scope: _Scope) -> dict[str, tuple[str, dict[str, Any]]]:
    """The live typed items tagged with the share's collection (documents never: no ``_documents``)."""
    return {item_id: (ns, record) for item_id, (ns, record) in _live_records(payload).items()
            if ns == "item" and record.get("kind") not in UNSYNCED_ITEM_KINDS and _tagged(record, scope)}


def _local_view(session: Any, lease: Any, *, device_id: str, now: int, scope: _Scope | None = None,
                collections: bool = False, icons: bool = False) -> LocalView:
    """Engine states for every synced record and tombstone; persists changed meta.

    A live record that fails validation is skipped (``result.skipped``): it
    gets no state and its meta is left alone, so it is never turned into a
    tombstone and every other record still syncs.
    """
    _check_lease(session, lease)
    _check_device(device_id)
    _check_now(now)
    payload = session._require_typed_catalog()
    stored_meta = _load_meta(payload, scope)
    meta = prune_tombstones(stored_meta, now)
    states: dict[str, ItemState] = {}
    skipped: dict[str, str] = {}
    live = _live_records(payload) if scope is None else _shared_records(payload, scope)
    licenses = _published_licenses(payload) if scope is None else {}
    read_only = scope is not None and scope.read_only
    try:
        for item_id, (ns, record) in live.items():
            m = meta.get(item_id)
            if not is_valid_id(item_id) or _is_reserved_id(item_id):
                skipped[item_id] = "invalid-id"
                continue
            try:
                wrapper = _view_wrapper(ns, record, m, scope)
            except BridgeError as exc:
                skipped[item_id] = str(exc)
                continue
            if m is None or m["deleted"] or m["digest"] != wrapper_digest(wrapper):
                if read_only:  # a local change of a read-only share is never published
                    continue
                vv = _bumped(m["vv"] if m else {}, device_id)
                if vv is None:  # a vector stored before the plausibility rule: skip only this item
                    skipped[item_id] = COUNTER_OVERFLOW
                    continue
                m = _live_meta(wrapper, vv)
                meta[item_id] = m
            states[item_id] = ItemState(item_id, m["vv"], False, None, wrapper)
        for item_id, wrapper in licenses.items():
            m = meta.get(item_id)
            if m is None or m["deleted"] or m["digest"] != wrapper_digest(wrapper):
                vv = _bumped(m["vv"] if m else {}, device_id)
                if vv is None:
                    skipped[item_id] = COUNTER_OVERFLOW
                    continue
                m = _live_meta(wrapper, vv)
                meta[item_id] = m
            states[item_id] = ItemState(item_id, m["vv"], False, None, wrapper)
        if scope is None:  # the plan is never published to a share group
            _heir_state(payload, meta, states, skipped, device_id, now)
        for item_id, m in list(meta.items()):
            if item_id in live:  # includes skipped records: they are live, just unreadable
                continue
            if _is_license_id(item_id):  # a licence is never deleted: one no longer published just goes quiet
                continue
            if is_collection_state_id(item_id):  # collection states: ``_collection_states`` below
                continue
            if _is_heir_id(item_id):  # the plan's own state (``_heir_state``)
                continue
            if is_icon_state_id(item_id):  # icon states: ``_icon_states`` below
                continue
            if not is_valid_id(item_id):  # stale meta under an unsyncable id: leave it alone
                continue
            if not m["deleted"]:
                if read_only:  # a local delete or untag of a read-only share is never published
                    continue
                vv = _bumped(m["vv"], device_id)
                if vv is None:  # cannot record the delete without an overflow: publish nothing for it
                    continue
                m = _tomb_meta(vv, now)
                meta[item_id] = m
            states[item_id] = ItemState(item_id, m["vv"], True, m["deleted_at"], None)
        if scope is None and collections:
            meta = _collection_states(session, payload, live, skipped, meta, states, device_id, now)
        if scope is None and icons:
            meta = _icon_states(payload, live, skipped, meta, states, device_id, now)
    except EngineError as exc:
        raise BridgeError(f"Vault content cannot be synced: {exc}") from None
    if len(meta) > MAX_SYNC_RECORDS:
        raise BridgeError("Sync metadata exceeds its bound")
    current = _raw_meta(payload, scope)
    if meta != stored_meta or not isinstance(current, dict) or current.get("device_id") != device_id:
        with _bridge.sync_only_save(session), session.transaction():
            payload = session._require_typed_catalog()
            _store_meta(payload, device_id, meta, scope)
            _check_lease(session, lease)
    return LocalView(states, skipped)


def _collection_states(session: Any, payload: Mapping[str, Any], live: Mapping[str, tuple[str, dict[str, Any]]],
                       skipped: Mapping[str, str], meta: dict[str, dict[str, Any]], states: dict[str, ItemState],
                       device_id: str, now: int) -> dict[str, dict[str, Any]]:
    """Add the collection states to *states*; returns the meta to store.

    A change of a state this device stands for is a local edit (bumped vector), a state it no longer
    has becomes a tombstone.  A relayed share link is published only exactly as it was received.
    When the view would exceed ``MAX_SYNC_RECORDS`` no collection state is published and their meta
    is left as it was (collections wait; everything else still syncs).
    """
    view = _collection_view(session, payload, live, skipped)
    work = dict(meta)
    found: dict[str, ItemState] = {}
    for item_id, wrapper in view.own.items():
        m = work.get(item_id)
        if m is None or m["deleted"] or m["digest"] != wrapper_digest(wrapper):
            vv = _bumped(m["vv"] if m else {}, device_id)
            if vv is None:
                continue
            m = work[item_id] = _live_meta(wrapper, vv)
        found[item_id] = ItemState(item_id, m["vv"], False, None, wrapper)
    for item_id, wrapper in view.relay.items():
        m = work.get(item_id)
        if m is not None and not m["deleted"] and m["digest"] == wrapper_digest(wrapper):
            found[item_id] = ItemState(item_id, m["vv"], False, None, wrapper)
    for item_id, m in list(work.items()):
        if not is_collection_state_id(item_id) or item_id in view.own or item_id in view.quiet:
            continue
        if item_id in view.relay:
            continue  # a relayed link that changed here (not as received) goes quiet until it comes again
        if item_id.startswith(LINK_ID_PREFIX) and not view.links_known:
            continue
        if not m["deleted"]:
            vv = _bumped(m["vv"], device_id)
            if vv is None:
                continue
            m = work[item_id] = _tomb_meta(vv, now)
        found[item_id] = ItemState(item_id, m["vv"], True, m["deleted_at"], None)
    if len(states) + len(found) > MAX_SYNC_RECORDS or len(work) > MAX_SYNC_RECORDS:
        return meta
    states.update(found)
    return work


def _icon_states(payload: Mapping[str, Any], live: Mapping[str, tuple[str, dict[str, Any]]],
                 skipped: Mapping[str, str], meta: dict[str, dict[str, Any]], states: dict[str, ItemState],
                 device_id: str, now: int) -> dict[str, dict[str, Any]]:
    """Add the custom item icon states to *states*; returns the meta to store.

    An icon chosen or changed here is a local edit (bumped vector); an icon this vault no longer has (cleared,
    or its item deleted or in Recently deleted) becomes a tombstone.  Over ``MAX_SYNC_RECORDS`` no icon state
    is published and their meta is left as it was (icons wait; everything else still syncs).
    """
    own, quiet = _icon_parts(payload, live, skipped)
    work = dict(meta)
    found: dict[str, ItemState] = {}
    for item_id, wrapper in own.items():
        m = work.get(item_id)
        if m is None or m["deleted"] or m["digest"] != wrapper_digest(wrapper):
            vv = _bumped(m["vv"] if m else {}, device_id)
            if vv is None:
                continue
            m = work[item_id] = _live_meta(wrapper, vv)
        found[item_id] = ItemState(item_id, m["vv"], False, None, wrapper)
    for item_id, m in list(work.items()):
        if not is_icon_state_id(item_id) or item_id in own or item_id in quiet:
            continue
        if not m["deleted"]:
            vv = _bumped(m["vv"], device_id)
            if vv is None:
                continue
            m = work[item_id] = _tomb_meta(vv, now)
        found[item_id] = ItemState(item_id, m["vv"], True, m["deleted_at"], None)
    if len(states) + len(found) > MAX_SYNC_RECORDS or len(work) > MAX_SYNC_RECORDS:
        return meta
    states.update(found)
    return work


def _heir_state(payload: Mapping[str, Any], meta: dict[str, dict[str, Any]], states: dict[str, ItemState],
                skipped: dict[str, str], device_id: str, now: int) -> None:
    """The plan's state for ``local_view``: live (bumped when changed here), a tombstone once removed, or none."""
    try:
        wrapper = _local_heir_wrapper(payload)
    except BridgeError as exc:
        skipped[HEIR_STATE_ID] = str(exc)  # a damaged plan is never published, nor deleted elsewhere
        return
    m = meta.get(HEIR_STATE_ID)
    if wrapper is not None:
        if m is None or m["deleted"] or m["digest"] != wrapper_digest(wrapper):
            vv = _bumped(m["vv"] if m else {}, device_id)
            if vv is None:
                skipped[HEIR_STATE_ID] = COUNTER_OVERFLOW
                return
            m = _live_meta(wrapper, vv)
            meta[HEIR_STATE_ID] = m
        states[HEIR_STATE_ID] = ItemState(HEIR_STATE_ID, m["vv"], False, None, wrapper)
        return
    if m is None:
        return
    if not m["deleted"]:
        vv = _bumped(m["vv"], device_id)
        if vv is None:
            return
        m = _tomb_meta(vv, now)
        meta[HEIR_STATE_ID] = m
    states[HEIR_STATE_ID] = ItemState(HEIR_STATE_ID, m["vv"], True, m["deleted_at"], None)
