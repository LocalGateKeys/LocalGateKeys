"""Applying remote states to the vault (re-exported by vault_bridge)."""
from __future__ import annotations

import contextlib
from collections.abc import Iterator, Mapping
from typing import Any, cast

from .. import licensing
from ..item_schema import (
    MAX_TITLE,
    ItemSchemaError,
)
from ..session_guard import StaleSession
from ..vault import (
    VaultLockedError,
)
from . import vault_bridge_siblings as sibling_store
from .engine import EngineError, ItemState, MergeOutcome, bump, is_valid_id
from .vault_bridge_applier import _Applier, _Collections, _Icons
from .vault_bridge_bases import remember_pairs
from .vault_bridge_collections import _is_reserved_id, is_collection_state_id
from .vault_bridge_documents import (
    _documents,
    _live_meta,
    _live_records,
    _load_meta,
    _require_attachment,
    _store_meta,
    _tomb_meta,
    _view_wrapper,
)
from .vault_bridge_entries import (
    _check_device,
    _check_lease,
    _check_now,
    _Scope,
    _scope_for,
    wrapper_digest,
)
from .vault_bridge_heir import _heir_record, _is_heir_id, _local_heir_wrapper, _store_heir
from .vault_bridge_icons import is_icon_state_id
from .vault_bridge_licences import _is_license_id, _published_licenses
from .vault_bridge_types import (
    _HEIR_PREF,
    _MAX_ENTRY_LABEL,
    _MAX_SAVED_HISTORY_ROWS,
    CATALOG_ID_PREFIX,
    COLLECTION_NS,
    HEIR_NS,
    ICON_ID_PREFIX,
    ICON_NS,
    LICENSE_NS,
    LINK_ID_PREFIX,
    MAX_SYNC_RECORDS,
    MEMBERSHIP_ID_PREFIX,
    TOMBSTONE_MAX_AGE_DAYS,
    ApplyReport,
    BridgeError,
    _log,
)
from .vault_bridge_unwrap import (
    _check_share_record,
    _remote_wrapper,
    _unwrap,
    _unwrap_remote,
    _with_suffix,
)


def _is_collection_state(state: ItemState) -> bool:
    """A collection state, or a conflict copy of one (its id is a plain uuid)."""
    return is_collection_state_id(state.item_id) or (
        isinstance(state.item, dict) and state.item.get("ns") == COLLECTION_NS)


def _is_icon_state(state: ItemState) -> bool:
    """An icon state, or a conflict copy of one (its id is a plain uuid)."""
    return is_icon_state_id(state.item_id) or (isinstance(state.item, dict) and state.item.get("ns") == ICON_NS)


def apply(session: Any, lease: Any, outcome: MergeOutcome, *, device_id: str, now: int,
          collection_id: str | None = None, collections: bool = False, icons: bool = False,
          sibling_witnesses: list[dict[str, Any]] | None = None) -> ApplyReport:
    """Write a merge outcome; a document only once its file was imported (``_apply``).

    With *collection_id*: an outcome of that collection's share group (module docstring).
    With *collections* (personal group only): the collection states of the outcome are applied
    too; without, they are dropped without a word.  *icons* likewise for the custom item icon states.
    """
    from ..item_service import sync_writes

    if collection_id is not None:
        _check_lease(session, lease)
    scope = _scope_for(session, collection_id)
    if scope is not None:
        with sync_writes():
            return _apply(session, lease, outcome, device_id=device_id, now=now, scope=scope,
                          sibling_witnesses=sibling_witnesses)
    with _documents(session), sync_writes():
        return _apply(session, lease, outcome, device_id=device_id, now=now, collections=collections, icons=icons,
                      sibling_witnesses=sibling_witnesses)


def _apply(session: Any, lease: Any, outcome: MergeOutcome, *, device_id: str, now: int,
           scope: _Scope | None = None, collections: bool = False, icons: bool = False,
           sibling_witnesses: list[dict[str, Any]] | None = None) -> ApplyReport:
    """Write a merge outcome into the vault in one transaction.

    The outcome must come from ``merge(local_view(...), ...)`` taken on this
    session; a record changed locally since that view makes the whole apply
    fail without writes.  A remote tombstone's ``deleted_at`` is capped at
    *now*; tombstones older than ``TOMBSTONE_MAX_AGE_DAYS`` come from stale
    devices and are ignored.  Outcome entries for a live local record that
    cannot be read (``LocalView.skipped``) are dropped, never applied over it,
    and listed in ``ApplyReport.skipped``.
    """
    _check_lease(session, lease)
    _check_device(device_id)
    _check_now(now)
    if not isinstance(outcome, MergeOutcome):
        raise BridgeError("Merge outcome is malformed")
    for state in (*outcome.upserts, *outcome.deletes, *outcome.copies):
        if not isinstance(state, ItemState):
            raise BridgeError("Merge outcome is malformed")
    ids = [s.item_id for s in (*outcome.upserts, *outcome.deletes, *outcome.copies)]
    if len(ids) != len(set(ids)):
        raise BridgeError("Merge outcome names a record more than once")
    if any(s.deleted for s in (*outcome.upserts, *outcome.copies)) or not all(s.deleted for s in outcome.deletes):
        raise BridgeError("Merge outcome is malformed")
    cutoff = now - TOMBSTONE_MAX_AGE_DAYS * 86400
    # Collection states (and conflict copies of them) are applied by ``_Collections``, never as records;
    # a merge of them is not a conflict the user sees.
    col_on = scope is None and collections
    col_upserts = [s for s in outcome.upserts if _is_collection_state(s)] if col_on else []
    col_deletes = [(s, now if s.deleted_at is None else min(s.deleted_at, now)) for s in outcome.deletes
                   if is_collection_state_id(s.item_id)] if col_on else []
    col_deletes = [(s, at) for s, at in col_deletes if at >= cutoff]
    col_copies = [s for s in outcome.copies if _is_collection_state(s)] if col_on else []
    # Icon states likewise go to ``_Icons``; their conflict copies are dropped without a word.
    icon_on = scope is None and icons
    icon_upserts = [s for s in outcome.upserts if is_icon_state_id(s.item_id)] if icon_on else []
    icon_deletes = [(s, now if s.deleted_at is None else min(s.deleted_at, now)) for s in outcome.deletes
                    if is_icon_state_id(s.item_id)] if icon_on else []
    icon_deletes = [(s, at) for s, at in icon_deletes if at >= cutoff]
    conflicts = sum(1 for _loc, remote in outcome.conflicts
                    if not _is_collection_state(remote) and not _is_icon_state(remote))
    merged = _merged_count(outcome)
    # R3 (field merge): both sides of every merged or conflicting entry/item pair are remembered as bases.
    base_pairs = tuple(pair for pair in (*outcome.merged, *outcome.conflicts)
                       if not _is_collection_state(pair[1]) and not _is_icon_state(pair[1]))
    outcome = MergeOutcome(tuple(s for s in outcome.upserts if not _is_collection_state(s) and not _is_icon_state(s)),
                           tuple(s for s in outcome.deletes
                                 if not is_collection_state_id(s.item_id) and not is_icon_state_id(s.item_id)),
                           outcome.conflicts,
                           tuple(s for s in outcome.copies if not _is_collection_state(s) and not _is_icon_state(s)),
                           outcome.merged)
    ids = [s.item_id for s in (*outcome.upserts, *outcome.deletes, *outcome.copies)]
    deletes = []
    for state in outcome.deletes:
        at = now if state.deleted_at is None else min(state.deleted_at, now)
        if at >= cutoff:
            deletes.append((state, at))
    stale = {s.item_id for s in outcome.deletes} - {s.item_id for s, _at in deletes}
    # Licence states: a tombstone never deletes one (one this device publishes is
    # republished above it), and a revoked licence, or any licence in a build
    # without licence keys, is dropped quietly: never stored, installed or republished.
    published = _published_licenses(session._require_typed_catalog()) if scope is None else {}
    for state, _at in deletes:
        if _is_license_id(state.item_id) and state.item_id not in published:
            stale.add(state.item_id)
    stale.update(s.item_id for s in outcome.upserts if _quiet_license(s))
    # A conflict copy of a licence (a reissue under the same licence id) is never kept.
    stale.update(s.item_id for s in outcome.copies
                 if isinstance(s.item, dict) and s.item.get("ns") == LICENSE_NS)
    # A conflict copy of the emergency access plan is never stored; its refused ids join the local plan.
    # In a share group (sub-plan 07) the plan never travels: any state under its id is dropped there.
    heir_copies = [s for s in outcome.copies
                   if scope is None and isinstance(s.item, dict) and s.item.get("ns") == HEIR_NS]
    stale.update(s.item_id for s in heir_copies)
    if scope is not None:
        stale.update(item_id for item_id in ids if _is_heir_id(item_id))
    deletes = [(s, at) for s, at in deletes if s.item_id not in stale]
    ids = [item_id for item_id in ids if item_id not in stale]
    skipped = _unreadable(session._require_typed_catalog(), ids, scope)
    report_skipped = tuple(sorted(skipped.items()))
    ids = [item_id for item_id in ids if item_id not in skipped]
    icon_items = [s.item_id[len(ICON_ID_PREFIX):] for s in (*icon_upserts, *(s for s, _at in icon_deletes))]
    icon_skipped = _unreadable(session._require_typed_catalog(), icon_items) if icon_items else {}
    if not ids and not heir_copies and not (col_upserts or col_deletes or col_copies or icon_upserts or icon_deletes):
        return ApplyReport(0, 0, conflicts, report_skipped, merged=merged)

    applied = deleted = 0
    received: list[dict[str, Any]] = []
    with session.transaction():
        payload = session._require_typed_catalog()
        meta = _load_meta(payload, scope)
        read_only: frozenset[str] = frozenset()
        if scope is None:
            from .share_group import read_only_collection_ids

            read_only = read_only_collection_ids(session)
        cols = _Collections(session, payload, meta, device_id, read_only, now) if col_on else None
        work = _Applier(session, payload, meta, published, scope, read_only)
        icon_work = _Icons(payload, meta, work.live, icon_skipped) if icon_on else None
        for item_id in ids:
            work.check_fresh(item_id)
        if icon_work is not None:
            for state in (*icon_upserts, *(s for s, _at in icon_deletes)):
                icon_work.check_fresh(state.item_id)
        if cols is not None:
            for state in (*col_upserts, *(s for s, _at in col_deletes)):
                if is_collection_state_id(state.item_id):
                    cols.check_fresh(state.item_id, work.live)
        history_rows = len(payload.get("history", []))
        try:
            if cols is not None:
                # Catalog rows first: the items and memberships below may name a new collection.
                cols.incoming_links = {s.item_id[len(LINK_ID_PREFIX):] for s in col_upserts
                                       if s.item_id.startswith(LINK_ID_PREFIX)}
                for state, at in col_deletes:
                    if state.item_id.startswith(CATALOG_ID_PREFIX):
                        with _blame(state.item_id):
                            applied += cols.catalog_delete(state, at)
                for state in col_upserts:
                    if state.item_id.startswith(CATALOG_ID_PREFIX):
                        with _blame(state.item_id):
                            _ns, record = _unwrap(state, is_copy=False)
                            applied += cols.catalog_upsert(state, record)
                work.collections = set(cols.rows)
            for state, at in deletes:
                if state.item_id in skipped:
                    continue
                if _is_license_id(state.item_id):
                    with _blame(state.item_id):  # an overflowing bump refuses only this state
                        meta[state.item_id] = _live_meta(work.licenses[state.item_id], bump(state.vv, device_id))
                    continue
                if _is_heir_id(state.item_id):  # the owner removed the plan on another device
                    prefs = payload.get("preferences")
                    if isinstance(prefs, dict) and prefs.pop(_HEIR_PREF, None) is not None:
                        deleted += 1
                    meta[state.item_id] = _tomb_meta(state.vv, at)
                    continue
                if work.protected(state.item_id):
                    # In a read-only share on this device: only the owner removes it (through the share).
                    with _blame(state.item_id):
                        meta[state.item_id] = _live_meta(work.current_wrapper(state.item_id),
                                                         bump(state.vv, device_id))
                    continue
                if work.delete(state.item_id):
                    deleted += 1
                meta[state.item_id] = _tomb_meta(state.vv, at)
            for state in outcome.upserts:
                if state.item_id in skipped or state.item_id in stale or work.untagged_here(state.item_id):
                    continue
                with _blame(state.item_id):
                    ns, record = _unwrap_remote(state, scope)
                    if ns == LICENSE_NS:
                        stored, _changed = work.store_license(state.item_id, record)
                        meta[state.item_id] = _live_meta(stored, state.vv)
                        received.append(record)
                        continue
                    if ns == HEIR_NS:
                        stored = _store_heir(payload, record)
                        applied += 1
                        vv = state.vv if stored == state.item else bump(state.vv, device_id)
                        meta[state.item_id] = _live_meta(stored, vv)
                        continue
                    if work.protected(state.item_id):
                        mine = work.current_wrapper(state.item_id)
                        if wrapper_digest(mine) != wrapper_digest(_remote_wrapper(ns, record)):
                            # Read-only share: another of this person's devices cannot change it here;
                            # this device's copy (the owner's version) is republished above it.
                            meta[state.item_id] = _live_meta(mine, bump(state.vv, device_id))
                            continue
                    live_item = cast("dict[str, Any]", state.item)  # upserts and copies are live states
                    if "attachment" in live_item:
                        _require_attachment(session, live_item, state.item_id)
                    stored, changed = work.store(ns, record)
                    applied += changed
                    # A wrapper whose schema is not the one the rule gives its record (a schema-2 item without
                    # custom fields) is normalised like any record: the rule's wrapper wins everywhere.
                    same = stored == _remote_wrapper(ns, record) and stored.get("schema") == live_item.get("schema")
                    vv = state.vv if same else bump(state.vv, device_id)
                    meta[state.item_id] = _live_meta(stored, vv)
            for state in outcome.copies:
                if (state.item_id in skipped or state.item_id in stale or state.item_id in work.live
                        or state.item_id in work.trash):
                    continue
                with _blame(state.item_id):
                    ns, record = _unwrap(state, is_copy=True)
                    _check_share_record(state, ns, record, scope)
                    if ns == "entry":
                        record["label"] = _with_suffix(record.get("label"), _MAX_ENTRY_LABEL)
                    else:
                        record["title"] = _with_suffix(record.get("title"), MAX_TITLE)
                    live_item = cast("dict[str, Any]", state.item)  # upserts and copies are live states
                    if "attachment" in live_item:
                        _require_attachment(session, live_item, state.item_id)
                    stored, changed = work.store(ns, record)
                    applied += changed
                    vv = state.vv if stored == _remote_wrapper(ns, record) else bump(state.vv, device_id)
                    meta[state.item_id] = _live_meta(stored, vv)
            if cols is not None:
                for state, at in col_deletes:
                    with _blame(state.item_id):
                        if state.item_id.startswith(MEMBERSHIP_ID_PREFIX):
                            applied += cols.membership_delete(state, at, work.live)
                        elif state.item_id.startswith(LINK_ID_PREFIX):
                            applied += cols.link_delete(state, at)
                for state in col_upserts:
                    if not is_collection_state_id(state.item_id) or state.item_id.startswith(CATALOG_ID_PREFIX):
                        continue
                    with _blame(state.item_id):
                        _ns, record = _unwrap(state, is_copy=False)
                        if record["kind"] == "membership":
                            applied += cols.membership_upsert(state, record, work.live)
                        else:
                            applied += cols.link_upsert(state, record)
                for state in col_copies:
                    # Two devices changed one membership at once: this device keeps both (a union),
                    # never a copy.  A losing catalog row or link is dropped (the winner was applied).
                    with _blame(state.item_id):
                        _ns, record = _unwrap(state, is_copy=True)
                        if record["kind"] == "membership":
                            applied += cols.membership_upsert(state, record, work.live, union=True)
            if icon_work is not None:
                for state, at in icon_deletes:
                    with _blame(state.item_id):
                        applied += icon_work.delete(state, at)
                for state in icon_upserts:
                    with _blame(state.item_id):
                        _ns, record = _unwrap(state, is_copy=False)
                        applied += icon_work.upsert(state, record)
                icon_work.finish()
            for state in heir_copies:
                local = _heir_record(payload)
                with _blame(state.item_id):
                    _ns, record = _unwrap(state, is_copy=True)
                    if local is not None and local.get("plan_id") == record["plan_id"]:
                        try:
                            _store_heir(payload, record)  # the next local_view publishes the union as an edit
                        except BridgeError:
                            pass  # a copy that re-keys the plan is ignored: the local plan stays as it is
        except (EngineError, ItemSchemaError) as exc:
            raise BridgeError(f"Merge outcome cannot be applied: {exc}") from None
        if len(work.live) > MAX_SYNC_RECORDS:
            raise BridgeError("The vault would hold more records than sync supports")
        rows = len(payload.get("history", []))
        if rows > history_rows and rows > _MAX_SAVED_HISTORY_ROWS:
            raise BridgeError("Item history is full; remove old versions and sync again",
                              reason="history-quota")
        _store_meta(payload, device_id, meta, scope)
        if base_pairs:
            remember_pairs(payload, scope, base_pairs, now)
        if sibling_witnesses:
            verified = _verified_sibling_witnesses(work.live, meta, sibling_witnesses, now, scope)
            sibling_store.remember(payload, None if scope is None else scope.collection_id, verified, now)
        _check_lease(session, lease)
    return ApplyReport(applied, deleted, conflicts, report_skipped, tuple(received), merged)


def _verified_sibling_witnesses(live: Mapping[str, tuple[str, dict[str, Any]]],
                                meta: Mapping[str, Mapping[str, Any]],
                                candidates: list[dict[str, Any]], now: int,
                                scope: _Scope | None) -> list[dict[str, Any]]:
    """Bind new witnesses to the exact original/copy wrappers that this transaction actually stored."""
    verified: list[dict[str, Any]] = []
    for candidate in candidates:
        witness = sibling_store.valid_witness(candidate)
        if witness is None:
            continue
        original = live.get(witness["id"])
        physical_copy = live.get(witness["copy_id"])
        original_meta = meta.get(witness["id"])
        copy_meta = meta.get(witness["copy_id"])
        if (original is None or physical_copy is None or original_meta is None or copy_meta is None
                or original_meta.get("deleted") is not False or copy_meta.get("deleted") is not False
                or original_meta.get("vv") != witness["joined_vv"]):
            continue
        try:
            original_wrapper = _view_wrapper(original[0], original[1], original_meta, scope)
            copy_wrapper = _view_wrapper(physical_copy[0], physical_copy[1], copy_meta, scope)
            original_digest = wrapper_digest(original_wrapper)
            copy_digest = wrapper_digest(copy_wrapper)
        except Exception:  # noqa: BLE001, S112 - malformed/unsupported cache input means no witness
            continue
        if original_digest != witness["joined_digest"]:
            continue
        physical_vv = copy_meta.get("vv")
        if not isinstance(physical_vv, dict):
            continue
        try:
            ItemState(witness["copy_id"], physical_vv, False, None, copy_wrapper)
            expected_item = {**witness["loser_item"], "id": witness["copy_id"]}
            expected_state = ItemState(witness["copy_id"], witness["copy_vv"], False, None, expected_item)
            ns, record = _unwrap(expected_state, is_copy=True)
            field, limit = ("label", _MAX_ENTRY_LABEL) if ns == "entry" else ("title", MAX_TITLE)
            record[field] = _with_suffix(record.get(field), limit)
            if _view_wrapper(ns, record, None, scope) != copy_wrapper:
                continue
        except Exception:  # noqa: BLE001, S112 - malformed or unrepresentable copy cannot be witnessed
            continue
        witness["physical_copy"] = {"vv": dict(physical_vv), "digest": copy_digest}
        witness["at"] = now
        if sibling_store.valid_witness(witness, persisted=True) is not None:
            verified.append(witness)
    return verified


def _merged_count(outcome: MergeOutcome) -> int:
    """Distinct entries and items of *outcome* merged from two versions without a conflict copy."""
    clashed = {remote.item_id for _loc, remote in outcome.conflicts}
    return len({remote.item_id for _loc, remote in outcome.merged
                if remote.item_id not in clashed and not _is_collection_state(remote) and not _is_icon_state(remote)})


def _quiet_license(state: ItemState) -> bool:
    """A live licence state to drop without a word: no licence keys in this build, or revoked."""
    if not _is_license_id(state.item_id) or state.deleted:
        return False
    if not licensing.LICENSE_KEYS:
        return True
    item = state.item
    record = item.get("record") if isinstance(item, dict) and item.get("ns") == LICENSE_NS else None
    try:
        lic = licensing.verify_bundle(cast("dict[str, Any]", record))  # type only; verify_bundle checks the value
    except licensing.LicenseError:
        return False  # not a valid licence: apply rejects it as bad-remote
    return lic.license_id in licensing._cached_revoked_ids()


@contextlib.contextmanager
def _blame(item_id: str) -> Iterator[None]:
    """Re-raise a reason-less failure while storing a remote state as ``bad-remote`` for *item_id*."""
    try:
        yield
    except BridgeError as exc:
        if exc.reason is not None:
            raise
        raise BridgeError(str(exc), reason="bad-remote", item_id=item_id) from None
    except (VaultLockedError, StaleSession):
        raise  # lock and lease errors end the run; they are not the record's fault
    except Exception as exc:  # noqa: BLE001 - one bad remote state must not abort the whole run
        _log.debug("Remote state %r could not be stored", item_id, exc_info=True)
        raise BridgeError(f"Merge outcome cannot be applied: {exc}", reason="bad-remote",
                          item_id=item_id) from None


def _unreadable(payload: Mapping[str, Any], ids: list[str], scope: _Scope | None = None) -> dict[str, str]:
    """id -> reason for the live local records among *ids* that fail validation."""
    meta = _load_meta(payload, scope)
    live = _live_records(payload)
    out: dict[str, str] = {}
    for item_id in ids:
        if _is_heir_id(item_id):
            try:
                _local_heir_wrapper(payload)
            except BridgeError as exc:
                out[item_id] = str(exc)
            continue
        current = live.get(item_id)
        if current is None:
            continue
        if not is_valid_id(item_id) or _is_reserved_id(item_id):
            out[item_id] = "invalid-id"
            continue
        try:
            _view_wrapper(*current, meta.get(item_id), scope)
        except BridgeError as exc:
            out[item_id] = str(exc)
    return out
