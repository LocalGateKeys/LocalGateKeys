"""Sync base stores for field merge (contract 2026-12-01, section F3; re-exported by vault_bridge).

A base store remembers, per synced id, the synced wrappers this device held together with the exact version
vectors it held them at.  ``engine.merge`` looks up the one wrapper held at ``meet(local.vv, remote.vv)`` and
merges two concurrent edits unit by unit over it.  The store is device-local: never synced, never in a phone
backup or an export.  Every rule here fails soft: a store or entry that is malformed, missing or pruned only
means "no base", which is today's merge (winner plus conflict copy), never a wrong merge.

Format (``payload["sync_bases"]`` for the personal group, ``payload["share_sync_bases"][collection_id]`` for
each share group)::

    {"version": 1, "items": {<id>: [<entry>, ...]}}       # at most BASE_MAX_ENTRIES per id, newest first
    <entry> = {"digest": sha256 hex of canonical_json(wrapper), "wrapper": <synced wrapper>,
               "vvs": [<vector>, ...],                      # 1..BASE_MAX_VVS, newest first, canonical form
               "at": <int seconds, local clock, when last touched>}

Feeding (F3.2): ``capture`` runs inside ``Vault._save_locked`` at every commit (R1, a published version a
commit replaces; R2, a vector-only change) and ``remember_pairs`` in ``apply`` (R3, both sides of every merged
or conflicting pair).  Pruning (F3.3) runs at every capture: entries older than ``BASE_MAX_AGE_DAYS``, ids that
are not live records or whose meta is missing or a tombstone, then the oldest entries while all stores together
exceed ``BASE_MAX_BYTES``.
"""
from __future__ import annotations

import base64
import copy
import hashlib
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from ..updates import canonical_json
from .engine import ItemState, is_valid_id
from .field_merge import canonical_vv
from .vault_bridge_documents import (
    _BLOB_IDS,
    DOCUMENT_KIND,
    _blob_cache_key,
    _catalog_row,
    _documents,
    _synced_stamp,
    _view_wrapper,
)
from .vault_bridge_entries import (
    _rank_updated_at,
    _Scope,
    _scope_for,
    _tagged,
    normal_form,
    wrapper_digest,
    wrapper_schema,
)
from .vault_bridge_types import (
    BASE_MAX_AGE_DAYS,
    BASE_MAX_BYTES,
    BASE_MAX_ENTRIES,
    BASE_MAX_VVS,
    MAX_SYNC_RECORDS,
    SHARE_BASES_KEY,
    SHARE_META_KEY,
    SYNC_BASES_KEY,
    _log,
)

STORE_VERSION = 1
_ENTRY_KEYS = frozenset({"digest", "wrapper", "vvs", "at"})
_MAX_INT53 = 2**53 - 1
#: A scope: None (the personal group) or a share's collection id.
ScopeId = str | None
Items = dict[str, list[dict[str, Any]]]


# --- format ----------------------------------------------------------------------------------------------


def _valid_vv(vv: Any) -> dict[str, int] | None:
    if not isinstance(vv, Mapping) or not vv:
        return None
    for dev, n in vv.items():
        if not is_valid_id(dev) or type(n) is not int or not 1 <= n <= _MAX_INT53:
            return None
    out = canonical_vv(vv)
    return out if list(out) == list(vv) else None


def _entry_shape_ok(entry: Any) -> bool:
    if not isinstance(entry, dict) or set(entry) != _ENTRY_KEYS:
        return False
    wrapper, vvs, at, digest = entry["wrapper"], entry["vvs"], entry["at"], entry["digest"]
    return (isinstance(wrapper, dict) and wrapper.get("ns") in ("entry", "item")
            and isinstance(digest, str) and len(digest) == 64
            and isinstance(vvs, list) and 1 <= len(vvs) <= BASE_MAX_VVS and all(_valid_vv(v) is not None for v in vvs)
            and type(at) is int and 0 <= at <= _MAX_INT53)


def _items(raw: Any, *, check_digests: bool) -> Items:
    """The entries of a raw store; a malformed store gives ``{}`` (dropped), a bad entry is left out."""
    if not isinstance(raw, dict) or raw.get("version") != STORE_VERSION or set(raw) != {"version", "items"}:
        return {}
    items = raw["items"]
    if not isinstance(items, dict) or len(items) > MAX_SYNC_RECORDS:
        return {}
    out: Items = {}
    for item_id, entries in items.items():
        if not is_valid_id(item_id) or not isinstance(entries, list):
            return {}
        kept = []
        for entry in entries[:BASE_MAX_ENTRIES]:
            if not _entry_shape_ok(entry):
                continue
            if check_digests:
                try:
                    if hashlib.sha256(canonical_json(entry["wrapper"])).hexdigest() != entry["digest"]:
                        continue
                except (TypeError, ValueError, RecursionError):
                    continue
            kept.append(entry)
        if kept:
            out[item_id] = kept
    return out


def _raw_store(payload: Mapping[str, Any], scope: ScopeId) -> Any:
    if scope is None:
        return payload.get(SYNC_BASES_KEY)
    shares = payload.get(SHARE_BASES_KEY)
    return shares.get(scope) if isinstance(shares, dict) else None


def load_items(payload: Mapping[str, Any], scope: ScopeId, *, check_digests: bool = True) -> Items:
    """A private copy of the entries of *scope*'s store (fail-soft)."""
    return copy.deepcopy(_items(_raw_store(payload, scope), check_digests=check_digests))


def _put_store(payload: dict[str, Any], scope: ScopeId, items: Items) -> None:
    value = {"version": STORE_VERSION, "items": dict(sorted(items.items()))} if items else None
    if scope is None:
        if value is None:
            payload.pop(SYNC_BASES_KEY, None)
        else:
            payload[SYNC_BASES_KEY] = value
        return
    shares = payload.get(SHARE_BASES_KEY)
    shares = dict(shares) if isinstance(shares, dict) else {}
    if value is None:
        shares.pop(scope, None)
    else:
        shares[scope] = value
    if shares:
        payload[SHARE_BASES_KEY] = shares
    else:
        payload.pop(SHARE_BASES_KEY, None)


def candidates(items: Items) -> dict[str, list[tuple[dict[str, int], dict[str, Any]]]]:
    """``{id: [(vector, wrapper), ...]}``: one candidate per vector of every entry (``engine.merge`` bases)."""
    return {item_id: [(vv, entry["wrapper"]) for entry in entries for vv in entry["vvs"]]
            for item_id, entries in items.items()}


def remember(items: Items, item_id: str, wrapper: Mapping[str, Any], vv: Mapping[str, int], now: int) -> bool:
    """F3.2 ``remember``: *wrapper* held at *vv*; whether the store gained an entry or a vector."""
    vector = _valid_vv(canonical_vv(vv))
    if vector is None or not is_valid_id(item_id) or not isinstance(wrapper, Mapping):
        return False
    if wrapper.get("ns") not in ("entry", "item"):
        return False
    digest = hashlib.sha256(canonical_json(wrapper)).hexdigest()
    entries = items.setdefault(item_id, [])
    found = next((e for e in entries if e["digest"] == digest), None)
    grew = found is None or vector not in found["vvs"]
    if found is None:
        found = {"digest": digest, "wrapper": copy.deepcopy(dict(wrapper)), "vvs": [], "at": now}
    else:
        entries.remove(found)
    found["vvs"] = [vector, *(v for v in found["vvs"] if v != vector)][:BASE_MAX_VVS]
    found["at"] = now
    entries.insert(0, found)
    del entries[BASE_MAX_ENTRIES:]
    return grew


def prune(items: Items, now: int, keep: Callable[[str], bool]) -> None:
    """F3.3 age and liveness pruning: entries older than the age limit; ids *keep* refuses."""
    cutoff = now - BASE_MAX_AGE_DAYS * 86400
    for item_id in list(items):
        if not keep(item_id):
            del items[item_id]
            continue
        kept = [e for e in items[item_id] if e["at"] >= cutoff]
        if kept:
            items[item_id] = kept
        else:
            del items[item_id]


def _entry_size(entry: Mapping[str, Any]) -> int:
    return len(canonical_json(entry))


def enforce_bytes(stores: Mapping[ScopeId, Items], limit: int = BASE_MAX_BYTES) -> None:
    """While all *stores* together exceed *limit* bytes, drop the entry with the smallest ``(at, id, digest)``."""
    sizes = []
    total = 0
    for scope, items in stores.items():
        for item_id, entries in items.items():
            for entry in entries:
                size = _entry_size(entry)
                total += size
                sizes.append((entry["at"], item_id, entry["digest"], scope or "", size))
    if total <= limit:
        return
    sizes.sort()
    for at, item_id, digest, scope_key, size in sizes:
        if total <= limit:
            break
        items = stores[scope_key or None]
        entries = items.get(item_id, [])
        kept = [e for e in entries if not (e["digest"] == digest and e["at"] == at)]
        if kept:
            items[item_id] = kept
        else:
            items.pop(item_id, None)
        total -= size


# --- scopes of a payload ---------------------------------------------------------------------------------


def _meta_items(payload: Mapping[str, Any], scope: ScopeId) -> dict[str, Any]:
    if scope is None:
        raw = payload.get("sync_meta")
    else:
        shares = payload.get(SHARE_META_KEY)
        raw = shares.get(scope) if isinstance(shares, dict) else None
    items = raw.get("items") if isinstance(raw, dict) else None
    return items if isinstance(items, dict) else {}


def _scopes(*payloads: Mapping[str, Any] | None) -> list[ScopeId]:
    out: list[ScopeId] = []
    personal = False
    shares: set[str] = set()
    for payload in payloads:
        if not isinstance(payload, Mapping):
            continue
        personal = personal or "sync_meta" in payload or SYNC_BASES_KEY in payload
        for key in (SHARE_META_KEY, SHARE_BASES_KEY):
            value = payload.get(key)
            if isinstance(value, dict):
                shares.update(k for k in value if isinstance(k, str))
    if personal:
        out.append(None)
    out.extend(sorted(shares))
    return out


def _records(payload: Mapping[str, Any]) -> dict[str, tuple[str, dict[str, Any]]]:
    out: dict[str, tuple[str, dict[str, Any]]] = {}
    for ns, key in (("entry", "entries"), ("item", "items")):
        rows = payload.get(key)
        if not isinstance(rows, list):
            continue
        for record in rows:
            if isinstance(record, dict) and isinstance(record.get("id"), str):
                out.setdefault(record["id"], (ns, record))
    return out


def _cached_document_ref(payload: Mapping[str, Any], record: Mapping[str, Any]) -> dict[str, Any] | None:
    """The ``attachment`` of a document as last published, from the catalog row and the blob id cache only."""
    from .attachment_sync import AttachmentRef

    typed = record.get("payload")
    row = _catalog_row(payload, typed.get("attachment_id") if isinstance(typed, dict) else None)
    if row is None:
        return None
    cached = _BLOB_IDS.get(_blob_cache_key(row))
    if cached is None:
        return None
    key = base64.b64decode(str(row.get("key", "")).encode("ascii"), validate=True)
    ref = AttachmentRef(str(row.get("id")), cached[0], cached[1], str(row.get("name")),
                        row.get("mime_type") or "application/octet-stream", row.get("size"),  # type: ignore[arg-type]
                        str(row.get("sha256")), key)
    return ref.to_dict()


def _published_wrapper(payload: Mapping[str, Any], ns: str, record: Mapping[str, Any], m: Mapping[str, Any],
                       scope: _Scope | None) -> dict[str, Any] | None:
    """The wrapper ``local_view`` would build for *record* with meta *m* (None when it cannot be built here)."""
    if ns == "item" and record.get("kind") == DOCUMENT_KIND:
        if scope is not None:
            return None
        rec = normal_form(ns, record, scope)
        ref = _cached_document_ref(payload, rec)
        if ref is None:
            return None
        wrapper = {"ns": ns, "schema": wrapper_schema(ns, rec), "updated_at": _rank_updated_at(rec), "record": rec,
                   "attachment": ref}
        return _synced_stamp(wrapper, m)
    return _view_wrapper(ns, record, m, scope)


def _published_meta(m: Any) -> bool:
    return (isinstance(m, dict) and m.get("deleted") is False and isinstance(m.get("digest"), str)
            and _valid_vv(m.get("vv")) is not None and "updated_at" in m and "body" in m)


# --- R1 / R2 (the vault save hook) ------------------------------------------------------------------------


def capture(old: Mapping[str, Any] | None, new: dict[str, Any], now: int) -> None:
    """R1 and R2 for one commit from *old* (the committed payload) to *new*, then pruning; edits *new*.

    For every scope whose pre-commit meta lists an id as live, when the record or its meta changes in this
    commit and the pre-commit record's wrapper is exactly the one the meta says was published, that wrapper
    is remembered at the pre-commit vector.  Raises only on a bug; ``Vault`` catches, logs and drops the stores.
    """
    scopes = _scopes(old, new)
    if not scopes:
        return
    old_records = _records(old) if isinstance(old, Mapping) else {}
    new_records = _records(new)
    stores: dict[ScopeId, Items] = {}
    grew = False
    for scope_id in scopes:
        items = _items(_raw_store(new, scope_id), check_digests=False)
        new_meta = _meta_items(new, scope_id)
        if not new_meta:
            stores[scope_id] = {}  # no meta (left the group, reset): no bases
            continue
        scope = None if scope_id is None else _Scope(scope_id, False)
        old_payload: Mapping[str, Any] = old if isinstance(old, Mapping) else {}
        old_meta = _meta_items(old_payload, scope_id) if old_payload else {}
        for item_id, m in old_meta.items():
            if not _published_meta(m):
                continue
            current = old_records.get(item_id)
            if current is None:
                continue
            ns, record = current
            after = new_records.get(item_id)
            if after is not None and after[1] == record and new_meta.get(item_id) == m:
                continue  # neither the record nor its meta changed
            if scope is not None and not (ns == "item" and _tagged(record, scope)):
                continue
            try:
                wrapper = _published_wrapper(old_payload, ns, record, m, scope)
            except Exception:  # noqa: BLE001, S112 - a record that cannot be wrapped here simply has no base
                continue
            if wrapper is None or wrapper_digest(wrapper) != m["digest"]:
                continue  # not what was published (a second edit since the last sync)
            grew = remember(items, item_id, wrapper, m["vv"], now) or grew

        def keep(item_id: str, scope: _Scope | None = scope, new_meta: Mapping[str, Any] = new_meta) -> bool:
            current = new_records.get(item_id)
            m = new_meta.get(item_id)
            if current is None or not isinstance(m, dict) or m.get("deleted") is not False:
                return False
            return scope is None or (current[0] == "item" and _tagged(current[1], scope))

        prune(items, now, keep)
        stores[scope_id] = items
    if grew:
        enforce_bytes(stores)
    for scope_id, items in stores.items():
        if items or _raw_store(new, scope_id) is not None:
            _put_store(new, scope_id, items)


def drop_all(payload: dict[str, Any]) -> bool:
    """Remove every base store (Reset sync, a save that would be too large, a capture that failed)."""
    found = SYNC_BASES_KEY in payload or SHARE_BASES_KEY in payload
    payload.pop(SYNC_BASES_KEY, None)
    payload.pop(SHARE_BASES_KEY, None)
    return found


def forget_share_bases(payload: dict[str, Any], collection_id: str) -> None:
    """Drop one share's base store (the device left that share group)."""
    shares = payload.get(SHARE_BASES_KEY)
    if isinstance(shares, dict) and collection_id in shares:
        _put_store(payload, collection_id, {})


# --- R3 and the merge inputs (apply, the runner) --------------------------------------------------------


def remember_pairs(payload: dict[str, Any], scope: _Scope | None,
                   pairs: Iterable[tuple[ItemState, ItemState]], now: int) -> None:
    """R3: both live sides of every merged or conflicting pair, each at its own vector (never raises)."""
    scope_id = None if scope is None else scope.collection_id
    try:
        items = _items(_raw_store(payload, scope_id), check_digests=False)
        grew = False
        for loc, remote in pairs:
            for side in (loc, remote):
                if not side.deleted and isinstance(side.item, dict) and side.item.get("ns") in ("entry", "item"):
                    grew = remember(items, side.item_id, side.item, side.vv, now) or grew
        if grew:
            stores: dict[ScopeId, Items] = {s: _items(_raw_store(payload, s), check_digests=False)
                                            for s in _scopes(payload) if s != scope_id}
            stores[scope_id] = items
            enforce_bytes(stores)
            for s, kept in stores.items():
                _put_store(payload, s, kept)
    except Exception:  # noqa: BLE001 - only an optimisation: drop this scope's store, never fail the apply
        _log.warning("Sync base store update failed; field merge falls back for this scope", exc_info=True)
        _put_store(payload, scope_id, {})


def merge_inputs(session: Any, collection_id: str | None) -> tuple[dict[str, list[tuple[dict[str, int],
                                                                                         dict[str, Any]]]],
                                                                   Callable[[dict[str, Any]], bool]]:
    """The base candidates of the run's scope and the bridge's ``accept`` for ``engine.merge``."""
    scope = _scope_for(session, collection_id)
    try:
        bases = candidates(load_items(session._require_typed_catalog(), collection_id))
    except Exception:  # noqa: BLE001 - a store that cannot be read means no base, never a failed run
        _log.warning("Sync base store unreadable; field merge falls back", exc_info=True)
        bases = {}

    def accept(wrapper: dict[str, Any]) -> bool:
        if scope is not None:
            return accept_merged(wrapper, scope)
        with _documents(session):
            return accept_merged(wrapper, scope)

    return bases, accept


def accept_merged(wrapper: Mapping[str, Any], scope: _Scope | None = None) -> bool:
    """Whether ``apply`` stores *wrapper* exactly as it is (F4.1 ``accept``).

    The wrapper must pass the checks ``apply`` makes on a remote upsert and be a fixed point of this
    device's wrapper rule: its record is already in normal form, ``schema`` is what ``wrapper_schema`` gives
    and a document's ``attachment`` names its record's file.  Anything else (a derived field, a cap, a rule
    the field table does not know) refuses the merged record, and today's rule applies.
    """
    from .vault_bridge_unwrap import _unwrap_remote, _without_local_fields

    try:
        record = wrapper.get("record")
        if not isinstance(record, dict):
            return False
        state = ItemState(record.get("id"), {}, False, None, dict(wrapper))  # type: ignore[arg-type]
        ns, rec = _unwrap_remote(state, scope)
        if ns not in ("entry", "item"):
            return False
        nf = normal_form(ns, _without_local_fields(ns, rec, scope), scope)
        rebuilt: dict[str, Any] = {"ns": ns, "schema": wrapper_schema(ns, nf), "updated_at": _rank_updated_at(nf),
                                   "record": nf}
        if "attachment" in wrapper:
            rebuilt["attachment"] = wrapper["attachment"]  # checked against the record by _unwrap_remote
        return canonical_json(rebuilt) == canonical_json(dict(wrapper))
    except Exception:  # noqa: BLE001 - any refusal or failure means "not accepted"
        return False


__all__ = ["STORE_VERSION", "accept_merged", "candidates", "capture", "drop_all", "enforce_bytes",
           "forget_share_bases", "load_items", "merge_inputs", "prune", "remember", "remember_pairs"]
