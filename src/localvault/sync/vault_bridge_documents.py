"""Document (attachment) records and sync metadata (re-exported by vault_bridge)."""
from __future__ import annotations

import base64
import binascii
import contextlib
import copy
import hashlib
import json
from collections.abc import Iterator, Mapping
from contextvars import ContextVar
from typing import Any, cast

from .engine import EngineError, ItemState
from .vault_bridge_entries import _rank_updated_at, _Scope, _wrapper, wrapper_digest
from .vault_bridge_types import (
    _MAX_INT63,
    _META_KEYS,
    ENTRY_KINDS,
    HEIR_STATE_ID,
    MAX_SYNC_RECORDS,
    SHARE_META_KEY,
    TOMBSTONE_MAX_AGE_DAYS,
    UNSYNCED_ITEM_KINDS,
    BridgeError,
)

# --- documents (attachment sync, docs/SYNC.md "Documents and files") ------------
#
# While ``local_view`` or ``apply`` runs, ``_DOC_SESSION`` holds the session and ``document``
# items sync: their wrapper carries one more key, ``attachment`` (an ``AttachmentRef`` dict) built
# from this vault's catalog row.  Outside those calls documents stay invisible, as before.  The
# blob id of a catalog row is deterministic, so it is cached by (id, sha256, key).

DOCUMENT_KIND = "document"
_DOC_SESSION: ContextVar[Any] = ContextVar("lgk_sync_doc_session", default=None)
#: Keyed by a hash of (id, sha256, key) so no attachment key outlives a lock in this process-wide cache.
_BLOB_IDS: dict[bytes, tuple[str, int]] = {}
_MAX_BLOB_IDS = 4096


def _blob_cache_key(row: Mapping[str, Any]) -> bytes:
    text = json.dumps([row.get("id"), row.get("sha256"), row.get("key")], ensure_ascii=True)
    return hashlib.sha256(b"lgk-blob-id-cache|" + text.encode("ascii")).digest()


def _documents_on() -> bool:
    return _DOC_SESSION.get() is not None


@contextlib.contextmanager
def _documents(session: Any) -> Iterator[None]:
    token = _DOC_SESSION.set(session)
    try:
        yield
    finally:
        _DOC_SESSION.reset(token)


def remember_blob(row: Mapping[str, Any], blob_id: str, blob_size: int) -> None:
    """Cache the blob id of a catalog row (``AttachmentRef.catalog_record`` shape)."""
    if len(_BLOB_IDS) >= _MAX_BLOB_IDS:
        _BLOB_IDS.clear()
    _BLOB_IDS[_blob_cache_key(row)] = (blob_id, blob_size)


def _catalog_row(payload: Mapping[str, Any], attachment_id: Any) -> dict[str, Any] | None:
    rows = payload.get("attachments", [])
    if not isinstance(rows, list):
        return None
    return next((r for r in rows if isinstance(r, dict) and r.get("id") == attachment_id), None)


def _document_ref(record: Mapping[str, Any]) -> dict[str, Any]:
    """The ``attachment`` reference of a document record in this vault (BridgeError if unavailable)."""
    session = _DOC_SESSION.get()
    if session is None:
        raise BridgeError(f"Record {record.get('id')!r} is a kind that does not sync")
    from ..attachments import AttachmentError, AttachmentStore
    from .attachment_sync import AttachmentRef, AttachmentSyncError

    typed = record.get("payload")
    attachment_id = typed.get("attachment_id") if isinstance(typed, dict) else None
    row = _catalog_row(session._require_typed_catalog(), attachment_id)
    if row is None:
        raise BridgeError(f"Document {record.get('id')!r} has no attachment", reason="attachment-missing",
                          item_id=record.get("id"))
    try:
        cached = _BLOB_IDS.get(_blob_cache_key(row))
        if cached is None:
            ref_dict, _blob = AttachmentStore(session).export_sync_blob(row["id"])
            remember_blob(row, ref_dict["blob"], ref_dict["blob_size"])
            cached = (ref_dict["blob"], ref_dict["blob_size"])
        key = base64.b64decode(str(row.get("key", "")).encode("ascii"), validate=True)
        ref = AttachmentRef(cast(str, row.get("id")), cached[0], cached[1], cast(str, row.get("name")),
                            row.get("mime_type") or "application/octet-stream", cast(int, row.get("size")),
                            cast(str, row.get("sha256")), key)
    except (AttachmentError, AttachmentSyncError, binascii.Error, ValueError, TypeError, OSError) as exc:
        raise BridgeError(f"Document {record.get('id')!r} attachment cannot be synced: {exc}",
                          reason="attachment-missing", item_id=record.get("id")) from None
    return ref.to_dict()


def _check_remote_document(item: Mapping[str, Any], record: Mapping[str, Any], item_id: str) -> None:
    """A received document's reference must be well formed and name its record's attachment."""
    from .attachment_sync import AttachmentRef, AttachmentSyncError

    try:
        ref = AttachmentRef.from_value(item.get("attachment"))
    except AttachmentSyncError as exc:
        raise BridgeError(f"Sync state {item_id!r} has a malformed attachment ({exc.reason})",
                          item_id=item_id) from None
    typed = record.get("payload")
    if not isinstance(typed, dict) or typed.get("attachment_id") != ref.attachment_id:
        raise BridgeError(f"Sync state {item_id!r} names another attachment", item_id=item_id)


def _require_attachment(session: Any, item: Mapping[str, Any], item_id: str) -> None:
    """Refuse to store a received document until its file was imported (``attachment-missing``)."""
    from .attachment_sync import AttachmentRef

    ref = AttachmentRef.from_value(item["attachment"])
    row = _catalog_row(session._require_typed_catalog(), ref.attachment_id)
    if row is None or {**row, "mime_type": row.get("mime_type") or "application/octet-stream"} != ref.catalog_record():
        raise BridgeError(f"Document {item_id!r} waits for its file", reason="attachment-missing",
                          item_id=item_id)
    remember_blob(row, ref.blob, ref.blob_size)


def is_document_state(state: ItemState) -> bool:
    item = state.item
    return (isinstance(item, dict) and item.get("ns") == "item" and isinstance(item.get("record"), dict)
            and item["record"].get("kind") == DOCUMENT_KIND)


def publishable(states: Any, *, documents: bool, heir: bool = False) -> tuple[ItemState, ...]:
    """*states* to publish; without *documents* the document items are left out, and without *heir* the
    emergency access plan (``heir:plan``) is left out (older readers and the phone apps refuse them)."""
    return tuple(s for s in states
                 if (documents or not is_document_state(s)) and (heir or s.item_id != HEIR_STATE_ID))


def document_refs(states: Any) -> list[Any]:
    """The well-formed references of the live document states in *states* (others are skipped)."""
    from .attachment_sync import AttachmentRef, AttachmentSyncError

    out = []
    for state in states:
        if state.deleted or not is_document_state(state):
            continue
        try:
            out.append(AttachmentRef.from_value(state.item.get("attachment")))
        except AttachmentSyncError:
            continue
    return out


def _ns_of(record: Any) -> str:
    return "entry" if isinstance(record, dict) and record.get("kind") in ENTRY_KINDS else "item"


def _unconfirmed_passkey(record: Mapping[str, Any]) -> bool:
    """A passkey whose website page has not confirmed it yet (``passkey_broker``): local until confirmed.

    It lives a few seconds at most and is then confirmed (and published as a new record) or removed for
    good; it is never published, so its removal leaves no tombstone and no copy in a peer's trash.
    """
    payload = record.get("payload")
    return record.get("kind") == "passkey" and isinstance(payload, dict) and payload.get("unconfirmed") is True


def _live_records(payload: Mapping[str, Any]) -> dict[str, tuple[str, dict[str, Any]]]:
    """id -> (namespace, stored record) for every live synced record (unconfirmed passkeys stay local)."""
    out: dict[str, tuple[str, dict[str, Any]]] = {}
    for ns, key in (("entry", "entries"), ("item", "items")):
        rows = payload.get(key, [])
        if not isinstance(rows, list):
            raise BridgeError(f"Vault {key} are malformed")
        for record in rows:
            if not isinstance(record, dict) or not isinstance(record.get("id"), str):
                raise BridgeError(f"Vault {key} are malformed")
            if ns == "item" and record.get("kind") in UNSYNCED_ITEM_KINDS and not _documents_on():
                continue
            if ns == "item" and _unconfirmed_passkey(record):
                continue
            if record["id"] in out:
                raise BridgeError(f"Record id {record['id']!r} appears more than once in the vault")
            out[record["id"]] = (ns, record)
    if len(out) > MAX_SYNC_RECORDS:
        raise BridgeError("The vault holds more records than sync supports")
    return out


def _trash_index(payload: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for row in payload.get("trash", []):
        entry = row.get("entry") if isinstance(row, dict) else None
        if isinstance(entry, dict) and isinstance(entry.get("id"), str):
            out.setdefault(entry["id"], row)
    return out


def _body_digest(wrapper: Mapping[str, Any]) -> str:
    """Digest of a wrapper without its updated_at stamps."""
    record = {k: v for k, v in wrapper["record"].items() if k != "updated_at"}
    return wrapper_digest({"ns": wrapper["ns"], "record": record})


def _live_meta(wrapper: Mapping[str, Any], vv: Mapping[str, int]) -> dict[str, Any]:
    return {"digest": wrapper_digest(wrapper), "body": _body_digest(wrapper),
            "updated_at": wrapper["record"].get("updated_at"),
            "vv": dict(vv), "deleted": False, "deleted_at": None}


def _tomb_meta(vv: Mapping[str, int], deleted_at: int) -> dict[str, Any]:
    return {"digest": None, "body": None, "updated_at": None, "vv": dict(vv),
            "deleted": True, "deleted_at": deleted_at}


def _view_wrapper(ns: str, record: Mapping[str, Any], m: Mapping[str, Any] | None,
                  scope: _Scope | None = None) -> dict[str, Any]:
    """Synced wrapper of a live record as this device last published it.

    Local-only changes (moving an item into a collection) also move the
    record's ``updated_at``.  When nothing else in the synced content changed,
    the last synced ``updated_at`` is kept so the change is not a sync edit.
    """
    return _synced_stamp(_wrapper(ns, record, scope), m)


def _synced_stamp(wrapper: dict[str, Any], m: Mapping[str, Any] | None) -> dict[str, Any]:
    """*wrapper* with the last synced ``updated_at`` kept when only that stamp moved (``_view_wrapper``)."""
    if m is None or m["deleted"] or wrapper["record"].get("updated_at") == m["updated_at"]:
        return wrapper
    if _body_digest(wrapper) != m["body"]:
        return wrapper
    if m["updated_at"] is None:
        wrapper["record"].pop("updated_at", None)
    else:
        wrapper["record"]["updated_at"] = m["updated_at"]
    wrapper["updated_at"] = _rank_updated_at(wrapper["record"])
    return wrapper


def _raw_meta(payload: Mapping[str, Any], scope: _Scope | None) -> Any:
    if scope is None:
        return payload.get("sync_meta")
    shares = payload.get(SHARE_META_KEY)
    if shares is None:
        return None
    if not isinstance(shares, dict):
        raise BridgeError("Sync metadata is malformed")
    return shares.get(scope.collection_id)


def _load_meta(payload: Mapping[str, Any], scope: _Scope | None = None) -> dict[str, dict[str, Any]]:
    """Validated deep copy of ``sync_meta["items"]`` (or the share's); fail closed on anything odd."""
    raw = _raw_meta(payload, scope)
    if raw is None:
        return {}
    if not (isinstance(raw, dict) and isinstance(raw.get("items"), dict)
            and isinstance(raw.get("device_id"), str)):
        raise BridgeError("Sync metadata is malformed")
    items = raw["items"]
    if len(items) > MAX_SYNC_RECORDS:
        raise BridgeError("Sync metadata exceeds its bound")
    out: dict[str, dict[str, Any]] = {}
    for item_id, meta in items.items():
        if not isinstance(meta, dict) or set(meta) != _META_KEYS:
            raise BridgeError("Sync metadata is malformed")
        deleted, digest, body, stamp = meta["deleted"], meta["digest"], meta["body"], meta["updated_at"]
        try:
            # ItemState enforces the engine's id, vector and deleted_at rules.
            ItemState(item_id, meta["vv"], deleted, meta["deleted_at"], None if deleted is True else {})
        except EngineError as exc:
            raise BridgeError(f"Sync metadata is malformed: {exc}") from None
        if deleted:
            if digest is not None or body is not None or stamp is not None or meta["deleted_at"] is None:
                raise BridgeError("Sync metadata is malformed")
        elif (not isinstance(digest, str) or len(digest) != 64 or not isinstance(body, str)
              or len(body) != 64 or meta["deleted_at"] is not None
              or not (stamp is None or (type(stamp) is int and 0 <= stamp <= _MAX_INT63))):
            raise BridgeError("Sync metadata is malformed")
        out[item_id] = copy.deepcopy(meta)
    return out


def prune_tombstones(meta: Mapping[str, Mapping[str, Any]], now: int,
                     max_age_days: int = TOMBSTONE_MAX_AGE_DAYS) -> dict[str, dict[str, Any]]:
    """Copy of *meta* without tombstones deleted more than *max_age_days* ago."""
    cutoff = now - max_age_days * 86400
    return {item_id: copy.deepcopy(dict(m)) for item_id, m in meta.items()
            if not (m.get("deleted") and isinstance(m.get("deleted_at"), int) and m["deleted_at"] < cutoff)}


def _store_meta(payload: dict[str, Any], device_id: str, meta: dict[str, dict[str, Any]],
                scope: _Scope | None = None) -> None:
    if len(meta) > MAX_SYNC_RECORDS:
        raise BridgeError("Sync metadata exceeds its bound")
    value = {"device_id": device_id, "items": dict(sorted(meta.items()))}
    if scope is None:
        payload["sync_meta"] = value
        return
    shares = payload.get(SHARE_META_KEY)
    shares = dict(shares) if isinstance(shares, dict) else {}
    shares[scope.collection_id] = value
    payload[SHARE_META_KEY] = shares


def forget_share_meta(payload: dict[str, Any], collection_id: str) -> None:
    """Drop a share's bookkeeping and its sync base store (the device left the share group); the caller saves."""
    from .vault_bridge_bases import forget_share_bases
    from .vault_bridge_siblings import forget_share

    forget_share_bases(payload, collection_id)
    forget_share(payload, collection_id)
    shares = payload.get(SHARE_META_KEY)
    if isinstance(shares, dict) and collection_id in shares:
        shares = {k: v for k, v in shares.items() if k != collection_id}
        if shares:
            payload[SHARE_META_KEY] = shares
        else:
            payload.pop(SHARE_META_KEY, None)
