"""Exact, device-local witnesses for a live/live sync clash.

This sidecar is stored inside the encrypted vault payload and is never part of a sync view or export. It
does not extend the sync wire format. A witness is useful only while the current joined winner and the
physical deterministic conflict copy both still match exactly; otherwise callers fall back to ordinary
version-vector merge rules.
"""
from __future__ import annotations

import copy
import hashlib
from collections.abc import Mapping
from typing import Any

from ..updates import canonical_json
from .engine import ItemState, compare, conflict_copy_id, is_valid_id
from .vault_bridge_types import MAX_SYNC_RECORDS, SHARE_SIBLINGS_KEY, SYNC_SIBLINGS_KEY

VERSION = 1
MAX_BYTES = 4 * 1024 * 1024
MAX_AGE_SECONDS = 90 * 86400

_MAX_INT53 = 2**53 - 1
_WITNESS_KEYS = frozenset({
    "id", "joined_vv", "joined_digest", "winner_vv", "winner_digest", "loser_vv", "loser_digest",
    "loser_item", "copy_id", "copy_vv", "copy_item_digest", "physical_copy", "at",
})


def digest(value: Any) -> str:
    """SHA-256 of the repository's canonical JSON representation."""
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _vv(value: Any) -> dict[str, int] | None:
    if not isinstance(value, dict) or not value:
        return None
    if any(not is_valid_id(dev) or type(n) is not int or not 1 <= n <= _MAX_INT53
           for dev, n in value.items()):
        return None
    try:
        checked = ItemState("sibling-check", value, False, None, {}).vv
    except Exception:  # noqa: BLE001 - malformed local metadata is ignored
        return None
    return checked if list(checked.items()) == list(value.items()) else None


def _joined(a: Mapping[str, int], b: Mapping[str, int]) -> dict[str, int]:
    out: dict[str, int] = {}
    for dev in sorted(set(a) | set(b)):
        count = max(a.get(dev, 0), b.get(dev, 0))
        if count:
            out[dev] = count
    return out


def valid_witness(value: Any, *, persisted: bool = False) -> dict[str, Any] | None:
    """A structurally valid witness whose exact branch payload hashes correctly, else ``None``."""
    if not isinstance(value, dict) or set(value) != _WITNESS_KEYS:
        return None
    iid, copy_id = value.get("id"), value.get("copy_id")
    if not isinstance(iid, str) or not isinstance(copy_id, str) or not is_valid_id(iid) or not is_valid_id(copy_id) or iid == copy_id:
        return None
    joined, winner, loser, copy_vv = (_vv(value.get(k)) for k in
                                     ("joined_vv", "winner_vv", "loser_vv", "copy_vv"))
    if any(v is None for v in (joined, winner, loser, copy_vv)):
        return None
    joined = joined or {}
    winner = winner or {}
    loser = loser or {}
    copy_vv = copy_vv or {}
    if joined != _joined(winner, loser) or copy_vv != loser:
        return None
    if compare(winner, loser) not in ("equal", "concurrent"):
        return None
    if not isinstance(value.get("loser_item"), dict):
        return None
    try:
        ItemState(iid, loser, False, None, value["loser_item"])
        loser_digest = digest(value["loser_item"])
        copy_item = {k: v for k, v in value["loser_item"].items() if k != "id"}
        copy_item["id"] = copy_id
        copy_digest = digest(copy_item)
    except Exception:  # noqa: BLE001 - malformed local metadata is ignored
        return None
    expected_copy = conflict_copy_id(iid, hashlib.sha256(canonical_json(
        {k: v for k, v in value["loser_item"].items() if k != "id"})).hexdigest())
    if (copy_id != expected_copy or value.get("loser_digest") != loser_digest or value.get("copy_item_digest") != copy_digest
            or value.get("winner_digest") != value.get("joined_digest")):
        return None
    for key in ("joined_digest", "winner_digest", "loser_digest", "copy_item_digest"):
        raw = value.get(key)
        if not isinstance(raw, str) or len(raw) != 64 or any(c not in "0123456789abcdef" for c in raw):
            return None
    physical = value.get("physical_copy")
    if physical is not None:
        if (not isinstance(physical, dict) or set(physical) != {"vv", "digest"}
                or _vv(physical.get("vv")) is None):
            return None
        physical_digest = physical.get("digest")
        if not isinstance(physical_digest, str) or len(physical_digest) != 64 or any(
                c not in "0123456789abcdef" for c in physical_digest):
            return None
    if persisted and physical is None:
        return None
    at = value.get("at")
    if type(at) is not int or not 0 <= at <= _MAX_INT53:
        return None
    return copy.deepcopy(value)


def _raw_store(payload: Mapping[str, Any], scope: str | None) -> Any:
    if scope is None:
        return payload.get(SYNC_SIBLINGS_KEY)
    shares = payload.get(SHARE_SIBLINGS_KEY)
    return shares.get(scope) if isinstance(shares, dict) else None


def load(payload: Mapping[str, Any], scope: str | None = None, *, now: int | None = None) -> dict[str, dict[str, Any]]:
    """Fail-soft load; returned witnesses must pass strict shape, digest and age checks."""
    raw = _raw_store(payload, scope)
    if (not isinstance(raw, dict) or set(raw) != {"version", "items"} or type(raw.get("version")) is not int
            or raw["version"] != VERSION or not isinstance(raw.get("items"), dict)
            or len(raw["items"]) > MAX_SYNC_RECORDS):
        return {}
    try:
        if len(canonical_json(raw)) > MAX_BYTES:
            return {}
    except (TypeError, ValueError, RecursionError):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for item_id, values in raw["items"].items():
        if not is_valid_id(item_id) or not isinstance(values, list) or len(values) != 1:
            return {}
        for value in values:
            witness = valid_witness(value, persisted=True)
            if (witness is not None and witness["id"] == item_id
                    and (now is None or now - MAX_AGE_SECONDS <= witness["at"] <= now)):
                out[item_id] = witness
    return out


def _put(payload: dict[str, Any], scope: str | None, items: dict[str, dict[str, Any]]) -> None:
    value = {"version": VERSION, "items": {key: [items[key]] for key in sorted(items)}} if items else None
    if scope is None:
        if value is None:
            payload.pop(SYNC_SIBLINGS_KEY, None)
        else:
            payload[SYNC_SIBLINGS_KEY] = value
        return
    shares = payload.get(SHARE_SIBLINGS_KEY)
    shares = dict(shares) if isinstance(shares, dict) else {}
    if value is None:
        shares.pop(scope, None)
    else:
        shares[scope] = value
    if shares:
        payload[SHARE_SIBLINGS_KEY] = shares
    else:
        payload.pop(SHARE_SIBLINGS_KEY, None)


def remember(payload: dict[str, Any], scope: str | None, witnesses: list[dict[str, Any]], now: int) -> bool:
    """Atomically add verified clash witnesses, bounded by the existing sync-cache limits.

    Failure to retain this optimization never changes or discards a synced item or copy.
    """
    if not witnesses:
        return False
    items = load(payload, scope, now=now)
    sizes = {key: _entry_size(key, value) for key, value in items.items()}
    size = len(canonical_json({"version": VERSION, "items": {}})) + sum(sizes.values()) + max(0, len(items) - 1)
    # Count the other scopes once. The empty store reserves its enclosing key and punctuation.
    stores = {key: payload[key] for key in (SYNC_SIBLINGS_KEY, SHARE_SIBLINGS_KEY) if key in payload}
    empty_store = {"version": VERSION, "items": {}}
    if scope is None:
        stores[SYNC_SIBLINGS_KEY] = empty_store
    else:
        shares = stores.get(SHARE_SIBLINGS_KEY)
        shares = dict(shares) if isinstance(shares, dict) else {}
        shares[scope] = empty_store
        stores[SHARE_SIBLINGS_KEY] = shares
    try:
        overhead = len(canonical_json(stores)) - len(canonical_json(empty_store))
    except (TypeError, ValueError, RecursionError):
        return False
    changed = False
    for raw in witnesses:
        witness = valid_witness(raw, persisted=True)
        if witness is None:
            continue
        witness["at"] = now
        key = witness["id"]
        if key not in items and len(items) >= MAX_SYNC_RECORDS:
            continue
        try:
            entry_size = _entry_size(key, witness)
        except (TypeError, ValueError, RecursionError):
            continue
        next_size = size - sizes.get(key, 0) + entry_size + int(key not in items and bool(items))
        if next_size + overhead > MAX_BYTES:
            continue
        items[key], sizes[key], size = witness, entry_size, next_size
        changed = True
    if changed:
        _put(payload, scope, items)
    return changed


def _entry_size(key: str, witness: dict[str, Any]) -> int:
    # Encoded key, colon, and single-element array. Commas between entries are counted separately.
    return len(canonical_json(key)) + 1 + len(canonical_json([witness]))


def drop_all(payload: dict[str, Any]) -> bool:
    found = SYNC_SIBLINGS_KEY in payload or SHARE_SIBLINGS_KEY in payload
    payload.pop(SYNC_SIBLINGS_KEY, None)
    payload.pop(SHARE_SIBLINGS_KEY, None)
    return found


def forget_share(payload: dict[str, Any], collection_id: str) -> None:
    shares = payload.get(SHARE_SIBLINGS_KEY)
    if isinstance(shares, dict) and collection_id in shares:
        shares = dict(shares)
        shares.pop(collection_id, None)
        if shares:
            payload[SHARE_SIBLINGS_KEY] = shares
        else:
            payload.pop(SHARE_SIBLINGS_KEY, None)


def capture(payload: dict[str, Any], now: int) -> None:
    """Prune secret branch payloads after record edits, hard deletes, reset or expiry.

    Sync metadata is advanced by ``local_view`` before a witness can be used. Requiring both the original and
    physical-copy metadata to still name the exact stored digest/vector also means a local edit/delete invalidates
    and removes the witness on the same vault commit that publishes that change.
    """
    if SYNC_SIBLINGS_KEY not in payload and SHARE_SIBLINGS_KEY not in payload:
        return
    from .vault_bridge_bases import _published_wrapper, _records
    from .vault_bridge_entries import _Scope, _tagged, wrapper_digest

    records = _records(payload)
    meta_stores: dict[str | None, Any] = {}
    own_meta = payload.get("sync_meta")
    if isinstance(own_meta, dict):
        meta_stores[None] = own_meta.get("items")
    share_meta = payload.get("share_sync_meta")
    if isinstance(share_meta, dict):
        meta_stores.update((scope, raw.get("items")) for scope, raw in share_meta.items()
                           if isinstance(scope, str) and isinstance(raw, dict))
    raw_shares = payload.get(SHARE_SIBLINGS_KEY)
    if isinstance(raw_shares, dict):
        for scope in raw_shares:
            if isinstance(scope, str):
                meta_stores.setdefault(scope, None)
    if SYNC_SIBLINGS_KEY in payload:
        meta_stores.setdefault(None, None)
    for scope, meta_items in meta_stores.items():
        if not isinstance(meta_items, dict):
            forget_scope(payload, scope)
            continue
        witnesses = load(payload, scope, now=now)
        kept: dict[str, dict[str, Any]] = {}
        share_scope = None if scope is None else _Scope(scope, False)
        for item_id, witness in witnesses.items():
            copy_id = witness["copy_id"]
            original_meta = meta_items.get(item_id)
            copy_meta = meta_items.get(copy_id)
            physical = witness["physical_copy"]
            original_record = records.get(item_id)
            copy_record = records.get(copy_id)
            if (not _matches_meta(original_meta, witness["joined_vv"], witness["joined_digest"])
                    or not _matches_meta(copy_meta, physical["vv"], physical["digest"])
                    or original_record is None or copy_record is None):
                continue
            try:
                for (ns, record), m in ((original_record, original_meta), (copy_record, copy_meta)):
                    if not isinstance(m, dict):
                        break
                    if share_scope is not None and not (ns == "item" and _tagged(record, share_scope)):
                        break
                    wrapper = _published_wrapper(payload, ns, record, m, share_scope)
                    if wrapper is None or wrapper_digest(wrapper) != m["digest"]:
                        break
                else:
                    kept[item_id] = witness
            except Exception:  # noqa: BLE001, S112 - malformed or unsyncable records invalidate the witness
                continue
        _put(payload, scope, kept)


def _matches_meta(raw: Any, vv: Mapping[str, int], record_digest: str) -> bool:
    return (isinstance(raw, dict) and raw.get("deleted") is False and raw.get("vv") == vv
            and raw.get("digest") == record_digest)


def forget_scope(payload: dict[str, Any], scope: str | None) -> None:
    _put(payload, scope, {})
