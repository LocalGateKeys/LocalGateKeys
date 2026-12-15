"""Personal collection records in sync (re-exported by vault_bridge)."""
from __future__ import annotations

import copy
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from localvault.module_lookup import ModuleLookup

from ..item_schema import (
    MAX_COLLECTION_MEMBERSHIPS,
    ItemSchemaError,
    validate_collections,
)
from ..updates import canonical_json
from .vault_bridge_entries import _rank_updated_at
from .vault_bridge_icons import is_icon_state_id
from .vault_bridge_licences import _is_license_id
from .vault_bridge_types import (
    _CATALOG_FIELDS,
    _LINK_MODES,
    _LINK_ROLES,
    CATALOG_ID_PREFIX,
    COLLECTION_ID_PREFIXES,
    COLLECTION_NS,
    ITEM_WRAPPER_SCHEMA,
    LINK_ID_PREFIX,
    LINKS_KEY,
    MEMBERSHIP_ID_PREFIX,
    BridgeError,
)

if TYPE_CHECKING:
    from . import vault_bridge as _bridge
else:  # looked up on vault_bridge when used, so a monkeypatched vault_bridge.<name> reaches this code
    _bridge = ModuleLookup("localvault.sync.vault_bridge")


# --- personal collections (module docstring "Personal collections") ---------------------


def is_collection_state_id(item_id: Any) -> bool:
    """Whether *item_id* names a collection state (catalog row, membership or share link)."""
    return isinstance(item_id, str) and item_id.startswith(COLLECTION_ID_PREFIXES)


def _is_reserved_id(item_id: Any) -> bool:
    """Ids no entry or item may use: licence states, the emergency access plan, collection and icon states."""
    return (_is_license_id(item_id) or _bridge._is_heir_id(item_id) or is_collection_state_id(item_id)
            or is_icon_state_id(item_id))


def _canonical_uuid(value: Any) -> bool:
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except ValueError:
        return False


def _collection_wrapper(record: Mapping[str, Any]) -> dict[str, Any]:
    rec = copy.deepcopy(dict(record))
    return {"ns": COLLECTION_NS, "schema": ITEM_WRAPPER_SCHEMA, "updated_at": _rank_updated_at(rec), "record": rec}


def _catalog_record(row: Mapping[str, Any]) -> dict[str, Any]:
    """The synced part of a collection row: never ``revision``, ``starter`` or ``shared_group_id``.

    The row id travels as ``collection_id`` (a sealed record's ``id`` must equal its state id).
    """
    return {"kind": "collection", "collection_id": row["id"],
            **{name: row[name] for name in _CATALOG_FIELDS if name != "id"}}


def _collection_row_of(record: Mapping[str, Any]) -> dict[str, Any]:
    """The row fields a catalog record carries (``_catalog_record`` reversed)."""
    return {"id": record["collection_id"], **{name: record[name] for name in _CATALOG_FIELDS if name != "id"}}


def _membership_record(item_id: str, collection_ids: Iterable[str]) -> dict[str, Any]:
    return {"kind": "membership", "item_id": item_id, "collection_ids": sorted(set(collection_ids))}


def _link_record(collection_id: str, link: Mapping[str, Any]) -> dict[str, Any]:
    return {"kind": "share-link", "collection_id": collection_id, "mode": link["mode"], "role": link["role"]}


def _link_beats(mine: Mapping[str, Any], theirs: Mapping[str, Any]) -> bool:
    """Whether link record *mine* wins over *theirs* when two of this person's devices share one collection (final
    review B1): the owner role over a member's, then the larger canonical record. The same on every device, so the
    two stop republishing over each other: only the winner's link is published, the loser relays it."""
    def rank(record: Mapping[str, Any]) -> tuple[bool, bytes]:
        return record["role"] == "owner", canonical_json(record)

    return rank(mine) > rank(theirs)


def _check_collection_record(state_id: str, record: Any) -> dict[str, Any]:
    """A private copy of a collection state's record; ``BridgeError`` unless it is exactly well formed."""
    bad = BridgeError(f"Sync state {state_id!r} is malformed")
    if not isinstance(record, dict):
        raise bad
    kind = record.get("kind")
    if kind == "collection":
        if set(record) != {"kind", "collection_id", *_CATALOG_FIELDS} - {"id"}:
            raise bad
        try:
            row = validate_collections([{**_collection_row_of(record), "revision": 1, "starter": False}])[0]
        except ItemSchemaError:
            raise bad from None
        out = _catalog_record(row)
        if out != record or state_id != CATALOG_ID_PREFIX + row["id"]:
            raise bad
        return out
    if kind == "membership":
        ids = record.get("collection_ids")
        if (set(record) != {"kind", "item_id", "collection_ids"} or not _canonical_uuid(record["item_id"])
                or state_id != MEMBERSHIP_ID_PREFIX + record["item_id"] or not isinstance(ids, list)
                or not 1 <= len(ids) <= MAX_COLLECTION_MEMBERSHIPS or ids != sorted(set(ids))
                or not all(_canonical_uuid(c) for c in ids)):
            raise bad
        return copy.deepcopy(record)
    if kind == "share-link":
        if (set(record) != {"kind", "collection_id", "mode", "role"} or not _canonical_uuid(record["collection_id"])
                or state_id != LINK_ID_PREFIX + record["collection_id"] or record["mode"] not in _LINK_MODES
                or record["role"] not in _LINK_ROLES):
            raise bad
        return copy.deepcopy(record)
    raise bad


def _stored_links(payload: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    """The share links this vault learned from its other devices (malformed entries are ignored)."""
    raw = payload.get(LINKS_KEY)
    out: dict[str, dict[str, str]] = {}
    if isinstance(raw, dict):
        for cid, link in raw.items():
            if (_canonical_uuid(cid) and isinstance(link, dict) and set(link) == {"mode", "role"}
                    and link["mode"] in _LINK_MODES and link["role"] in _LINK_ROLES):
                out[cid] = {"mode": link["mode"], "role": link["role"]}
    return out


def _own_links(session: Any) -> dict[str, dict[str, str]] | None:
    """{collection_id: link} of the collections shared on this device (it speaks for them), None if unreadable."""
    from .share_group import share_links

    return share_links(session)


def _collection_rows(payload: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    rows = payload.get("collections", [])
    if not isinstance(rows, list):
        raise BridgeError("Vault collections are malformed")
    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            raise BridgeError("Vault collections are malformed")
        out[row["id"]] = row
    return out


@dataclass
class _CollectionView:
    """What this device publishes in the collection namespace (``_collection_view``)."""

    own: dict[str, dict[str, Any]]  # state id -> wrapper this device stands for (bumped when it changes)
    relay: dict[str, dict[str, Any]]  # share links learned from another device: republished as received, never bumped
    quiet: set[str]  # ids to leave alone this run (no state, meta untouched)
    links_known: bool  # False: this device's own share links could not be read (no link is tombstoned)


def _collection_view(session: Any, payload: Mapping[str, Any],
                     live: Mapping[str, tuple[str, dict[str, Any]]], skipped: Mapping[str, str]) -> _CollectionView:
    """The collection states of this vault: every catalog row, one membership per item in a collection,
    one share link per collection shared on this device; learned links are relayed."""
    own: dict[str, dict[str, Any]] = {}
    quiet: set[str] = set()
    rows = _collection_rows(payload)
    for cid, row in rows.items():
        sid = CATALOG_ID_PREFIX + cid
        try:
            own[sid] = _collection_wrapper(_check_collection_record(sid, _catalog_record(row)))
        except (BridgeError, KeyError):
            quiet.add(sid)
    for item_id, (_ns, record) in live.items():  # typed items and logins alike
        sid = MEMBERSHIP_ID_PREFIX + item_id
        ids = record.get("collection_ids") or []
        if item_id in skipped or not isinstance(ids, list):
            quiet.add(sid)
            continue
        if not ids:
            continue
        try:
            own[sid] = _collection_wrapper(_check_collection_record(sid, _membership_record(item_id, ids)))
        except BridgeError:
            quiet.add(sid)
    links = _own_links(session)
    stored = _stored_links(payload)
    for cid, link in (links or {}).items():
        if cid in rows:
            other = stored.get(cid)
            if other is not None and other != link and not _link_beats(_link_record(cid, link),
                                                                       _link_record(cid, other)):
                continue  # another of this person's devices shares it too and its link wins: relayed (B1)
            own[LINK_ID_PREFIX + cid] = _collection_wrapper(_link_record(cid, link))
    relay = {LINK_ID_PREFIX + cid: _collection_wrapper(_link_record(cid, link))
             for cid, link in stored.items() if LINK_ID_PREFIX + cid not in own}
    return _CollectionView(own, relay, quiet, links is not None)
