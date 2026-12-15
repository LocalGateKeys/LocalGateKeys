"""Item, collection and icon appliers used by apply (re-exported by vault_bridge)."""
from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from typing import Any, cast

from ..access_policy import normalized_policy
from ..history import HistoryError
from ..item_schema import (
    MAX_COLLECTION_MEMBERSHIPS,
    MAX_COLLECTIONS,
    MAX_ITEMS,
    ItemSchemaError,
    validate_collections,
    validate_item,
)
from ..totp import TotpError
from ..updates import canonical_json
from ..vault import (
    VaultError,
    stored_license_ok,
)
from .engine import ItemState, bump
from .vault_bridge_collections import (
    _catalog_record,
    _collection_row_of,
    _collection_rows,
    _collection_wrapper,
    _link_beats,
    _link_record,
    _membership_record,
    _own_links,
    _stored_links,
)
from .vault_bridge_documents import (
    _live_meta,
    _live_records,
    _ns_of,
    _tomb_meta,
    _trash_index,
    _view_wrapper,
)
from .vault_bridge_entries import (
    _canonical_entry,
    _in_share,
    _Scope,
    _strip_entry_local,
    _tagged,
    _wrapper,
    wrapper_digest,
)
from .vault_bridge_heir import _is_heir_id, _local_heir_wrapper
from .vault_bridge_icons import _icon_parts, icon_wrapper
from .vault_bridge_licences import _is_license_id, _license_wrapper
from .vault_bridge_types import (
    _MAX_INT63,
    CATALOG_ID_PREFIX,
    ENTRY_KINDS,
    ICON_ID_PREFIX,
    LINK_ID_PREFIX,
    LINKS_KEY,
    LOCAL_ONLY_ENTRY_FIELDS,
    LOCAL_ONLY_ENTRY_SCOPE_FIELDS,
    LOCAL_ONLY_ITEM_PAYLOAD_FIELDS,
    MAX_SYNC_LICENSES,
    MAX_SYNC_RECORDS,
    MEMBERSHIP_ID_PREFIX,
    BridgeError,
)
from .vault_bridge_unwrap import _history_error


class _Applier:
    def __init__(self, session: Any, payload: dict[str, Any], meta: dict[str, dict[str, Any]],
                 licenses: Mapping[str, dict[str, Any]], scope: _Scope | None = None,
                 read_only: frozenset[str] = frozenset()) -> None:
        self.scope = scope
        self.read_only = read_only  # personal group: collections this device holds in a read-only share
        self.session = session
        self.payload = payload
        self.meta = meta
        self.live = _live_records(payload)
        self.trash = _trash_index(payload)
        self.collections = {row["id"] for row in payload.get("collections", [])
                            if isinstance(row, dict) and isinstance(row.get("id"), str)}
        self.licenses = dict(licenses)  # published licence wrappers, taken once per apply

    def _shared(self, item_id: str, record: Any) -> bool:
        """In a share: whether *record* (the local record of *item_id*) belongs to the share.

        It does when it is tagged with the collection, or when this share last saw *item_id* live
        (shared content the user untagged or trashed here).  Anything else is a personal record that
        no share peer may replace or delete.
        """
        if self.scope is None:
            return False
        m = self.meta.get(item_id)
        return _tagged(record, self.scope) or (m is not None and not m["deleted"])

    def protected(self, item_id: str) -> bool:
        """Personal group: *item_id* is live here in a collection this device holds read-only (a share).

        Another of this person's devices (which may not know the share) cannot edit or delete it here.
        """
        if self.scope is not None or not self.read_only:
            return False
        current = self.live.get(item_id)
        ids = current[1].get("collection_ids") if current is not None and current[0] == "item" else None
        return isinstance(ids, list) and not self.read_only.isdisjoint(ids)

    def current_wrapper(self, item_id: str) -> dict[str, Any]:
        """The wrapper this device publishes for its live record *item_id*."""
        return _view_wrapper(*self.live[item_id], self.meta.get(item_id), self.scope)

    def untagged_here(self, item_id: str) -> bool:
        """In a share: this device untagged *item_id* (live here, untagged, a tombstone in the share).

        A peer that edited the item meanwhile keeps sending it; that upsert is skipped quietly and
        the tombstone stays published, so the item never returns into the share from here.
        """
        if self.scope is None:
            return False
        current = self.live.get(item_id)
        m = self.meta.get(item_id)
        return (current is not None and not _tagged(current[1], self.scope)
                and m is not None and bool(m["deleted"]))

    def check_fresh(self, item_id: str) -> None:
        """Refuse to apply over a local change that the merged view did not include."""
        # (In a share a login is never in the view, whatever its collections: see ``_in_share``.)
        if _is_license_id(item_id):
            return  # licences are only ever added, never edited or removed by apply
        if _is_heir_id(item_id):
            m = self.meta.get(item_id)
            heir_current = _local_heir_wrapper(self.payload)
            if m is None or m["deleted"]:
                fresh = heir_current is None
            else:
                fresh = heir_current is not None and wrapper_digest(heir_current) == m["digest"]
            if not fresh:
                raise BridgeError("The vault changed since the sync view was taken; sync again",
                                  reason="vault-changed", item_id=item_id)
            return
        m = self.meta.get(item_id)
        current = self.live.get(item_id)
        if self.scope is not None:
            if self.scope.read_only:
                return  # read-only: the owner's version replaces any local change
            if current is not None and not _in_share(current, self.scope):
                current = None  # not in the share view (personal, a login, or untagged: a tombstone there)
        if m is None or m["deleted"]:
            fresh = current is None
        else:
            fresh = current is not None and wrapper_digest(_view_wrapper(*current, m, self.scope)) == m["digest"]
        if not fresh:
            raise BridgeError("The vault changed since the sync view was taken; sync again",
                              reason="vault-changed", item_id=item_id)

    def delete(self, item_id: str) -> bool:
        current = self.live.get(item_id)
        if current is None:
            return False
        if self.scope is not None and not _in_share(current, self.scope):
            return False  # a share deletes only what is in its collection; personal records and logins stay
        if len(self.payload.get("trash", [])) >= MAX_ITEMS:
            raise BridgeError("The vault trash is full; empty it and sync again", reason="trash-full")
        ns, _record = current
        try:
            if ns == "entry":
                removed = self.session.delete(item_id)
            else:
                removed = self.session.item_service.delete_item(item_id)
        except HistoryError as exc:
            raise _history_error(exc) from None
        if not removed:
            raise BridgeError(f"Record {item_id!r} could not be moved to the trash")
        del self.live[item_id]
        self.trash = _trash_index(self.payload)
        return True

    def store(self, ns: str, incoming: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        """Insert, replace or restore one record; returns (stored wrapper, changed)."""
        item_id = incoming["id"]
        current = self.live.get(item_id)
        if current is not None and current[0] != ns:
            raise BridgeError(f"Record id {item_id!r} is used by a different kind of record")
        trashed = self.trash.get(item_id)
        if current is None and trashed is not None and _ns_of(trashed["entry"]) != ns:
            raise BridgeError(f"Record id {item_id!r} is used by a different kind of record in the trash")
        local = current[1] if current is not None else (trashed["entry"] if trashed else None)
        if self.scope is not None:
            if ns != "item":
                raise BridgeError(f"Record {item_id!r} is not an item of the shared collection")
            if local is not None and not self._shared(item_id, local):
                raise BridgeError(f"Record id {item_id!r} belongs to an item outside the shared collection")
        try:
            record = self._with_local_fields(ns, incoming, local)
        except (VaultError, ItemSchemaError, TotpError) as exc:
            raise BridgeError(f"Remote record {item_id!r} is invalid: {exc}") from None
        stored = _wrapper(ns, record, self.scope)
        if current is not None and _view_wrapper(*current, self.meta.get(item_id), self.scope) == stored:
            return stored, False
        rows = self.payload.setdefault("entries" if ns == "entry" else "items", [])
        if current is not None:
            if ns == "item":
                self._snapshot(current[1])
            else:
                mark = getattr(self.session, "mark_history_change", None)
                if callable(mark):
                    mark([item_id], "sync")  # login history row (feature pack 2026-11-15, 1.3)
            index = next(n for n, row in enumerate(rows) if row is current[1])
            rows[index] = record
        else:
            if trashed is not None:
                self.payload["trash"].remove(trashed)
                del self.trash[item_id]
            rows.append(record)
        self.live[item_id] = (ns, record)
        return stored, True

    def store_license(self, item_id: str, bundle: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        """Keep a received, verified licence in ``payload["sync_licenses"]``; returns (wrapper, changed).

        A licence this device already publishes under *item_id* with other
        content is refused (the id is derived from the licence id, so the same
        licence id with different bytes is never a valid edit).
        """
        wrapper = _license_wrapper(bundle)
        known = self.licenses.get(item_id)
        if known is not None:
            if canonical_json(known["record"]) != canonical_json(bundle):
                raise BridgeError(f"Licence state {item_id!r} differs from the licence stored under that id")
            return wrapper, False
        stored = self.payload.get("sync_licenses")
        if not isinstance(stored, dict):
            stored = self.payload["sync_licenses"] = {}
        if item_id not in stored and len(stored) >= MAX_SYNC_LICENSES:
            raise BridgeError("The vault holds as many synced licences as it keeps")
        if not stored_license_ok(bundle):
            raise BridgeError(f"Licence state {item_id!r} is too large")
        stored[item_id] = copy.deepcopy(bundle)
        self.licenses[item_id] = wrapper
        return wrapper, True

    def _with_local_fields(self, ns: str, incoming: dict[str, Any],
                           local: Mapping[str, Any] | None) -> dict[str, Any]:
        record = copy.deepcopy(incoming)
        if ns == "entry":
            record = self._entry_with_local_fields(record, local)
            ids = [c for c in record.get("collection_ids") or [] if c in self.collections]
            if ids:
                record["collection_ids"] = ids
            else:
                record.pop("collection_ids", None)
            return record
        typed = record.get("payload")
        if isinstance(typed, dict):
            for name in LOCAL_ONLY_ITEM_PAYLOAD_FIELDS:
                typed.pop(name, None)
            # A peer never sends a passkey's unconfirmed mark (those stay local); one that does would hide the
            # passkey here and make this device publish a tombstone for it.
            typed.pop("unconfirmed", None)
        current_revision = local.get("revision", 0) if local is not None else 0
        if type(current_revision) is not int or not 0 <= current_revision < _MAX_INT63:
            current_revision = 0
        record["revision"] = current_revision + 1
        kept = local.get("collection_ids", []) if local is not None else []
        record["collection_ids"] = [c for c in kept if c in self.collections] if isinstance(kept, list) else []
        if self.scope is not None:
            if self.scope.collection_id not in record["collection_ids"]:
                # Incoming items land in the shared collection (and keep this device's own others).
                record["collection_ids"].append(self.scope.collection_id)
            # Tags and favourites are personal: this device's own (none for a new item), never the peer's.
            record["tags"] = copy.deepcopy(local.get("tags", [])) if local is not None else []
            record["favorite"] = local.get("favorite", False) if local is not None else False
        normalized = validate_item(record, known_collection_ids=self.collections)
        local_payload = local.get("payload") if local is not None else None
        for name in LOCAL_ONLY_ITEM_PAYLOAD_FIELDS:
            if name in normalized["payload"] and isinstance(local_payload, dict) and name in local_payload:
                normalized["payload"][name] = copy.deepcopy(local_payload[name])
        return validate_item(normalized, known_collection_ids=self.collections)

    @staticmethod
    def _entry_with_local_fields(record: dict[str, Any], local: Mapping[str, Any] | None) -> dict[str, Any]:
        """Drop any device-local trust the remote sent; keep this device's own or safe defaults."""
        _strip_entry_local(record)
        scope = record.get("scope")
        if not isinstance(scope, dict):
            raise VaultError("Credential scope is missing")
        same_kind = local is not None and local.get("kind") == record.get("kind")
        if local is not None:
            for name in LOCAL_ONLY_ENTRY_FIELDS:
                if name in local:
                    record[name] = copy.deepcopy(local[name])
        local_scope = cast("Mapping[str, Any]", local).get("scope") if same_kind else None
        if isinstance(local_scope, dict):
            for name in LOCAL_ONLY_ENTRY_SCOPE_FIELDS:
                if name in local_scope:
                    scope[name] = copy.deepcopy(local_scope[name])
        elif record.get("kind") == "desktop":
            scope["embedded_web_fill_approved"] = False
        policy = record.get("policy")
        policy = dict(policy) if isinstance(policy, dict) else {}
        policy["sign_in"] = (normalized_policy(cast("Mapping[str, Any]", local).get("policy"))["sign_in"]
                             if same_kind else "never")
        record["policy"] = policy
        return _canonical_entry(record)

    def _snapshot(self, original: Mapping[str, Any]) -> None:
        """Keep the overwritten typed item in history, as a local edit would."""
        history = getattr(self.session, "history", None)
        if history is None:
            return
        try:
            history.record_before_change(original, change_type="sync", persist=False)
        except HistoryError as exc:
            raise _history_error(exc) from None


def _unique_name(name: str, taken: Iterable[str]) -> str:
    """*name*, or *name* with the first free " (n)" suffix (collection names are unique, ignoring case)."""
    used = {t.casefold() for t in taken}
    candidate, n = name, 2
    while candidate.casefold() in used:
        suffix = f" ({n})"
        candidate = name[:100 - len(suffix)].rstrip() + suffix
        n += 1
    return candidate


class _Collections:
    """Applies the collection states of one personal-group outcome (module docstring "Personal collections").

    Runs inside ``_apply``'s transaction: catalog rows before the items, memberships and share links after.
    """

    def __init__(self, session: Any, payload: dict[str, Any], meta: dict[str, dict[str, Any]],
                 device_id: str, read_only: frozenset[str], now: int) -> None:
        self.session = session
        self.now = now
        self.payload = payload
        self.meta = meta
        self.device_id = device_id
        self.read_only = read_only  # this device is a member of these read-only shares: they never change here
        self.rows = _collection_rows(payload)
        self.links = _stored_links(payload)
        self.own_links = _own_links(session)
        # Collections merged away in this run -> the one that stays: memberships naming them follow.
        self.merged: dict[str, str] = {}
        # Collections with a share link in this outcome: shared on another device, so never merged.
        self.incoming_links: set[str] = set()

    # --- what this device publishes now (for the freshness check) ---

    def _current(self, state_id: str, live: Mapping[str, tuple[str, dict[str, Any]]]) -> dict[str, Any] | None:
        if state_id.startswith(CATALOG_ID_PREFIX):
            row = self.rows.get(state_id[len(CATALOG_ID_PREFIX):])
            return None if row is None else _collection_wrapper(_catalog_record(row))
        current = live.get(state_id[len(MEMBERSHIP_ID_PREFIX):])
        ids = current[1].get("collection_ids") if current is not None else None
        # ids is only set when current is not None.
        return (_collection_wrapper(_membership_record(cast("tuple[str, dict[str, Any]]", current)[1]["id"], ids))
                if ids else None)

    def check_fresh(self, state_id: str, live: Mapping[str, tuple[str, dict[str, Any]]]) -> None:
        """Refuse to apply over a catalog row or membership changed since the view was taken."""
        if state_id.startswith(LINK_ID_PREFIX):
            return  # links change only here and through the share actions
        m = self.meta.get(state_id)
        current = self._current(state_id, live)
        if m is None or m["deleted"]:
            fresh = current is None
        else:
            fresh = current is not None and wrapper_digest(current) == m["digest"]
        if not fresh:
            raise BridgeError("The vault changed since the sync view was taken; sync again",
                              reason="vault-changed", item_id=state_id)

    def _room(self, state_id: str) -> bool:
        return state_id in self.meta or len(self.meta) < MAX_SYNC_RECORDS

    def _save_rows(self) -> None:
        self.payload["collections"] = validate_collections(list(self.rows.values()))
        self.rows = _collection_rows(self.payload)

    def _save_links(self) -> None:
        if self.links:
            self.payload[LINKS_KEY] = {cid: dict(link) for cid, link in sorted(self.links.items())}
        else:
            self.payload.pop(LINKS_KEY, None)

    def _keep(self, state_id: str, wrapper: dict[str, Any], vv: Mapping[str, int]) -> None:
        """This device's version wins over *vv*: published above it."""
        self.meta[state_id] = _live_meta(wrapper, bump(vv, self.device_id))

    # --- catalog rows ---

    def _mergeable(self, cid: str) -> bool:
        """Whether *cid* may merge with a collection of the same name: shared on no device (no own share, no
        read-only share, no link learned or arriving), and this device's own shares are readable."""
        if self.own_links is None or cid in self.own_links or cid in self.read_only:
            return False
        if cid in self.links or cid in self.incoming_links:
            return False
        row = self.rows.get(cid)
        return row is None or not row.get("shared_group_id")

    def _member_records(self) -> list[dict[str, Any]]:
        """Every item, login and Recently deleted entry that may hold collection ids."""
        records = [r for r in self.payload.get("items", []) if isinstance(r, dict)]
        records += [r for r in self.payload.get("entries", []) if isinstance(r, dict)]
        records += [r["entry"] for r in self.payload.get("trash", [])
                    if isinstance(r, dict) and isinstance(r.get("entry"), dict)]
        return records

    def _move_members(self, drop: str, keep: str) -> None:
        """Every item in *drop* is in *keep* instead (their meta is untouched: the next view publishes it)."""
        for record in self._member_records():
            ids = record.get("collection_ids")
            if isinstance(ids, list) and drop in ids:
                record["collection_ids"] = list(dict.fromkeys(keep if c == drop else c for c in ids))

    def catalog_upsert(self, state: ItemState, record: dict[str, Any]) -> bool:
        cid, sid = record["collection_id"], state.item_id
        row = self.rows.get(cid)
        if (row is None and len(self.rows) >= MAX_COLLECTIONS) or not self._room(sid):
            return False  # no room: the row waits (no meta), everything else applies
        if row is not None and cid in self.read_only:
            # A read-only share's row never changes from another device: this device's row is republished.
            mine = _collection_wrapper(_catalog_record(row))
            vv = state.vv if mine == _collection_wrapper(record) else bump(state.vv, self.device_id)
            self.meta[sid] = _live_meta(mine, vv)
            return False
        new: dict[str, Any] = dict(row) if row is not None else {"revision": 0, "starter": False}
        new.update(_collection_row_of(record))
        revision = new.get("revision", 0)
        new["revision"] = (revision if type(revision) is int and 0 <= revision < _MAX_INT63 else 0) + 1
        other = next((r for r in self.rows.values() if r["id"] != cid
                      and r["name"].casefold() == new["name"].casefold()), None)
        if other is not None and self._mergeable(cid) and self._mergeable(other["id"]):
            # Two collections of one name made on two devices (the starters added on each, say): one
            # collection, the smaller id, holding the items of both. The same on every device.
            if cid > other["id"]:
                if row is not None:
                    del self.rows[cid]
                    self._save_rows()
                    self._move_members(cid, other["id"])
                self.merged[cid] = other["id"]
                self.meta[sid] = _tomb_meta(bump(state.vv, self.device_id), self.now)
                return True
            # The incoming row stays; this device's row goes (the next view publishes its tombstone).
            del self.rows[other["id"]]
            new["starter"] = bool(new.get("starter")) or bool(other.get("starter"))
            self._move_members(other["id"], cid)
            self.merged[other["id"]] = cid
        elif other is not None:
            # Two collections of one name, one of them shared: the larger id gets a number, the same
            # on every device, and its updated_at stays, so devices that rename alike agree.
            names = [r["name"] for r in self.rows.values() if r["id"] not in (cid, other["id"])]
            if cid > other["id"]:
                new["name"] = _unique_name(new["name"], [*names, other["name"]])
            else:
                renamed = dict(other)
                renamed["name"] = _unique_name(other["name"], [*names, new["name"]])
                self.rows[other["id"]] = renamed
        self.rows[cid] = new
        self._save_rows()
        stored = _collection_wrapper(_catalog_record(self.rows[cid]))
        vv = state.vv if stored == _collection_wrapper(record) else bump(state.vv, self.device_id)
        self.meta[sid] = _live_meta(stored, vv)
        return row is None or _catalog_record(row) != _catalog_record(self.rows[cid])

    def catalog_delete(self, state: ItemState, at: int) -> bool:
        cid, sid = state.item_id[len(CATALOG_ID_PREFIX):], state.item_id
        row = self.rows.get(cid)
        if row is not None and row.get("shared_group_id"):
            # Shared on this device: only leaving the share removes it here; this row is republished.
            self._keep(sid, _collection_wrapper(_catalog_record(row)), state.vv)
            return False
        if not self._room(sid):
            return False
        self.meta[sid] = _tomb_meta(state.vv, at)
        if row is None:
            return False
        del self.rows[cid]
        self._save_rows()
        # As CollectionService.delete: the items and logins stay, only their membership goes (trash included).
        for record in self._member_records():
            ids = record.get("collection_ids")
            if isinstance(ids, list) and cid in ids:
                record["collection_ids"] = [c for c in ids if c != cid]
                if not record["collection_ids"] and record.get("kind") in ENTRY_KINDS:
                    del record["collection_ids"]  # a login holds the key only while it is in a collection
        if self.links.pop(cid, None) is not None:
            self._save_links()
        return True

    # --- memberships ---

    def _target(self, wanted: Iterable[str], current: list[str]) -> list[str] | None:
        """The membership to store: *wanted* minus unknown and read-only-share collections, plus this
        device's own read-only-share ones; None while a wanted collection is not known here yet."""
        known: list[str] = []
        for wanted_id in wanted:
            cid = self.merged.get(wanted_id, wanted_id)  # merged away in this run: the collection that stayed
            if cid in self.rows:
                known.append(cid)
                continue
            m = self.meta.get(CATALOG_ID_PREFIX + cid)
            if m is None or not m["deleted"]:
                return None  # its catalog row has not arrived yet: wait (no meta)
        kept = [c for c in current if c in self.read_only]
        target = kept + [c for c in sorted(set(known)) if c not in self.read_only and c not in kept]
        return target if len(target) <= MAX_COLLECTION_MEMBERSHIPS else None

    @staticmethod
    def _set_membership(record: dict[str, Any], target: list[str]) -> bool:
        current = list(record.get("collection_ids") or [])
        if set(current) == set(target):
            return False
        ids = [c for c in current if c in target] + [c for c in target if c not in current]
        if record.get("kind") in ENTRY_KINDS:
            # A login: no revision counter, ``updated_at`` untouched, the key only while it holds one.
            if ids:
                record["collection_ids"] = ids
            else:
                record.pop("collection_ids", None)
            return True
        record["collection_ids"] = ids
        revision = record.get("revision", 0)
        record["revision"] = (revision if type(revision) is int and 0 <= revision < _MAX_INT63 else 0) + 1
        return True

    def membership_upsert(self, state: ItemState, record: dict[str, Any], live: Mapping[str, Any],
                          union: bool = False) -> bool:
        sid = MEMBERSHIP_ID_PREFIX + record["item_id"]
        current = live.get(record["item_id"])
        if current is None or not self._room(sid):
            return False  # the item or login is not here (yet): the membership waits
        item = current[1]
        have = list(item.get("collection_ids") or [])
        wanted = [*have, *record["collection_ids"]] if union else record["collection_ids"]
        target = self._target(wanted, have)
        if target is None:
            return False
        changed = self._set_membership(item, target)
        stored = _collection_wrapper(_membership_record(record["item_id"], target)) if target else None
        if union:
            if changed:
                m = self.meta.get(sid)
                # NOTE: stored is None when target is empty; that path is unchanged (no guard added).
                self.meta[sid] = _live_meta(cast("dict[str, Any]", stored), bump(m["vv"] if m else {}, self.device_id))
            return changed
        if stored is None:
            self.meta[sid] = _tomb_meta(bump(state.vv, self.device_id), self.now)
        else:
            vv = state.vv if stored == _collection_wrapper(record) else bump(state.vv, self.device_id)
            self.meta[sid] = _live_meta(stored, vv)
        return changed

    def membership_delete(self, state: ItemState, at: int, live: Mapping[str, Any]) -> bool:
        sid = state.item_id
        if not self._room(sid):
            return False
        current = live.get(sid[len(MEMBERSHIP_ID_PREFIX):])
        if current is None:
            self.meta[sid] = _tomb_meta(state.vv, at)
            return False
        item = current[1]
        target = [c for c in (item.get("collection_ids") or []) if c in self.read_only]
        changed = self._set_membership(item, target)
        if target:
            self._keep(sid, _collection_wrapper(_membership_record(item["id"], target)), state.vv)
        else:
            self.meta[sid] = _tomb_meta(state.vv, at)
        return changed

    # --- share links ---

    def link_upsert(self, state: ItemState, record: dict[str, Any]) -> bool:
        cid, sid = record["collection_id"], state.item_id
        if not self._room(sid) or self.own_links is None:
            return False  # no room, or this device's own shares cannot be read: decide nothing now
        own = self.own_links.get(cid)
        link = {"mode": record["mode"], "role": record["role"]}
        if own is not None and cid in self.rows:
            mine = _link_record(cid, own)
            wrapper = _collection_wrapper(mine)
            if link == own:
                # The same link: no other device shares it differently (any such link stored here goes).
                changed = self.links.pop(cid, None) is not None
                if changed:
                    self._save_links()
                self.meta[sid] = _live_meta(wrapper, state.vv)
                return changed
            # Shared from two of this person's devices (final review B1). Both keep the other's link (the share
            # page warns); only the winner's is published: the winner republishes its own above, the loser
            # records the peer's vector and relays the winner's link as received, so the two stop.
            changed = self.links.get(cid) != link
            self.links[cid] = link
            self._save_links()
            if _link_beats(mine, _link_record(cid, link)):
                self._keep(sid, wrapper, state.vv)
            else:
                self.meta[sid] = _live_meta(_collection_wrapper(record), state.vv)
            return changed
        changed = self.links.get(cid) != link
        self.links[cid] = link
        self._save_links()
        self.meta[sid] = _live_meta(_collection_wrapper(record), state.vv)
        return changed

    def link_delete(self, state: ItemState, at: int) -> bool:
        cid, sid = state.item_id[len(LINK_ID_PREFIX):], state.item_id
        if not self._room(sid) or self.own_links is None:
            return False
        own = self.own_links.get(cid)
        if own is not None and cid in self.rows:
            # This device speaks for its own share; another device's link of it, if one was stored, is gone.
            changed = self.links.pop(cid, None) is not None
            if changed:
                self._save_links()
            self._keep(sid, _collection_wrapper(_link_record(cid, own)), state.vv)
            return changed
        changed = self.links.pop(cid, None) is not None
        if changed:
            self._save_links()
        self.meta[sid] = _tomb_meta(state.vv, at)
        return changed


class _Icons:
    """Applies the custom item icon states of one personal-group outcome (module docstring "Custom item icons").

    Runs inside ``_apply``'s transaction, after the items: an icon of an item that is not live here waits (no
    meta, received again next round); conflict copies never get here (``_apply`` drops them).
    """

    def __init__(self, payload: dict[str, Any], meta: dict[str, dict[str, Any]],
                 live: Mapping[str, tuple[str, dict[str, Any]]], skipped: Mapping[str, str]) -> None:
        from ..item_icon_choice import read_map

        self.payload = payload
        self.meta = meta
        self.live = live  # _Applier.live: follows the items stored and deleted by this apply
        self.own, self.quiet = _icon_parts(payload, live, skipped)
        self.icons = read_map(payload)

    def check_fresh(self, state_id: str) -> None:
        """Refuse to apply over an icon chosen or cleared here since the view was taken."""
        if state_id in self.quiet:
            return
        m = self.meta.get(state_id)
        current = self.own.get(state_id)
        if m is None or m["deleted"]:
            fresh = current is None
        else:
            fresh = current is not None and wrapper_digest(current) == m["digest"]
        if not fresh:
            raise BridgeError("The vault changed since the sync view was taken; sync again",
                              reason="vault-changed", item_id=state_id)

    def _room(self, state_id: str) -> bool:
        return state_id in self.meta or len(self.meta) < MAX_SYNC_RECORDS

    def upsert(self, state: ItemState, record: dict[str, Any]) -> bool:
        item_id = record["item_id"]
        if state.item_id in self.quiet or item_id not in self.live or not self._room(state.item_id):
            return False  # the item is not here (yet), or not synced now: the icon waits
        (key,) = [k for k in ("png", "logo", "glyph") if k in record]
        value = {key: record[key], "updated_at": record["updated_at"]}
        changed = self.icons.get(item_id) != value
        self.icons[item_id] = value
        self.meta[state.item_id] = _live_meta(icon_wrapper(record), state.vv)
        return changed

    def delete(self, state: ItemState, at: int) -> bool:
        if state.item_id in self.quiet or not self._room(state.item_id):
            return False
        changed = self.icons.pop(state.item_id[len(ICON_ID_PREFIX):], None) is not None
        self.meta[state.item_id] = _tomb_meta(state.vv, at)
        return changed

    def finish(self) -> None:
        """Store the icons, without those of items that are no longer in the vault's items or logins."""
        from ..item_icon_choice import live_ids, raw_map, store_map

        present = live_ids(self.payload)
        kept = {k: v for k, v in self.icons.items() if k in present}
        if kept != raw_map(self.payload):
            store_map(self.payload, kept)
