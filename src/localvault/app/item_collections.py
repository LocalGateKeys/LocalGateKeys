"""The per-item Collections picker: which collections one item (any kind) is in.

Every kind may be in collections (contract 2026-11-18): web and desktop logins, typed items and documents.
Only safe metadata reaches the page: collection ids, their display names and flags.

Travel mode: only visible collections are offered, and the item's hidden collections are kept on save (the page
never sees them, so it cannot send them back). A collection shared read-only with this vault is shown but cannot be
ticked or unticked. An archived collection is not offered for adding, but one the item is in stays listed so it can
be removed.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from typing import Any, cast

from ..api.result import ApiError
from ..collections import TravelHiddenCollection, display_name
from ..i18n import t
from ..item_schema import MAX_COLLECTION_MEMBERSHIPS, ItemSchemaError
from ..item_service import ReadOnlyCollection
from ..row_index import find_by_id
from ..travel import hidden_collection_ids
from ..vault import VaultError
from ..vault_errors import ItemLocked
from .secrets import refuse_travel_hidden


def _key(value: Any) -> str:
    return str(value).strip().lower()


class ItemCollectionsService:
    def __init__(self, controller: Any, changed: Callable[[], None]) -> None:
        self._controller = controller
        self._changed = changed

    def _session(self) -> Any:
        controller = self._controller
        if not controller.is_unlocked():
            raise ApiError("locked", t("error.lockedProfile"))
        controller.require_lease(controller.guard.lease())
        return controller.session

    def _record(self, session: Any, ref: dict[str, str]) -> tuple[str, list[str], Any, bool]:
        """(item id, its collection ids, its backend revision, whether it is a login)."""
        item_id = ref["id"]
        refuse_travel_hidden(session, item_id)
        try:
            payload = session._require_typed_catalog()
        except VaultError:
            raise ApiError("catalog", t("itemCollections.needsUpdate")) from None
        if ref["source"] == "credential":
            entry = find_by_id(session, payload.get("entries", []), item_id)
            if entry is None:
                raise ApiError("not_found", t("typed.err.itemGone"))
            return item_id, [str(v) for v in entry.get("collection_ids") or []], session._entry_revision(entry), True
        item = find_by_id(session, payload.get("items", []), item_id)
        if item is None:
            raise ApiError("not_found", t("typed.err.itemGone"))
        return item_id, [str(v) for v in item.get("collection_ids") or []], item.get("revision"), False

    @staticmethod
    def _token(revision: Any, current: list[str]) -> str:
        raw = json.dumps([str(revision), sorted(current)])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]

    def get(self, ref: dict[str, str]) -> dict[str, Any]:
        session = self._session()
        _item_id, current, revision, is_login = self._record(session, ref)
        hidden = hidden_collection_ids(session)
        read_only = frozenset(getattr(session, "read_only_collection_ids", None) or ())
        current_set = set(current)
        rows = []
        for row in session.collections.list():
            cid = str(row.get("id"))
            if _key(cid) in hidden:
                continue
            archived = bool(row.get("archived"))
            if archived and cid not in current_set:
                continue
            rows.append({"id": cid, "label": display_name(str(row.get("name", ""))),
                         "read_only": cid in read_only, "archived": archived})
        rows.sort(key=lambda r: cast(str, r["label"]).casefold())
        visible_ids = {r["id"] for r in rows}
        # A typed item in a read-only collection cannot change at all; a login only its read-only memberships.
        can_change = is_login or read_only.isdisjoint(current_set)
        return {"collection_ids": [cid for cid in current if cid in visible_ids],
                "names": [r["label"] for cid in current for r in rows if r["id"] == cid],
                "collections": rows, "limit": MAX_COLLECTION_MEMBERSHIPS, "can_change": can_change,
                "revision": self._token(revision, current)}

    def move(self, refs: list[dict[str, str]], target: str) -> dict[str, Any]:
        """Move many items to one collection with a single vault save (all or nothing on a failed save).

        Same rules as the picker: each item leaves its other collections it may change and joins ``target``;
        read-only shared memberships and travel-hidden ones stay. A refusal for one item is reported for it.
        """
        session = self._session()
        results: list[dict[str, Any]] = []
        with session.transaction():
            for ref in refs:
                try:
                    current = self.get(ref)
                    if not current["can_change"]:
                        raise ApiError("read_only", t("itemCollections.readOnly"))
                    read_only = {row["id"] for row in current["collections"] if row["read_only"]}
                    wanted = [target, *(cid for cid in current["collection_ids"]
                                        if cid != target and cid in read_only)]
                    self.set(ref, wanted, current["revision"], notify=False)
                except ApiError as exc:
                    results.append({"id": ref["id"], "ok": False, "code": exc.code, "error": exc.message})
                else:
                    results.append({"id": ref["id"], "ok": True})
        done = sum(1 for row in results if row["ok"])
        if done:
            self._controller.touch()
            self._changed()
        return {"results": results, "done": done}

    def set(self, ref: dict[str, str], collection_ids: list[str], revision: str | None, *,
            notify: bool = True) -> dict[str, Any]:
        session = self._session()
        item_id, current, backend_revision, _is_login = self._record(session, ref)
        if revision is not None and revision != self._token(backend_revision, current):
            raise ApiError("stale", t("itemCollections.stale"))
        offered = {r["id"] for r in self.get(ref)["collections"]}
        wanted: list[str] = []
        for cid in collection_ids:
            if cid not in offered:
                raise ApiError("invalid", t("itemCollections.unknown"))
            if cid not in wanted:
                wanted.append(cid)
        hidden = hidden_collection_ids(session)
        # Keep the item's travel-hidden collections: the page never saw them.
        final = wanted + [cid for cid in current if _key(cid) in hidden and cid not in wanted]
        if len(final) > MAX_COLLECTION_MEMBERSHIPS:
            raise ApiError("invalid", t("itemCollections.limit", count=MAX_COLLECTION_MEMBERSHIPS))
        if final != current:
            try:
                session.collections.set_membership(item_id, final, expected_revision=backend_revision)
            except ReadOnlyCollection:
                raise ApiError("read_only", t("itemCollections.readOnly")) from None
            except TravelHiddenCollection as exc:
                raise ApiError("invalid", str(exc)) from None
            except ItemLocked:
                raise ApiError("item_locked", t("locked.itemWaits")) from None
            except VaultError as exc:
                if "revision" in str(exc).lower():
                    raise ApiError("stale", t("itemCollections.stale")) from None
                raise ApiError("invalid", t("itemCollections.failed")) from None
            except (ItemSchemaError, ValueError):
                raise ApiError("invalid", t("itemCollections.failed")) from None
            if notify:
                self._controller.touch()
                self._changed()
        return self.get(ref) if notify else {}
