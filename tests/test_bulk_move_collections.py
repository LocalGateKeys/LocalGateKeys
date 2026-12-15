"""Windows Select mode, Move to collection: replays the bridge calls BulkCollectionsSheet.svelte makes
(item_collections_get, then item_collections_set with the target plus kept read-only shared memberships)."""
from __future__ import annotations

from test_item_collections_bridge import (  # noqa: F401
    _collection,
    _desktop,
    _note,
    _stored,
    _web,
    api,
)

from localvault.vault import VaultSession


def _sheet_collections(api, ref):
    """What the sheet lists: writable, unarchived collections from the first selected item."""
    result = api.item_collections_get(ref)
    assert result["ok"] is True, result
    return [row for row in result["collections"] if not row["read_only"] and not row["archived"]]


def _move_one(api, ref, target):
    """Mirror of moveOne() in BulkCollectionsSheet.svelte; returns an error message or None."""
    current = api.item_collections_get(ref)
    if not current["ok"]:
        return current["error"]["message"]
    if not current["can_change"]:
        return "read-only"
    read_only = {row["id"] for row in current["collections"] if row["read_only"]}
    nxt = [target, *[cid for cid in current["collection_ids"] if cid != target and cid in read_only]]
    result = api.item_collections_set(ref, nxt, current["revision"])
    return None if result["ok"] else result["error"]["message"]


def test_move_three_items_to_first_collection(api):
    first, second = _collection(api, "First"), _collection(api, "Second")
    login, note, desktop = _web(api), _note(api), _desktop(api)
    assert api.item_collections_set(note, [second])["ok"] is True
    assert _stored(api, note) == [second]

    listed = _sheet_collections(api, login)
    assert {row["id"] for row in listed} == {first, second}
    errors = [e for e in (_move_one(api, ref, first) for ref in (login, note, desktop)) if e]
    assert errors == []
    for ref in (login, note, desktop):
        assert _stored(api, ref) == [first]
        assert api.item_collections_get(ref)["collection_ids"] == [first]
    assert _stored(api, note) == [first]  # left Second


def test_move_keeps_read_only_shared_membership(api, monkeypatch):
    first, second, shared = _collection(api, "First"), _collection(api, "Second"), _collection(api, "Shared")
    login = _web(api)
    assert api.item_collections_set(login, [second, shared])["ok"] is True
    monkeypatch.setattr(VaultSession, "read_only_collection_ids", property(lambda self: frozenset({shared})))
    assert shared not in {row["id"] for row in _sheet_collections(api, login)}
    assert _move_one(api, login, first) is None
    assert _stored(api, login) == [first, shared]


def test_typed_item_in_read_only_collection_is_reported_not_changed(api, monkeypatch):
    first, shared = _collection(api, "First"), _collection(api, "Shared")
    note, login = _note(api), _web(api)
    assert api.item_collections_set(note, [shared])["ok"] is True
    monkeypatch.setattr(VaultSession, "read_only_collection_ids", property(lambda self: frozenset({shared})))
    results = [_move_one(api, ref, first) for ref in (note, login)]
    assert results[0] and results[1] is None
    assert _stored(api, note) == [shared] and _stored(api, login) == [first]
