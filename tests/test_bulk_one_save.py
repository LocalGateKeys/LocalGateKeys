"""Bulk actions in Select mode save the vault once per action, all or nothing: items_collections_move,
items_favorite and items_trash."""
from __future__ import annotations

import pytest
from test_item_collections_bridge import (  # noqa: F401
    _collection,
    _note,
    _stored,
    _web,
    api,
)

from localvault.item_service import ItemService
from localvault.vault import VaultSession


class _Yes:
    def __init__(self, answer=True):
        self.answer = answer
        self.asked = []

    def confirm(self, title, message, **_kw):
        self.asked.append(title)
        return self.answer


@pytest.fixture
def saves(monkeypatch):
    count = {"n": 0}
    original = VaultSession._save_locked

    def counting(self):
        count["n"] += 1
        return original(self)

    monkeypatch.setattr(VaultSession, "_save_locked", counting)
    return count


def _favorite(api, ref):
    return bool(api._controller.session.items.get_item(ref["id"]).get("favorite"))


def test_move_many_items_saves_once(api, saves):
    first, second = _collection(api, "First"), _collection(api, "Second")
    refs = [_note(api) for _ in range(5)] + [_web(api)]  # upsert_web: one login
    assert api.item_collections_set(refs[0], [second])["ok"] is True
    saves["n"] = 0
    result = api.items_collections_move(refs, first)
    assert result["ok"] is True and result["done"] == 6, result
    assert saves["n"] == 1
    assert all(_stored(api, ref) == [first] for ref in refs)


def test_move_reports_per_item_refusals(api, saves, monkeypatch):
    first, shared = _collection(api, "First"), _collection(api, "Shared")
    locked, free = _note(api), _note(api)
    assert api.item_collections_set(locked, [shared])["ok"] is True
    monkeypatch.setattr(VaultSession, "read_only_collection_ids", property(lambda self: frozenset({shared})))
    gone = {"source": "typed", "id": "missing-item", "kind": "note"}
    result = api.items_collections_move([locked, gone, free], first)
    assert result["ok"] is True and result["done"] == 1
    assert [row["ok"] for row in result["results"]] == [False, False, True]
    assert result["results"][0]["code"] == "read_only" and result["results"][1]["code"] == "not_found"
    assert _stored(api, locked) == [shared] and _stored(api, free) == [first]


def test_move_failure_in_the_middle_rolls_back(api, saves, monkeypatch):
    first = _collection(api, "First")
    refs = [_note(api) for _ in range(3)]
    from localvault.collections import CollectionService as CollectionStore
    original = CollectionStore.set_membership
    calls = {"n": 0}

    def flaky(self, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("disk on fire")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(CollectionStore, "set_membership", flaky)
    saves["n"] = 0
    assert api.items_collections_move(refs, first)["ok"] is False
    assert saves["n"] == 0
    assert all(_stored(api, ref) == [] for ref in refs)


def test_move_rejects_bad_lists(api):
    first = _collection(api, "First")
    assert api.items_collections_move([], first)["error"]["code"] == "invalid"
    assert api.items_collections_move("x", first)["error"]["code"] == "invalid"
    assert api.items_collections_move([{"id": "x"}], first)["error"]["code"] == "invalid"
    ref = _note(api)
    assert api.items_collections_move([ref], "nope")["results"][0]["code"] == "invalid"


def test_favorite_many_saves_once_and_rolls_back(api, saves, monkeypatch):
    refs = [_note(api) for _ in range(6)]
    saves["n"] = 0
    result = api.items_favorite(refs, True)
    assert result["ok"] is True and result["done"] == 6 and saves["n"] == 1
    assert all(_favorite(api, ref) for ref in refs)
    original = ItemService.set_metadata
    calls = {"n": 0}

    def flaky(self, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 3:
            raise RuntimeError("boom")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(ItemService, "set_metadata", flaky)
    saves["n"] = 0
    assert api.items_favorite(refs, False)["ok"] is False
    assert saves["n"] == 0
    assert all(_favorite(api, ref) for ref in refs)  # none unfavorited


def test_trash_many_asks_once_saves_once_and_offers_undo(api, saves, monkeypatch):
    port = _Yes()
    monkeypatch.setattr(api._secrets, "_port", port)
    refs = [_note(api) for _ in range(4)] + [_web(api)]
    gone = {"source": "typed", "id": "missing-item", "kind": "note"}
    saves["n"] = 0
    result = api.items_trash([*refs, gone])
    assert result["ok"] is True and result["done"] == 5 and saves["n"] == 1
    assert len(port.asked) == 1 and "6" in port.asked[0]
    assert result["results"][-1] == {"id": "missing-item", "ok": False, "code": "not_found",
                                     "error": result["results"][-1]["error"]}
    assert sorted(result["undo"]["ids"]) == sorted(ref["id"] for ref in refs)
    trashed = {row["id"] for row in api.trash_list()["rows"]}
    assert {ref["id"] for ref in refs} <= trashed


def test_trash_many_cancelled_changes_nothing(api, saves, monkeypatch):
    monkeypatch.setattr(api._secrets, "_port", _Yes(answer=False))
    refs = [_note(api) for _ in range(2)]
    saves["n"] = 0
    assert api.items_trash(refs)["error"]["code"] == "cancelled"
    assert saves["n"] == 0
    assert api.trash_list()["rows"] == []


def test_large_selection_is_not_quadratic(api, saves, monkeypatch):
    """A 2,000-item selection: each row is found through an index, not a scan of the whole vault per item, and
    a batch does not copy the whole history once per item. Generous bound: a quadratic run took minutes."""
    import time

    monkeypatch.setattr(api._secrets, "_port", _Yes())
    first = _collection(api, "First")
    session = api._controller.session
    with session.transaction():
        refs = [_note(api) for _ in range(2000)]
    timings = {}
    for name, call in (("move", lambda: api.items_collections_move(refs, first)),
                       ("favorite", lambda: api.items_favorite(refs, True)),
                       ("trash", lambda: api.items_trash(refs))):
        saves["n"] = 0
        started = time.perf_counter()
        result = call()
        timings[name] = time.perf_counter() - started
        assert result["ok"] is True and result["done"] == 2000, (name, result)
        assert saves["n"] == 1
        if name == "move":
            assert all(_stored(api, ref) == [first] for ref in refs[:5])
    print("bulk 2000:", {name: round(seconds, 2) for name, seconds in timings.items()})
    assert all(seconds < 30 for seconds in timings.values()), timings
