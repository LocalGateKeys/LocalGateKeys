"""Write the items-waiting-for-Pro vectors in ``tests/vectors/locked_items`` (contract 2026-12-01, L1, L2 and L5).

Every expectation below is written out by hand from the contract and then checked against
``localvault.locked_items``; the script stops on the first disagreement, so the file is both the contract's reading
and what the desktop code does. Kotlin (``lgk-core``) and Swift (``AppSharedTests``) read the same file.

The cases are built around the free limit (``FREE_LIMIT``, from ``licensing.FREE_ITEM_LIMIT``), never a literal, so
the file follows the constant; ports assert ``free_limit`` equals their own constant.

Usage (from the repo root, PYTHONPATH=src)::

    python scripts/make_locked_items_vectors.py [OUT_DIR]
"""

# ruff: noqa: S101

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from localvault import locked_items as li

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "tests/vectors/locked_items"
L = li.FREE_LIMIT
assert L >= 4, "the cases below need a free limit of at least 4"

KEY = "\U0001f511"  # outside the BMP: 1 code point, 2 UTF-16 units, 1 grapheme
E_ACUTE = "e\u0301"  # 2 code points, 1 grapheme


def u(first: int, last: int, prefix: str = "u") -> list[str]:
    """Ids ``u<first>`` .. ``u<last>`` (empty when last < first)."""
    return [f"{prefix}{i}" for i in range(first, last + 1)]


# ---------------------------------------------------------------------------------------------------------------------
# parse


def parse_section() -> list[dict[str, Any]]:
    x128, x129 = "x" * li.MAX_ID_LENGTH, "x" * (li.MAX_ID_LENGTH + 1)
    key128, key129 = KEY * li.MAX_ID_LENGTH, KEY * (li.MAX_ID_LENGTH + 1)
    acute64 = E_ACUTE * (li.MAX_ID_LENGTH // 2)
    one = {"schema": 1, "ids": ["a"]}
    rows: list[tuple[str, Any, list[str]]] = [
        ("normal", {"schema": 1, "ids": ["a", "b"]}, ["a", "b"]),
        ("missing", None, []),
        ("empty list", {"schema": 1, "ids": []}, []),
        ("duplicates collapse", {"schema": 1, "ids": ["a", "a"]}, ["a"]),
        ("duplicates keep the first position", {"schema": 1, "ids": ["b", "a", "b", "c", "a"]}, ["b", "a", "c"]),
        ("ids compare exactly, no case folding", {"schema": 1, "ids": ["A", "a"]}, ["A", "a"]),
        ("ids are not trimmed", {"schema": 1, "ids": [" a", "a ", "a"]}, [" a", "a ", "a"]),
        ("legacy and uuid ids are opaque", {"schema": 1, "ids": ["1", "entry-12", "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0"]},
         ["1", "entry-12", "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0"]),
        ("reserved-looking ids are kept (they are never live, so they never count)",
         {"schema": 1, "ids": ["lic:abc", "heir:plan"]}, ["lic:abc", "heir:plan"]),
        ("id of 1 char", {"schema": 1, "ids": ["z"]}, ["z"]),
        ("id of 128 chars", {"schema": 1, "ids": [x128]}, [x128]),
        ("id of 129 chars voids the list", {"schema": 1, "ids": [x129]}, []),
        ("one long id voids the whole list", {"schema": 1, "ids": ["a", x129]}, []),
        ("128 code points outside the BMP are valid (256 UTF-16 units)", {"schema": 1, "ids": [key128]}, [key128]),
        ("129 code points outside the BMP void the list", {"schema": 1, "ids": [key129]}, []),
        ("length counts code points, not graphemes (64 graphemes, 128 code points)",
         {"schema": 1, "ids": [acute64]}, [acute64]),
        ("length counts code points, not graphemes (65 graphemes, 130 code points)",
         {"schema": 1, "ids": [acute64 + E_ACUTE]}, []),
        ("future schema reads empty", {"schema": 2, "ids": ["a"]}, []),
        ("schema 0 reads empty", {"schema": 0, "ids": ["a"]}, []),
        ("schema -1 reads empty", {"schema": -1, "ids": ["a"]}, []),
        ("schema as a string reads empty", {"schema": "1", "ids": ["a"]}, []),
        ("schema true reads empty", {"schema": True, "ids": ["a"]}, []),
        ("schema 1.0 (not an integer token) reads empty", {"schema": 1.0, "ids": ["a"]}, []),
        ("schema null reads empty", {"schema": None, "ids": ["a"]}, []),
        ("schema missing", {"ids": ["a"]}, []),
        ("ids missing", {"schema": 1}, []),
        ("empty object", {}, []),
        ("extra key voids the list", {**one, "note": "x"}, []),
        ("ids not a list", {"schema": 1, "ids": "a"}, []),
        ("ids an object", {"schema": 1, "ids": {"a": True}}, []),
        ("ids null", {"schema": 1, "ids": None}, []),
        ("non-string id voids the list", {"schema": 1, "ids": ["a", 5]}, []),
        ("null id voids the list", {"schema": 1, "ids": ["a", None]}, []),
        ("boolean id voids the list", {"schema": 1, "ids": [True]}, []),
        ("nested list id voids the list", {"schema": 1, "ids": [["a"]]}, []),
        ("object id voids the list", {"schema": 1, "ids": [{"id": "a"}]}, []),
        ("empty id voids the list", {"schema": 1, "ids": [""]}, []),
        ("empty id after good ids voids the list", {"schema": 1, "ids": ["a", "b", ""]}, []),
        ("top level is a list", ["a", "b"], []),
        ("top level is a JSON text, not an object", json.dumps(one), []),
        ("top level is a number", 1, []),
        ("top level is true", True, []),
    ]
    out = []
    for name, raw, ids in rows:
        got = list(li.parse_list(raw))
        assert got == ids, (name, got, ids)
        out.append({"name": name, "raw": raw, "ids": ids})
    names = [r["name"] for r in out]
    assert len(names) == len(set(names))
    return out


def sized_ids(count: int, last_repeats_first: bool) -> list[str]:
    ids = [f"id-{i}" for i in range(count)]
    if last_repeats_first:
        ids[-1] = ids[0]
    return ids


def parse_sized_section() -> list[dict[str, Any]]:
    """Lists too big to write out: ports build ``ids`` as described in the README, wrap them and parse."""
    m = li.MAX_IDS
    rows = [
        ("40,000 distinct ids are read", m, False, m),
        ("40,001 distinct ids void the list", m + 1, False, 0),
        ("40,001 entries void the list even when only 40,000 are distinct", m + 1, True, 0),
        ("40,000 entries with one duplicate read as 39,999", m, True, m - 1),
    ]
    out = []
    for name, count, repeat, expect in rows:
        ids = sized_ids(count, repeat)
        got = li.parse_list({"schema": 1, "ids": ids})
        assert len(got) == expect, (name, len(got))
        if expect:
            assert got[0] == ids[0] and got[-1] == ids[-2 if repeat else -1]
        out.append({"name": name, "count": count, "last_repeats_first": repeat, "ids_count": expect,
                    "first": got[0] if got else None, "last": got[-1] if got else None})
    return out


def dump_section() -> list[dict[str, Any]]:
    rows: list[tuple[str, list[str], Any]] = [
        ("writes schema 1", ["a", "b"], {"schema": 1, "ids": ["a", "b"]}),
        ("writer collapses duplicates, first position kept", ["b", "a", "b"], {"schema": 1, "ids": ["b", "a"]}),
        ("empty list", [], {"schema": 1, "ids": []}),
        ("128-char id is written", ["y" * li.MAX_ID_LENGTH], {"schema": 1, "ids": ["y" * li.MAX_ID_LENGTH]}),
        ("writer refuses an empty id", ["a", ""], None),
        ("writer refuses a 129-char id", ["y" * (li.MAX_ID_LENGTH + 1)], None),
    ]
    out = []
    for name, ids, expect in rows:
        try:
            got: Any = li.dump_list(ids)
        except ValueError:
            got = None
        assert got == expect, (name, got, expect)
        if expect is not None:
            assert list(li.parse_list(expect)) == expect["ids"]
        out.append({"name": name, "ids": ids, "error": expect is None, "raw": expect})
    return out


def prune_section() -> list[dict[str, Any]]:
    rows = [
        ("live and Recently deleted ids stay", ["w1", "w2"], ["u1", "w1", "w2"], ["w1", "w2"]),
        ("ids neither live nor deleted go", ["w1", "gone", "w2"], ["w2", "w1"], ["w1", "w2"]),
        ("order of the list is kept", ["w3", "w1", "w2"], ["w1", "w2", "w3"], ["w3", "w1", "w2"]),
        ("nothing known: empty", ["w1"], [], []),
        ("empty list stays empty", [], ["u1"], []),
        ("duplicates collapse", ["w1", "w1"], ["w1"], ["w1"]),
    ]
    out = []
    for name, locked, known, expect in rows:
        got = list(li.prune(locked, known))
        assert got == expect, (name, got)
        out.append({"name": name, "locked": locked, "known": known, "expect": expect})
    return out


# ---------------------------------------------------------------------------------------------------------------------
# gate cases


def case(name: str, *, live: list[str], locked: list[str], usable: int, may_add: dict[int, bool],
         may_use: dict[str, bool], may_unlock: dict[str, bool], may_restore: dict[str, bool] | None = None,
         is_pro: bool = False, offset: int = 0) -> dict[str, Any]:
    assert li.usable_count(live, locked, offset) == usable, (name, li.usable_count(live, locked, offset))
    for n, ok in may_add.items():
        assert li.may_add(n, live, locked, is_pro, offset) is ok, (name, "add", n)
    for item, ok in may_use.items():
        assert li.may_use(item, locked, is_pro) is ok, (name, "use", item)
    for item, ok in may_unlock.items():
        assert li.may_unlock_into_free_place(item, live, locked, is_pro, offset) is ok, (name, "unlock", item)
        after = li.unlock_into_free_place(item, live, locked, is_pro, offset)
        assert (after is not None) is ok
    for item, ok in (may_restore or {}).items():
        assert item not in live, (name, "restore cases are for ids in Recently deleted")
        assert li.may_restore(item, live, locked, is_pro, offset) is ok, (name, "restore", item)
    return {"name": name, "is_pro": is_pro, "offset": offset, "live": live, "locked": locked, "usable": usable,
            "may_add": {str(n): ok for n, ok in may_add.items()}, "may_use": may_use, "may_unlock": may_unlock,
            "may_restore": may_restore or {}}


def cases_section() -> list[dict[str, Any]]:
    full = u(1, L)
    out = [
        # The contract's own examples (L5).
        case("free, full, nothing waiting", live=full, locked=[], usable=L,
             may_add={0: True, 1: False}, may_use={"u1": True}, may_unlock={}),
        case(f"free import of {L + 3}: {L} usable, 3 waiting", live=full + u(1, 3, "w"), locked=u(1, 3, "w"),
             usable=L, may_add={1: False}, may_use={"u1": True, "w1": False}, may_unlock={"w1": False}),
        case("legacy over-limit vault stays fully usable", live=u(1, L + 2), locked=[], usable=L + 2,
             may_add={0: False, 1: False}, may_use={f"u{L + 1}": True, f"u{L + 2}": True}, may_unlock={}),
        case("one usable deleted: a free place", live=u(1, L - 1) + ["w1", "w2"], locked=["w1", "w2"], usable=L - 1,
             may_add={1: True, 2: False}, may_use={"w1": False}, may_unlock={"w1": True, "u1": False}),
        case("waiting item in Recently deleted is not counted and cannot be unlocked", live=u(1, L - 1),
             locked=["w1"], usable=L - 1, may_add={1: True}, may_use={"w1": False}, may_unlock={"w1": False},
             may_restore={"w1": True}),
        case("other vaults count (Windows offset)", offset=2, live=u(1, L - 2) + ["w1"], locked=["w1"], usable=L,
             may_add={1: False}, may_use={"w1": False}, may_unlock={"w1": False}),
        case("pro uses everything", is_pro=True, live=["u1", "w1"], locked=["w1"], usable=1,
             may_add={1: True, 500: True}, may_use={"u1": True, "w1": True}, may_unlock={"w1": False}),
        # Limit boundaries.
        case("empty vault, empty list", live=[], locked=[], usable=0,
             may_add={0: True, 1: True, L: True, L + 1: False}, may_use={"anything": True}, may_unlock={}),
        case(f"boundary: {L - 1} usable", live=u(1, L - 1), locked=[], usable=L - 1,
             may_add={1: True, 2: False}, may_use={"u1": True}, may_unlock={}),
        case(f"boundary: {L - 1} usable and one waiting: it may take the last place",
             live=u(1, L - 1) + ["w1"], locked=["w1"], usable=L - 1,
             may_add={1: True, 2: False}, may_use={"w1": False, f"u{L - 1}": True}, may_unlock={"w1": True}),
        case(f"boundary: {L} usable and one waiting", live=full + ["w1"], locked=["w1"], usable=L,
             may_add={0: True, 1: False}, may_use={"w1": False}, may_unlock={"w1": False}),
        case(f"boundary: {L + 1} usable (legacy) and one waiting", live=u(1, L + 1) + ["w1"], locked=["w1"],
             usable=L + 1, may_add={1: False}, may_use={"w1": False, f"u{L + 1}": True}, may_unlock={"w1": False}),
        case("everything waiting, nothing usable", live=u(1, 3, "w"), locked=u(1, 3, "w"), usable=0,
             may_add={L: True, L + 1: False}, may_use={"w1": False, "w3": False},
             may_unlock={"w1": True, "w2": True, "w3": True}),
        case("many waiting, two free places", live=u(1, L - 2) + u(1, 20, "w"), locked=u(1, 20, "w"),
             usable=L - 2, may_add={2: True, 3: False}, may_use={"w20": False}, may_unlock={"w1": True, "w20": True}),
        # The list against what is live.
        case("listed ids that are not live are ignored for counting", live=u(1, L - 1), locked=["gone1", "gone2"],
             usable=L - 1, may_add={1: True, 2: False}, may_use={"gone1": False, "u1": True},
             may_unlock={"gone1": False}),
        case("records that are never items (licence, heir, documents) do not count even when listed",
             live=u(1, L - 1), locked=["lic:abc", "heir:plan", "doc1"], usable=L - 1, may_add={1: True},
             may_use={"u1": True}, may_unlock={"lic:abc": False, "heir:plan": False, "doc1": False}),
        case("an id not in the list is never waiting", live=full + ["w1"], locked=["w1"], usable=L,
             may_add={1: False}, may_use={"u1": True, f"u{L}": True, "not-in-vault": True}, may_unlock={}),
        case("ids compare exactly (case)", live=["A"] + u(2, L), locked=["a"], usable=L,
             may_add={1: False}, may_use={"A": True, "a": False}, may_unlock={"A": False, "a": False}),
        case("duplicate list ids count once", live=u(1, L - 2) + ["w1"], locked=["w1", "w1"], usable=L - 2,
             may_add={2: True, 3: False}, may_use={"w1": False}, may_unlock={"w1": True}),
        # Offset (Windows: live items in the user's other vaults).
        case("offset alone fills the plan", offset=L, live=[], locked=[], usable=L,
             may_add={0: True, 1: False}, may_use={}, may_unlock={}),
        case("offset over the limit: a waiting item cannot take a place", offset=L + 2, live=["w1"], locked=["w1"],
             usable=L + 2, may_add={1: False}, may_use={"w1": False}, may_unlock={"w1": False}),
        case("offset leaves one free place", offset=L - 1, live=["w1", "w2"], locked=["w1", "w2"], usable=L - 1,
             may_add={1: True, 2: False}, may_use={"w2": False}, may_unlock={"w1": True, "w2": True}),
        case("pro ignores the offset", is_pro=True, offset=50, live=full, locked=[], usable=L + 50,
             may_add={1: True, 1000: True}, may_use={"u1": True}, may_unlock={}),
        # Pro.
        case("pro with an empty list", is_pro=True, live=u(1, L + 3), locked=[], usable=L + 3,
             may_add={1: True}, may_use={f"u{L + 3}": True}, may_unlock={}),
        case("pro: waiting ids are usable and the free-place action does not exist", is_pro=True,
             live=u(1, 2) + u(1, 2, "w"), locked=u(1, 2, "w"), usable=2, may_add={1: True},
             may_use={"w1": True, "w2": True}, may_unlock={"w1": False, "w2": False}),
        # Recently deleted.
        case("restore: a waiting item always comes back, a usable one needs a free place", live=full,
             locked=["w1"], usable=L, may_add={1: False}, may_use={"w1": False}, may_unlock={"w1": False},
             may_restore={"w1": True, "t1": False}),
        case("restore: a usable item fits into a free place", live=u(1, L - 1), locked=[], usable=L - 1,
             may_add={1: True}, may_use={}, may_unlock={}, may_restore={"t1": True}),
        case("restore: legacy over-limit vault cannot bring back a usable item", live=u(1, L + 2), locked=["w1"],
             usable=L + 2, may_add={1: False}, may_use={"w1": False}, may_unlock={}, may_restore={"w1": True, "t1": False}),
        case("restore on pro", is_pro=True, live=u(1, L + 2), locked=["w1"], usable=L + 2, may_add={1: True},
             may_use={"w1": True}, may_unlock={}, may_restore={"w1": True, "t1": True}),
    ]
    names = [c["name"] for c in out]
    assert len(names) == len(set(names))
    return out


# ---------------------------------------------------------------------------------------------------------------------
# "Use this item" sequence (the contract's shape)


def unlock_sequence() -> dict[str, Any]:
    live = u(1, L - 1) + ["w1", "w2"]
    locked = ["w1", "w2"]
    steps = [("w1", True, ["w2"], L), ("w2", False, ["w2"], L), ("u1", False, ["w2"], L),
             ("not-in-vault", False, ["w2"], L)]
    out = []
    current: tuple[str, ...] = tuple(locked)
    for item, ok, locked_after, usable_after in steps:
        after = li.unlock_into_free_place(item, live, current, False, 0)
        assert (after is not None) is ok, item
        current = after if after is not None else current
        assert list(current) == locked_after and li.usable_count(live, current) == usable_after, item
        out.append({"unlock": item, "ok": ok, "locked_after": locked_after, "usable_after": usable_after})
    return {"is_pro": False, "live": live, "locked": locked, "steps": out}


# ---------------------------------------------------------------------------------------------------------------------
# arrivals


def arrivals_section() -> list[dict[str, Any]]:
    U, W = li.USABLE, li.LOCKED
    rows: list[tuple[str, bool, int, list[int], list[str]]] = [
        # The contract's own examples (L5).
        ("two free places", False, L - 2, [1, 1, 1, 1], [U, U, W, W]),
        ("greedy fit", False, L - 1, [2, 1, 1], [W, U, W]),
        ("over the limit", False, L + 2, [1], [W]),
        ("fresh vault", False, 0, [1] * (L + 1), [U] * L + [W]),
        ("replace costs nothing", False, L, [0, 1], [U, W]),
        ("pro", True, L, [1, 2], [U, U]),
        # More.
        ("empty import", False, 3, [], []),
        ("one row exactly fills the plan", False, 0, [L], [U]),
        ("one row bigger than the plan waits whole", False, 0, [L + 1], [W]),
        ("full: everything waits except cost-0 rows", False, L, [1, 0, 2, 0], [W, U, W, U]),
        ("over the limit: cost-0 rows still fit", False, L + 5, [0, 0], [U, U]),
        ("greedy does not stop at the first miss", False, L - 3, [2, 2, 1, 1], [U, W, U, W]),
        ("a card and its note wait together", False, L - 1, [2, 2], [W, W]),
        ("big row first, small rows fill the rest", False, 0, [L - 1, 2, 1], [U, W, U]),
        ("large free import", False, 0, [1] * (L + 20), [U] * L + [W] * 20),
        ("phone restore into a vault with one free place", False, L - 1, [1, 1, 1], [U, W, W]),
        ("pro over the limit", True, L + 10, [5, 1, 0], [U, U, U]),
        ("pro, empty import", True, 0, [], []),
        ("usable far over the limit gives no place", False, 10 * L, [1, 0, 1], [W, U, W]),
    ]
    out = []
    for name, pro, usable, costs, expect in rows:
        got = li.place_arrivals(costs, usable, pro)
        assert got == expect, (name, got)
        out.append({"name": name, "is_pro": pro, "usable": usable, "costs": costs, "expect": expect})
    names = [r["name"] for r in out]
    assert len(names) == len(set(names))
    return out


# ---------------------------------------------------------------------------------------------------------------------
# lifecycle sequences


class Vault:
    """A minimal vault model driven only by the module's rules (the same model the README describes for ports)."""

    def __init__(self, start: dict[str, Any]) -> None:
        self.is_pro: bool = start["is_pro"]
        self.offset: int = start["offset"]
        self.live: list[str] = list(start["live"])
        self.trash: list[str] = list(start["trash"])
        self.locked: tuple[str, ...] = tuple(start["locked"])

    def usable(self) -> int:
        return li.usable_count(self.live, self.locked, self.offset)

    def apply(self, step: dict[str, Any]) -> dict[str, Any]:
        op = step["op"]
        result: dict[str, Any] = {}
        if op == "import":
            rows = step["rows"]
            placements = li.place_arrivals([len(r["new"]) for r in rows], self.usable(), self.is_pro)
            waiting = [i for r, p in zip(rows, placements, strict=True) if p == li.LOCKED for i in r["new"]]
            self.locked = li.add_arrivals(self.locked, waiting)  # the list first (write order), then the records
            self.live += [i for r in rows for i in r["new"]]
            result["placements"] = placements
        elif op == "add":
            ok = li.may_add(1, self.live, self.locked, self.is_pro, self.offset)
            if ok:
                self.live.append(step["id"])
            result["ok"] = ok
        elif op == "delete":
            self.live.remove(step["id"])
            self.trash.append(step["id"])
        elif op == "restore":
            ok = li.may_restore(step["id"], self.live, self.locked, self.is_pro, self.offset)
            if ok:
                self.trash.remove(step["id"])
                self.live.append(step["id"])
            result["ok"] = ok
        elif op == "purge":
            self.trash.remove(step["id"])
            self.locked = li.prune(self.locked, [*self.live, *self.trash])
        elif op == "unlock":
            after = li.unlock_into_free_place(step["id"], self.live, self.locked, self.is_pro, self.offset)
            if after is not None:
                self.locked = after
            result["ok"] = after is not None
        elif op == "undo_import":
            gone = set(step["ids"])
            self.live = [i for i in self.live if i not in gone]
            self.trash = [i for i in self.trash if i not in gone]
            self.locked = li.remove_ids(self.locked, gone)
        elif op == "pro_seen":
            self.is_pro = True
            self.locked = li.clear_on_pro(self.locked, True)
        elif op == "pro_lost":
            self.is_pro = False
            self.locked = li.clear_on_pro(self.locked, False)
        else:
            raise AssertionError(op)
        result["locked_after"] = list(self.locked)
        result["usable_after"] = self.usable()
        if "may_use" in step:
            result["may_use"] = {i: li.may_use(i, self.locked, self.is_pro) for i in step["may_use"]}
        return result


def row(*new: str, target: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"new": list(new)}
    if target is not None:
        out["target"] = target
    return out


def sequences_section() -> list[dict[str, Any]]:
    U, W = li.USABLE, li.LOCKED
    seqs: list[tuple[str, dict[str, Any], list[tuple[dict[str, Any], dict[str, Any]]]]] = [
        ("free import, Pro clears the list once, losing Pro locks nothing again",
         {"is_pro": False, "offset": 0, "live": u(1, L - 2), "trash": [], "locked": []},
         [({"op": "import", "rows": [row("a1"), row("a2"), row("a3"), row("a4")], "may_use": ["a1", "a3"]},
           {"placements": [U, U, W, W], "locked_after": ["a3", "a4"], "usable_after": L,
            "may_use": {"a1": True, "a3": False}}),
          ({"op": "pro_seen", "may_use": ["a3", "a4"]},
           {"locked_after": [], "usable_after": L + 2, "may_use": {"a3": True, "a4": True}}),
          ({"op": "pro_lost", "may_use": ["a3", "a4"]},
           {"locked_after": [], "usable_after": L + 2, "may_use": {"a3": True, "a4": True}}),
          ({"op": "add", "id": "x1"}, {"ok": False, "locked_after": [], "usable_after": L + 2}),
          ({"op": "import", "rows": [row("b1")], "may_use": ["a3", "b1"]},
           {"placements": [W], "locked_after": ["b1"], "usable_after": L + 2, "may_use": {"a3": True, "b1": False}}),
          ({"op": "pro_seen", "may_use": ["b1"]}, {"locked_after": [], "usable_after": L + 3, "may_use": {"b1": True}}),
          ]),
        ("delete, restore and purge a waiting item",
         {"is_pro": False, "offset": 0, "live": u(1, L - 1) + ["w1"], "trash": [], "locked": ["w1"]},
         [({"op": "delete", "id": "w1"}, {"locked_after": ["w1"], "usable_after": L - 1}),
          ({"op": "unlock", "id": "w1"}, {"ok": False, "locked_after": ["w1"], "usable_after": L - 1}),
          ({"op": "add", "id": "n1"}, {"ok": True, "locked_after": ["w1"], "usable_after": L}),
          ({"op": "restore", "id": "w1", "may_use": ["w1"]},
           {"ok": True, "locked_after": ["w1"], "usable_after": L, "may_use": {"w1": False}}),
          ({"op": "delete", "id": "w1"}, {"locked_after": ["w1"], "usable_after": L}),
          ({"op": "purge", "id": "w1"}, {"locked_after": [], "usable_after": L}),
          ]),
        ("a free place made by deleting a usable item",
         {"is_pro": False, "offset": 0, "live": u(1, L) + ["w1", "w2"], "trash": [], "locked": ["w1", "w2"]},
         [({"op": "unlock", "id": "w1"}, {"ok": False, "locked_after": ["w1", "w2"], "usable_after": L}),
          ({"op": "delete", "id": "u1"}, {"locked_after": ["w1", "w2"], "usable_after": L - 1}),
          ({"op": "unlock", "id": "w1", "may_use": ["w1", "w2"]},
           {"ok": True, "locked_after": ["w2"], "usable_after": L, "may_use": {"w1": True, "w2": False}}),
          ({"op": "restore", "id": "u1"}, {"ok": False, "locked_after": ["w2"], "usable_after": L}),
          ({"op": "unlock", "id": "w2"}, {"ok": False, "locked_after": ["w2"], "usable_after": L}),
          ({"op": "purge", "id": "u1"}, {"locked_after": ["w2"], "usable_after": L}),
          ]),
        ("import undo removes waiting arrivals and their ids",
         {"is_pro": False, "offset": 0, "live": u(1, L - 1), "trash": [], "locked": []},
         [({"op": "import", "rows": [row("a1"), row("a2"), row("a3")]},
           {"placements": [U, W, W], "locked_after": ["a2", "a3"], "usable_after": L}),
          ({"op": "undo_import", "ids": ["a1", "a2", "a3"]}, {"locked_after": [], "usable_after": L - 1}),
          ]),
        ("an update row keeps its target's state; new rows still wait",
         {"is_pro": False, "offset": 0, "live": u(1, L) + ["w1"], "trash": [], "locked": ["w1"]},
         [({"op": "import", "rows": [row(target="w1"), row(target="u1"), row("n1")], "may_use": ["w1", "u1", "n1"]},
           {"placements": [U, U, W], "locked_after": ["w1", "n1"], "usable_after": L,
            "may_use": {"w1": False, "u1": True, "n1": False}}),
          ]),
        ("Pro seen while a waiting item is in Recently deleted",
         {"is_pro": False, "offset": 0, "live": u(1, L - 1), "trash": ["w1"], "locked": ["w1"]},
         [({"op": "pro_seen"}, {"locked_after": [], "usable_after": L - 1}),
          ({"op": "pro_lost"}, {"locked_after": [], "usable_after": L - 1}),
          ({"op": "restore", "id": "w1", "may_use": ["w1"]},
           {"ok": True, "locked_after": [], "usable_after": L, "may_use": {"w1": True}}),
          ({"op": "import", "rows": [row("a1")]}, {"placements": [W], "locked_after": ["a1"], "usable_after": L}),
          ]),
        ("Windows offset: other vaults use places",
         {"is_pro": False, "offset": 3, "live": u(1, L - 4), "trash": [], "locked": []},
         [({"op": "import", "rows": [row("a1"), row("c1", "c1note"), row("a2")]},
           {"placements": [U, W, W], "locked_after": ["c1", "c1note", "a2"], "usable_after": L}),
          ({"op": "unlock", "id": "a2"}, {"ok": False, "locked_after": ["c1", "c1note", "a2"], "usable_after": L}),
          ({"op": "delete", "id": "u1"}, {"locked_after": ["c1", "c1note", "a2"], "usable_after": L - 1}),
          ({"op": "unlock", "id": "a2"}, {"ok": True, "locked_after": ["c1", "c1note"], "usable_after": L}),
          ]),
        ("legacy over-limit vault: an import adds only waiting items, nothing already there locks",
         {"is_pro": False, "offset": 0, "live": u(1, L + 2), "trash": [], "locked": []},
         [({"op": "import", "rows": [row("a1"), row(target="u1")], "may_use": u(1, L + 2) + ["a1"]},
           {"placements": [W, U], "locked_after": ["a1"], "usable_after": L + 2,
            "may_use": {**{i: True for i in u(1, L + 2)}, "a1": False}}),
          ({"op": "delete", "id": "u1"}, {"locked_after": ["a1"], "usable_after": L + 1}),
          ({"op": "unlock", "id": "a1"}, {"ok": False, "locked_after": ["a1"], "usable_after": L + 1}),
          ({"op": "delete", "id": "u2"}, {"locked_after": ["a1"], "usable_after": L}),
          ({"op": "delete", "id": "u3"}, {"locked_after": ["a1"], "usable_after": L - 1}),
          ({"op": "unlock", "id": "a1"}, {"ok": True, "locked_after": [], "usable_after": L}),
          ]),
        ("Pro import: nothing waits",
         {"is_pro": True, "offset": 0, "live": u(1, L), "trash": [], "locked": []},
         [({"op": "import", "rows": [row("a1"), row("a2")]},
           {"placements": [U, U], "locked_after": [], "usable_after": L + 2}),
          ({"op": "pro_lost", "may_use": ["a1"]},
           {"locked_after": [], "usable_after": L + 2, "may_use": {"a1": True}}),
          ]),
    ]
    out = []
    for name, start, steps in seqs:
        vault = Vault(start)
        written = []
        for step, expect in steps:
            got = vault.apply(step)
            assert got == expect, (name, step, got, expect)
            written.append({**step, "expect": expect})
        out.append({"name": name, "start": start, "steps": written})
    return out


# ---------------------------------------------------------------------------------------------------------------------


COMMENT = [
    "Items waiting for Pro (docs/superpowers/specs/2026-12-01-free-import-locked-items.md L1, L2, L5), written by "
    "scripts/make_locked_items_vectors.py from localvault/locked_items.py. See README.md in this folder for the shape.",
    "free_limit must equal the platform's free item constant. Ids are opaque strings compared exactly.",
]


def build() -> dict[str, Any]:
    doc = {
        "comment": COMMENT,
        "free_limit": L,
        "schema": li.SCHEMA,
        "max_id_length": li.MAX_ID_LENGTH,
        "max_ids": li.MAX_IDS,
        "parse": parse_section(),
        "parse_sized": parse_sized_section(),
        "dump": dump_section(),
        "prune": prune_section(),
        "cases": cases_section(),
        "unlock_sequence": unlock_sequence(),
        "arrivals": arrivals_section(),
        "sequences": sequences_section(),
    }
    return doc


def case_count(doc: dict[str, Any]) -> int:
    return (len(doc["parse"]) + len(doc["parse_sized"]) + len(doc["dump"]) + len(doc["prune"]) + len(doc["cases"])
            + len(doc["unlock_sequence"]["steps"]) + len(doc["arrivals"])
            + sum(len(s["steps"]) for s in doc["sequences"]))


def write(out: Path, name: str, doc: dict[str, Any]) -> Path:
    data = (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")
    (out / name).write_bytes(data)
    return out / name


def generate(out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    return [write(out, "gate.json", build())]


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else OUT
    for path in generate(out):
        print(path)


if __name__ == "__main__":
    main()
