"""Write ``tests/vectors/sync/origins/merge_cases.json``: the content-origin merge vectors (rules B.V-B.8).

Every expected output is computed by the reference engine (``localvault.sync.engine.merge_with_origins``);
nothing is typed by hand except the ``want`` checks below, which pin the origin rules case by case: the
generator stops when the engine disagrees with one, so a drift of the engine cannot be written out
silently.  Kotlin and Swift run the same file against their engine ports.

Usage (from the repo root, PYTHONPATH=src)::

    python scripts/make_sync_origin_vectors.py [OUT_FILE]
"""

# ruff: noqa: S101, S106  (self-checks use assert; the passwords are published test values)

from __future__ import annotations

import itertools
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from localvault.sync import origins as co
from localvault.sync.engine import (
    ItemState,
    OriginMergeOutcome,
    _content_digest,
    conflict_copy_id,
    merge_with_origins,
)

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "tests/vectors/sync/origins/merge_cases.json"

I1 = "item-1"
# Field-merge cases need the namespaced wrapper and uuid device ids (as tests/vectors/sync/field_merge.json).
DA = "a1111111-0000-4000-8000-00000000000a"
DB = "b2222222-0000-4000-8000-00000000000b"
EID = "11111111-aaaa-4000-8000-000000000001"


# ------------------------------------------------------------------------------------------- state helpers
def live(vv: dict[str, int], v: int, updated_at: int = 0, item_id: str = I1) -> ItemState:
    return ItemState(item_id, vv, False, None, {"updated_at": updated_at, "v": v})


def tomb(vv: dict[str, int], at: int | None = None, item_id: str = I1) -> ItemState:
    return ItemState(item_id, vv, True, at, None)


def entry(updated_at: int = 100, **fields: Any) -> dict[str, Any]:
    record: dict[str, Any] = {"id": EID, "kind": "web", "created_at": 10, "updated_at": updated_at,
                              "label": "Bank", "username": "sam", "password": "p0", "notes": "",
                              "tags": ["home"], "favorite": False, "password_history": [],
                              "policy": {"fill": "click", "save_prompts": True},
                              "scope": {"origin": "https://bank.example"}}
    record.update(fields)
    return {"ns": "entry", "schema": 1, "updated_at": updated_at, "record": record}


def state_json(s: ItemState) -> dict[str, Any]:
    return {"id": s.item_id, "vv": s.vv, "deleted": s.deleted, "deleted_at": s.deleted_at, "item": s.item}


def state_from_json(raw: Mapping[str, Any]) -> ItemState:
    return ItemState(raw["id"], raw["vv"], raw["deleted"], raw["deleted_at"], raw["item"])


# ------------------------------------------------------------------------------------------- running a case
def run_case(case: Mapping[str, Any]) -> OriginMergeOutcome:
    """What a consumer does with one case: build the states and call the merge."""
    local = {s["id"]: state_from_json(s) for s in case["local"]}
    remote = [state_from_json(s) for s in case["remote"]]
    bases = None
    if case["bases"] is not None:
        bases = {k: [(b["vv"], b["item"]) for b in v] for k, v in case["bases"].items()}
    return merge_with_origins(local, remote, local_origins=case["local_origins"],
                              remote_origins=case["remote_origins"], bases=bases,
                              device_id=case["device_id"])


def outcome_json(out: OriginMergeOutcome) -> dict[str, Any]:
    o = out.outcome
    return {"upserts": [state_json(s) for s in o.upserts], "deletes": [state_json(s) for s in o.deletes],
            "copies": [state_json(s) for s in o.copies], "conflicts": [r.item_id for _l, r in o.conflicts],
            "merged": [r.item_id for _l, r in o.merged], "superseded": [r.item_id for _l, r in out.superseded],
            "origin_only": list(out.origin_only), "content_origins": out.content_origins}


def apply(states: Mapping[str, ItemState], origins: Mapping[str, dict[str, int]],
          out: OriginMergeOutcome) -> tuple[dict[str, ItemState], dict[str, dict[str, int]]]:
    """A device's (states, stored origins) after an outcome: the apply rule the schema documents."""
    st, og = dict(states), dict(origins)
    for s in (*out.outcome.upserts, *out.outcome.deletes, *out.outcome.copies):
        # The vector schema represents persisted/wire states without private
        # in-memory merge evidence.
        st[s.item_id] = ItemState(s.item_id, s.vv, s.deleted, s.deleted_at, s.item)
        og.pop(s.item_id, None)
    for item_id in out.origin_only:
        og.pop(item_id, None)
    og.update(out.content_origins)
    return st, og


# ------------------------------------------------------------------------------------------- the cases
def _case(name: str, rule: str, note: str, local: list[ItemState], remote: list[ItemState], *,
          lo: Mapping[str, object] | None = None, ro: Mapping[str, object] | None = None,
          bases: dict[str, list[tuple[dict[str, int], Any]]] | None = None, device_id: str | None = None,
          want: Mapping[str, Any]) -> dict[str, Any]:
    case: dict[str, Any] = {
        "name": name, "rule": rule, "note": note,
        "local": [state_json(s) for s in local], "remote": [state_json(s) for s in remote],
        "local_origins": dict(lo or {}), "remote_origins": dict(ro or {}),
        "bases": None if bases is None else {k: [{"vv": vv, "item": it} for vv, it in v]
                                             for k, v in bases.items()},
        "device_id": device_id,
    }
    expected = outcome_json(run_case(case))
    for key, value in want.items():
        assert expected[key] == value, f"{name}: {key} is {expected[key]!r}, the rule says {value!r}"
    case["expected"] = expected
    return case


def _invalid_origin_cases() -> list[dict[str, Any]]:
    vv = {"A": 2, "B": 1}
    raw: list[tuple[str, object]] = [
        ("above-vv", {"A": 3}), ("key-not-in-vv", {"C": 1}), ("empty", {}), ("all-zero", {"A": 0}),
        ("negative", {"A": -1}), ("bool", {"A": True}), ("float", {"A": 1.5}),
        ("counter-2pow53", {"A": 2**53}), ("bad-key", {"not valid": 1}), ("string", "A:1"),
        ("list", [["A", 1]]), ("null", None), ("number", 7),
    ]
    remote = [live(vv, 0, item_id=f"bad-{n}") for n, _o in raw]
    ro = {f"bad-{n}": o for n, o in raw}
    ok = [("strict", {"A": 1}), ("top", {"A": 2, "B": 1}), ("zero-dropped", {"A": 1, "C": 0})]
    remote += [live(vv, 0, item_id=f"ok-{n}") for n, _o in ok]
    ro.update({f"ok-{n}": o for n, o in ok})
    return [
        _case("bv-invalid-origins-are-bottom", "B.V",
              "A remote origin that is not a version vector, is empty after dropping zeros, or is not <= the "
              "state's vector is bottom (no entry, no error). An origin equal to the vector is kept (top); zero "
              "entries are dropped.", [], remote, ro=ro,
              want={"content_origins": {"ok-strict": {"A": 1}, "ok-top": {"A": 2, "B": 1},
                                        "ok-zero-dropped": {"A": 1}}}),
        _case("bv-invalid-local-origin-is-bottom", "B.V",
              "Invalid local origin (above the local vector): bottom, so the remote origin is taken as is.",
              [live(vv, 0)], [live(vv, 0)], lo={I1: {"A": 3}}, ro={I1: {"B": 1}},
              want={"origin_only": [I1], "content_origins": {I1: {"B": 1}}}),
    ]


def _plain_cases() -> list[dict[str, Any]]:
    return [
        _case("b1-new-id-takes-remote-origin", "B.1", "No local state: the remote state with its origin.",
              [], [live({"A": 2, "B": 1}, 1), tomb({"A": 1, "C": 1}, 9, item_id="item-2")],
              ro={I1: {"A": 2}, "item-2": {"C": 1}},
              want={"content_origins": {I1: {"A": 2}, "item-2": {"C": 1}}}),
        _case("b2-local-dominates-nothing", "B.2",
              "Local dominates: nothing is emitted and the local origin stays (no origin-only change).",
              [live({"A": 3}, 1)], [live({"A": 2}, 0)], lo={I1: {"A": 2}}, ro={I1: {"A": 1}},
              want={"upserts": [], "origin_only": [], "content_origins": {}}),
        _case("b3-remote-dominates-takes-remote-origin", "B.3",
              "Remote dominates: the remote state with the remote origin.",
              [live({"A": 1}, 0)], [live({"A": 2, "B": 1}, 1)], lo={I1: {"A": 1}}, ro={I1: {"B": 1}},
              want={"content_origins": {I1: {"B": 1}}}),
        _case("b3-remote-dominates-bottom-drops-local", "B.3",
              "Remote dominates with origin bottom: no entry, so the stored local origin is dropped.",
              [live({"A": 1}, 0)], [tomb({"A": 2}, 4)], lo={I1: {"A": 1}},
              want={"deletes": [state_json(tomb({"A": 2}, 4))], "content_origins": {}}),
        _case("b4a-equal-identical-bottom-takes-remote", "B.4a",
              "Equal vectors, identical content, local bottom: origin-only change to the remote origin.",
              [live({"A": 1, "B": 1}, 0)], [live({"A": 1, "B": 1}, 0)], ro={I1: {"A": 1}},
              want={"upserts": [], "origin_only": [I1], "content_origins": {I1: {"A": 1}}}),
        _case("b4a-equal-identical-join", "B.4a", "Both explicit: the join.",
              [live({"A": 1, "B": 1}, 0)], [live({"A": 1, "B": 1}, 0)], lo={I1: {"A": 1}}, ro={I1: {"B": 1}},
              want={"origin_only": [I1], "content_origins": {I1: {"A": 1, "B": 1}}}),
        _case("b4a-equal-identical-no-change", "B.4a",
              "The join equals the local origin: nothing (an origin never moves down).",
              [live({"A": 1, "B": 1}, 0)], [live({"A": 1, "B": 1}, 0)], lo={I1: {"A": 1, "B": 1}},
              ro={I1: {"A": 1}}, want={"origin_only": [], "content_origins": {}}),
        _case("b4a-equal-identical-both-bottom", "B.4a", "Both bottom: nothing (today's merge).",
              [live({"A": 1}, 0)], [live({"A": 1}, 0)], want={"origin_only": [], "content_origins": {}}),
        _case("b4a-oscillation-reaches-top", "B.4a",
              "Run-2 oscillation, step 1: the join reaches the vector and is kept as top (not bottom).",
              [live({"D": 1, "dev-5": 2}, 0)], [live({"D": 1, "dev-5": 2}, 0)], lo={I1: {"dev-5": 2}},
              ro={I1: {"D": 1}}, want={"origin_only": [I1], "content_origins": {I1: {"D": 1, "dev-5": 2}}}),
        _case("b4a-oscillation-top-absorbs", "B.4a",
              "Run-2 oscillation, step 2: top absorbs a lower remote origin, nothing changes.",
              [live({"D": 1, "dev-5": 2}, 0)], [live({"D": 1, "dev-5": 2}, 0)],
              lo={I1: {"D": 1, "dev-5": 2}}, ro={I1: {"dev-5": 2}}, want={"origin_only": [], "content_origins": {}}),
        _case("b4a-tombstones-later-deleted-at", "B.4a",
              "Equal tombstones, the remote deleted_at is later: delete at the vector with max deleted_at and "
              "the combined origin.", [tomb({"A": 2}, 5)], [tomb({"A": 2}, 7)], lo={I1: {"A": 1}},
              want={"deletes": [state_json(tomb({"A": 2}, 7))], "content_origins": {I1: {"A": 1}}}),
        _case("b4a-tombstones-origin-only", "B.4a",
              "Equal tombstones, same deleted_at, different origins: origin-only change.",
              [tomb({"A": 2, "B": 1}, 5)], [tomb({"A": 2, "B": 1}, 5)], lo={I1: {"A": 1}}, ro={I1: {"B": 1}},
              want={"deletes": [], "origin_only": [I1], "content_origins": {I1: {"A": 1, "B": 1}}}),
        _case("b5a-concurrent-identical-explicit", "B.5a",
              "Concurrent, identical content: state at the merged vector, origin = join of the effective origins.",
              [live({"A": 2, "B": 1}, 0)], [live({"A": 1, "C": 1}, 0)], lo={I1: {"A": 1}}, ro={I1: {"A": 1}},
              want={"upserts": [state_json(live({"A": 2, "B": 1, "C": 1}, 0))],
                    "content_origins": {I1: {"A": 1}}}),
        _case("b5a-concurrent-identical-bottom", "B.5a",
              "Both bottom: the join of the vectors equals the merged vector, so the origin is bottom.",
              [live({"A": 2}, 0)], [live({"B": 1}, 0)], want={"content_origins": {}}),
        _case("b5a-concurrent-tombstones", "B.5a",
              "Concurrent tombstones: one tombstone at the merged vector, max deleted_at, joined origin.",
              [tomb({"A": 2, "B": 1}, 3)], [tomb({"A": 1, "C": 1}, 8)], lo={I1: {"A": 1}},
              want={"deletes": [state_json(tomb({"A": 2, "B": 1, "C": 1}, 8))],
                    "content_origins": {I1: {"A": 1, "C": 1}}}),
        _case("b5b-local-live-saw-remote-delete-content", "B.5b",
              "The remote tombstone's origin is covered by the local vector: local wins at the merged vector "
              "with origin eff(local); no conflict, no copy.",
              [live({"A": 2}, 0)], [tomb({"A": 1, "C": 1}, 6)], ro={I1: {"A": 1}},
              want={"upserts": [state_json(live({"A": 2, "C": 1}, 0))], "conflicts": [], "copies": [],
                    "superseded": [I1], "content_origins": {I1: {"A": 2}}}),
        _case("b5b-remote-delete-saw-local-content", "B.5b",
              "Example 1 as one merge: the local live content was written at {A:2}, the remote delete was made "
              "after seeing it: the tombstone wins (today: the live side wins with a conflict).",
              [live({"A": 2, "C": 1}, 0)], [tomb({"A": 2, "B": 1}, 6)], lo={I1: {"A": 2}},
              want={"deletes": [state_json(tomb({"A": 2, "B": 1, "C": 1}, 6))], "upserts": [], "conflicts": [],
                    "superseded": [I1], "content_origins": {I1: {"A": 2, "B": 1}}}),
        _case("b5b-remote-edit-saw-local-content", "B.5b",
              "Two live versions: the remote edit saw the local content, so it replaces it with no copy.",
              [live({"A": 2, "C": 1}, 0, 9)], [live({"A": 2, "B": 1}, 1, 1)], lo={I1: {"A": 2}},
              want={"upserts": [state_json(live({"A": 2, "B": 1, "C": 1}, 1, 1))], "copies": [],
                    "conflicts": [], "superseded": [I1], "content_origins": {I1: {"A": 2, "B": 1}}}),
        _case("b5b-both-see-is-a-clash", "B.5b",
              "Each side covers the other's origin: neither wins alone, today's clash rule (rank + copy).",
              [live({"A": 2, "B": 1}, 0, 1)], [live({"A": 1, "B": 2}, 1, 2)], lo={I1: {"A": 1}},
              ro={I1: {"B": 1}},
              want={"superseded": [], "conflicts": [I1],
                    "upserts": [state_json(live({"A": 2, "B": 2}, 1, 2))],
                    "content_origins": {I1: {"B": 1}}}),
        _case("b6-neither-sees-live-remote-wins", "B.6",
              "Concurrent, neither sees: today's rule (live beats tombstone, conflict); origin eff(live).",
              [tomb({"A": 2}, 4)], [live({"B": 1}, 1)], lo={I1: {"A": 1}},
              want={"upserts": [state_json(live({"A": 2, "B": 1}, 1))], "conflicts": [I1],
                    "superseded": [], "content_origins": {I1: {"B": 1}}}),
        _case("b6-neither-sees-live-local-wins", "B.6",
              "Concurrent, the local live side wins over a remote tombstone: upsert at merged, origin "
              "eff(local) = its own origin.",
              [live({"A": 2}, 0)], [tomb({"B": 1}, 4)], lo={I1: {"A": 1}},
              want={"upserts": [state_json(live({"A": 2, "B": 1}, 0))], "conflicts": [I1],
                    "content_origins": {I1: {"A": 1}}}),
        _case("b6-equal-vectors-remote-live-keeps-top", "B.6",
              "Equal vectors, remote live beats a local tombstone: the winner already sits at the merged "
              "vector, so its origin is kept unchanged, top included (run-3 rule).",
              [tomb({"A": 1, "B": 1}, 2)], [live({"A": 1, "B": 1}, 0)], ro={I1: {"A": 1, "B": 1}},
              want={"conflicts": [I1], "content_origins": {I1: {"A": 1, "B": 1}}}),
        _case("b6-equal-vectors-top-winner-remote", "B.6",
              "Run-3 case: equal vectors, differing live content, the remote ranks higher and has origin top: "
              "upsert at the same vector with origin top kept, copy of the local loser with origin bottom.",
              [live({"A": 1}, 0, 1)], [live({"A": 1}, 1, 2)], ro={I1: {"A": 1}},
              want={"conflicts": [I1], "content_origins": {I1: {"A": 1}}}),
        _case("b6-equal-vectors-top-winner-local", "B.6",
              "The mirror of the previous case: the local winner has origin top; nothing is upserted and its "
              "origin stays top; the remote loser becomes a copy with origin bottom.",
              [live({"A": 1}, 1, 2)], [live({"A": 1}, 0, 1)], lo={I1: {"A": 1}},
              want={"upserts": [], "conflicts": [I1], "origin_only": [], "content_origins": {}}),
        _case("b6-live-live-concurrent", "B.6",
              "Concurrent live/live, neither sees: rank winner at merged with origin eff(winner), loser copy "
              "with origin bottom.",
              [live({"A": 2}, 0, 1)], [live({"B": 1}, 1, 2)], lo={I1: {"A": 1}},
              want={"upserts": [state_json(live({"A": 2, "B": 1}, 1, 2))], "conflicts": [I1],
                    "content_origins": {I1: {"B": 1}}}),
        _case("b6-copy-already-held", "B.6",
              "The loser's copy is already held locally: no copy; the winner's origin rule is unchanged.",
              [live({"A": 2}, 0, 1), _copy_of(live({"A": 2}, 0, 1))], [live({"B": 1}, 1, 2)],
              ro={I1: {"B": 1}},
              want={"copies": [], "conflicts": [I1], "content_origins": {I1: {"B": 1}}}),
        _case("multi-id-batch", "B.1-B.6",
              "Several ids in one batch, processed in id order; origins are per id.",
              [live({"A": 1}, 0, item_id="a-1"), live({"A": 2}, 0, item_id="b-1"),
               live({"A": 1, "B": 1}, 0, item_id="c-1")],
              [live({"A": 2}, 1, item_id="a-1"), tomb({"A": 1, "C": 1}, 3, item_id="b-1"),
               live({"A": 1, "B": 1}, 0, item_id="c-1"), live({"C": 1}, 0, item_id="d-1")],
              lo={"c-1": {"A": 1}}, ro={"a-1": {"A": 2}, "b-1": {"A": 1}, "c-1": {"B": 1}, "d-1": {"C": 1}},
              want={"superseded": ["b-1"], "origin_only": ["c-1"],
                    "content_origins": {"a-1": {"A": 2}, "b-1": {"A": 2}, "c-1": {"A": 1, "B": 1},
                                        "d-1": {"C": 1}}}),
    ]


def _copy_of(loser: ItemState) -> ItemState:
    assert loser.item is not None
    body = {k: v for k, v in loser.item.items() if k != "id"}
    cid = conflict_copy_id(loser.item_id, _content_digest(loser.item))
    return ItemState(cid, dict(loser.vv), False, None, {**body, "id": cid})


def _field_merge_cases() -> list[dict[str, Any]]:
    base = entry()
    bvv, lvv, rvv = {DA: 3, DB: 2}, {DA: 4, DB: 2}, {DA: 3, DB: 3}
    merged = {DA: 4, DB: 3}
    bases = {EID: [(bvv, base)]}

    def fm(name: str, note: str, l_item: dict[str, Any], r_item: dict[str, Any], want: dict[str, Any], *,
           l_vv: dict[str, int] = lvv, r_vv: dict[str, int] = rvv,
           lo: dict[str, object] | None = None, ro: dict[str, object] | None = None) -> dict[str, Any]:
        loc = ItemState(EID, l_vv, False, None, l_item)
        rem = ItemState(EID, r_vv, False, None, r_item)
        return _case(name, "B.6 field merge", note, [loc], [rem], lo=lo, ro=ro, bases=bases, device_id=DA,
                     want=want)

    return [
        fm("fm-new-content-is-bottom",
           "Password changed here, notes there: the field merge makes new content (vector bumped for the "
           "merging device), so the origin is bottom even though both sides had origins.",
           entry(200, password="p1"), entry(300, notes="n"),
           {"merged": [EID], "copies": [], "content_origins": {}}, lo={EID: {DA: 4}}, ro={EID: {DB: 3}}),
        fm("fm-result-is-winner-content",
           "The remote equals the base, the local edit ranks higher: the result is exactly the local content "
           "at the merged vector (no bump): origin kept(local) = eff(local).",
           entry(200, password="p1"), base,
           {"upserts": [state_json(ItemState(EID, merged, False, None, entry(200, password="p1")))],
            "content_origins": {EID: lvv}}),
        fm("fm-result-is-loser-content",
           "Same updated_at, the remote ranks higher by content hash but equals the base: the result is "
           "exactly the local (loser) content, stored at the bumped vector: origin kept(local).",
           entry(100, notes="n0"), base,
           {"upserts": [state_json(ItemState(EID, {DA: 5, DB: 3}, False, None, entry(100, notes="n0")))],
            "content_origins": {EID: {DA: 4}}}, lo={EID: {DA: 4}}),
        fm("fm-unit-clash-copy-bottom",
           "Both changed the password: a unit clash keeps the winner's value and makes a copy of the loser; "
           "the copy's origin is bottom.",
           entry(200, password="p-local"), entry(300, password="p-remote"),
           {"conflicts": [EID], "content_origins": {EID: rvv}}),
        fm("fm-metadata-merge-winner-content",
           "Equal vectors, the versions differ only in timestamps and the winner already has the earlier "
           "created_at: the result is the winner's content at the same vector, origin kept (top here).",
           entry(100), entry(150), {"content_origins": {EID: rvv}}, l_vv=rvv, r_vv=rvv, ro={EID: rvv}),
        fm("fm-metadata-merge-new-content",
           "Equal vectors, timestamps only, the winner has the later created_at: the result takes the "
           "earlier created_at, which is new content, so the origin is bottom.",
           entry(100, created_at=5), entry(150, created_at=20),
           {"content_origins": {}}, l_vv=rvv, r_vv=rvv, lo={EID: rvv}, ro={EID: rvv}),
    ]


def _folds() -> list[dict[str, Any]]:
    """Three devices' snapshots merged one view at a time, in every order (runner order: device by device)."""
    ex1 = [live({"A": 2}, 0), tomb({"A": 2, "B": 1}), tomb({"A": 1, "C": 1})]
    ex2 = [live({"A": 1, "dev-4": 1}, 0, 1), tomb({"A": 1, "B": 2}), live({"A": 1, "B": 1}, 1, 2)]
    out: list[dict[str, Any]] = []
    for name, note, sts, distinct in (
            ("example-1", "A edits; C deletes the older version; B deletes after seeing A's edit. Bare states "
             "(origins bottom): with the origin rules every order ends with the same state.", ex1, 1),
            ("example-2", "The documented residual: dev-4 edits, B edits later, then deletes its edit. A delete "
             "that saw only the winner of a live/live clash: two different results remain.", ex2, 2)):
        snaps = [{"states": [state_json(s)], "origins": {}} for s in sts]
        orders: list[dict[str, Any]] = []
        for order in itertools.permutations(range(3)):
            st, og = fold([snaps[i] for i in order])
            orders.append({"order": list(order), "states": [state_json(st[k]) for k in sorted(st)],
                           "origins": og})
        nodel = {json.dumps([_nodel(s) for s in o["states"]], sort_keys=True) for o in orders}
        assert len(nodel) == distinct, f"{name}: {len(nodel)} distinct results"
        out.append({"name": name, "note": note, "snapshots": snaps, "results": orders})
    return out


def _nodel(s: Mapping[str, Any]) -> list[Any]:
    return [s["id"], s["vv"], s["deleted"], s["item"]]


def fold(snaps: list[Mapping[str, Any]]) -> tuple[dict[str, ItemState], dict[str, dict[str, int]]]:
    st = {s["id"]: state_from_json(s) for s in snaps[0]["states"]}
    og: dict[str, dict[str, int]] = {k: dict(v) for k, v in snaps[0]["origins"].items()}
    for snap in snaps[1:]:
        out = merge_with_origins(st, [state_from_json(s) for s in snap["states"]], local_origins=og,
                                 remote_origins=snap["origins"])
        st, og = apply(st, og, out)
    return st, og


def document() -> dict[str, Any]:
    cases = _invalid_origin_cases() + _plain_cases() + _field_merge_cases()
    names = [c["name"] for c in cases]
    assert len(names) == len(set(names))
    for c in cases:  # every emitted origin is a valid origin of its state (B.V holds for the output)
        emitted = {s["id"]: s for s in c["expected"]["upserts"] + c["expected"]["deletes"]}
        local = {s["id"]: s for s in c["local"]}
        for item_id, o in c["expected"]["content_origins"].items():
            holder = emitted.get(item_id) or local[item_id]
            assert co.validate(o, state_from_json(holder)) == o, (c["name"], item_id)
    return {
        "description": "Content-origin merge rules B.V-B.8 (engine.merge_with_origins). For each case call "
                       "merge_with_origins(local={s.id: s for s in local}, remote=remote, "
                       "local_origins=local_origins, remote_origins=remote_origins, bases=bases (null: no field "
                       "merge; else {id: [(b.vv, b.item) for b in bases[id]]}), device_id=device_id) and compare "
                       "expected: upserts, deletes and copies state by state (id, vv, deleted, deleted_at, "
                       "canonical JSON of item) in order; conflicts, merged and superseded as the remote item "
                       "id of each pair in order; origin_only as ids in order; content_origins as a map id -> "
                       "vector (an emitted id that is absent has origin bottom). Origins in the inputs are raw "
                       "JSON: anything that is not a valid origin of the state is bottom, never an error. "
                       "folds: start from snapshots[order[0]], merge each other snapshot in order (its states "
                       "as remote, its origins as remote_origins, the running origins as local_origins), and "
                       "apply each outcome: store every upsert, delete and copy and drop its stored origin, drop "
                       "the stored origin of every origin_only id, then store every content_origins entry. The "
                       "final states and origins must equal results[i]. Generated by "
                       "scripts/make_sync_origin_vectors.py.",
        "format": 1,
        "cases": cases,
        "folds": _folds(),
    }


def render() -> bytes:
    return (json.dumps(document(), indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else OUT
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(render())
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
