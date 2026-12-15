"""Arrival order of item states merged one call at a time (engine.merge).

A delete always bumps the vector the deleting device held (vault_bridge_view.py ``_local_view``), so a
tombstone has seen the state it removed.  With such histories the cases below settle the same way in
every arrival order; the order-dependent cases are the xfail examples of
``tests/props/test_props_sync.py::test_three_way_order_independence``.
"""
from __future__ import annotations

import itertools

from localvault.sync import engine as E
from localvault.updates import canonical_json


def _live(vv: dict, v: int, updated_at: int = 0) -> E.ItemState:
    return E.ItemState("item-1", vv, False, None, {"updated_at": updated_at, "v": v})


def _tomb(vv: dict) -> E.ItemState:
    return E.ItemState("item-1", vv, True, None, None)


def _apply(local: dict, outcome: E.MergeOutcome) -> dict:
    out = dict(local)
    for s in outcome.upserts + outcome.deletes + outcome.copies:
        out[s.item_id] = s
    return out


def _run(order) -> dict:
    local = {order[0].item_id: order[0]}
    for remote in order[1:]:
        local = _apply(local, E.merge(local, [remote]))
    return local


def _print(states: dict) -> dict:
    return {k: (tuple(sorted(s.vv.items())), s.deleted, None if s.item is None else canonical_json(s.item))
            for k, s in states.items()}


def _exchange(starts) -> list[dict]:
    devices = [{s.item_id: s} for s in starts]
    for _ in range(10):
        changed = False
        for p, q in itertools.permutations(range(len(devices)), 2):
            new = _apply(devices[p], E.merge(devices[p], list(devices[q].values())))
            if _print(new) != _print(devices[p]):
                devices[p], changed = new, True
        if not changed:
            return devices
    raise AssertionError("exchange does not settle")


def test_delete_that_saw_the_edit_converges_in_every_order():
    # A writes v1; dev-4 receives it and deletes it; A edits again (v0) without seeing the delete.
    a = _live({"A": 1}, 1)
    b = _tomb({"A": 1, "dev-4": 1})
    c = _live({"A": 2}, 0)
    results = [_print(_run(order)) for order in itertools.permutations((a, b, c))]
    # The later edit survives the concurrent delete, under the joined vector, with no conflict copy.
    expected = {"item-1": ((("A", 2), ("dev-4", 1)), False, canonical_json({"updated_at": 0, "v": 0}))}
    assert all(r == expected for r in results), results


def test_delete_after_the_edit_wins_in_every_order():
    # dev-4 deletes after seeing A's second edit: the delete dominates everything and stays.
    a = _live({"A": 1}, 1)
    b = _tomb({"A": 2, "dev-4": 1})
    c = _live({"A": 2}, 0)
    results = [_print(_run(order)) for order in itertools.permutations((a, b, c))]
    assert all(r == {"item-1": ((("A", 2), ("dev-4", 1)), True, None)} for r in results), results


def test_order_dependent_histories_still_end_alike_on_every_device():
    # The two known order-dependent histories: whatever each device merged first, devices that exchange
    # everything hold the same states afterwards, at the joined vector.
    cases = [
        (_live({"A": 2}, 0), _tomb({"A": 2, "B": 1}), _tomb({"A": 1, "C": 1})),
        (_live({"A": 1, "dev-4": 1}, 0, 1), _tomb({"A": 1, "B": 2}), _live({"A": 1, "B": 1}, 1, 2)),
    ]
    for a, b, c in cases:
        joined = tuple(sorted(E._max_vv(E._max_vv(a.vv, b.vv), c.vv).items()))
        for starts in itertools.permutations((a, b, c)):
            devices = _exchange(starts)
            assert _print(devices[0]) == _print(devices[1]) == _print(devices[2]), starts
            assert _print(devices[0])["item-1"][0] == joined
