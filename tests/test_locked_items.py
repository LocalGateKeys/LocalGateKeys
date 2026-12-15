"""Property-style tests of the items-waiting-for-Pro rules (contract 2026-12-01, L0 to L3).

Seeded random vaults and exhaustive small grids (no files written, same examples every run). The shared cases are in
``test_locked_items_vectors.py``; these check the invariants that must hold for every input.
"""

# ruff: noqa: S311 (seeded examples, not secrets)

from __future__ import annotations

import ast
import json
import random
from pathlib import Path
from typing import Any

import pytest

from localvault import licensing
from localvault import locked_items as li

L = licensing.FREE_ITEM_LIMIT
ROUNDS = 400
SOURCE = Path(li.__file__)


def _vault(rng: random.Random) -> tuple[list[str], list[str], list[str], int]:
    """(live, locked, trash, offset): some usable items, some waiting, some listed ids in trash or gone."""
    usable = [f"u{i}" for i in range(rng.randrange(0, 2 * L + 3))]
    waiting = [f"w{i}" for i in range(rng.randrange(0, 2 * L + 3))]
    trash_waiting = [f"tw{i}" for i in range(rng.randrange(0, 3))]
    trash_usable = [f"tu{i}" for i in range(rng.randrange(0, 3))]
    gone = [f"g{i}" for i in range(rng.randrange(0, 3))]
    live = usable + waiting
    rng.shuffle(live)
    locked = waiting + trash_waiting + gone
    rng.shuffle(locked)
    offset = rng.choice([0, 0, 0, 1, rng.randrange(0, 2 * L)])
    return live, locked, trash_waiting + trash_usable, offset


def _malformed(rng: random.Random) -> Any:
    ids = [f"a{i}" for i in range(rng.randrange(0, 4))]
    return rng.choice([
        None, {}, [], "x", 0, 1, True, json.dumps({"schema": 1, "ids": ids}),
        {"schema": 2, "ids": ids}, {"schema": True, "ids": ids}, {"schema": 1.0, "ids": ids},
        {"schema": "1", "ids": ids}, {"schema": 1, "ids": ids, "x": 1}, {"schema": 1},
        {"schema": 1, "ids": [*ids, ""]}, {"schema": 1, "ids": [*ids, 7]}, {"schema": 1, "ids": [*ids, None]},
        {"schema": 1, "ids": [*ids, "x" * (li.MAX_ID_LENGTH + 1)]}, {"schema": 1, "ids": {"a": 1}},
    ])


# ---------------------------------------------------------------------------------------------------------------------
# L0 / L1: no list, nothing locked


def test_missing_or_malformed_list_locks_nothing() -> None:
    rng = random.Random(1)
    for _ in range(ROUNDS):
        raw = _malformed(rng)
        locked = li.parse_list(raw)
        assert locked == () or raw == {"schema": 1, "ids": []}
        for item in ("a0", "a1", "a2", "u1", "anything"):
            assert li.may_use(item, locked, False)
        assert all(p == li.USABLE for p in li.place_arrivals([0], rng.randrange(0, 3 * L), False))


def test_without_a_list_every_rule_equals_todays_count_rule() -> None:
    """L0 regression guard: with an empty list, usable is today's live count and may_add is today's gate."""
    for size in range(0, 3 * L):
        live = [f"u{i}" for i in range(size)]
        for offset in (0, 1, L):
            assert li.usable_count(live, (), offset) == size + offset
            for n in range(0, L + 2):
                assert li.may_add(n, live, (), False, offset) is (size + offset + n <= L)
            assert all(li.may_use(item, (), False) for item in live)
            assert not any(li.may_unlock_into_free_place(item, live, (), False, offset) for item in live)


def test_an_id_not_in_the_list_is_never_locked() -> None:
    rng = random.Random(2)
    for _ in range(ROUNDS):
        live, locked, _trash, _offset = _vault(rng)
        for item in live:
            if item not in locked:
                assert li.may_use(item, locked, False) and li.may_use(item, frozenset(locked), False)


def test_on_pro_nothing_is_locked_and_nothing_waits() -> None:
    rng = random.Random(3)
    for _ in range(ROUNDS):
        live, locked, trash, offset = _vault(rng)
        assert all(li.may_use(item, locked, True) for item in [*live, *locked, *trash])
        assert all(li.may_add(n, live, locked, True, offset) for n in (0, 1, L, 10 * L, 20_000))
        assert not any(li.may_unlock_into_free_place(item, live, locked, True, offset) for item in locked)
        assert all(li.may_restore(item, live, locked, True, offset) for item in trash)
        costs = [rng.randrange(0, 4) for _ in range(rng.randrange(0, 12))]
        assert li.place_arrivals(costs, rng.randrange(0, 5 * L), True) == [li.USABLE] * len(costs)
        assert li.clear_on_pro(locked, True) == ()


# ---------------------------------------------------------------------------------------------------------------------
# L2: counting and the four rules


def test_usable_never_exceeds_what_exists() -> None:
    rng = random.Random(4)
    for _ in range(ROUNDS):
        live, locked, _trash, offset = _vault(rng)
        usable = li.usable_count(live, locked, offset)
        assert offset <= usable <= len(live) + offset
        assert usable - offset == len([i for i in live if i not in set(locked)])
        # Listed ids that are not live (trash, gone, non-items) never change the count.
        assert usable == li.usable_count(live, [i for i in locked if i in set(live)], offset)


def test_waiting_items_never_count_toward_the_limit() -> None:
    rng = random.Random(5)
    for _ in range(ROUNDS):
        live, locked, _trash, offset = _vault(rng)
        more_waiting = [f"x{i}" for i in range(rng.randrange(1, 30))]
        assert li.usable_count(live + more_waiting, locked + more_waiting, offset) == li.usable_count(
            live, locked, offset)
        for n in (0, 1, 2, L):
            assert li.may_add(n, live + more_waiting, locked + more_waiting, False, offset) is li.may_add(
                n, live, locked, False, offset)


def test_may_unlock_only_into_a_real_free_place() -> None:
    rng = random.Random(6)
    for _ in range(ROUNDS):
        live, locked, trash, offset = _vault(rng)
        usable = li.usable_count(live, locked, offset)
        for item in [*live, *locked, *trash, "nope"]:
            ok = li.may_unlock_into_free_place(item, live, locked, False, offset)
            assert ok is (item in locked and item in live and usable < L)
            after = li.unlock_into_free_place(item, live, locked, False, offset)
            if ok:
                assert after is not None and set(after) == set(locked) - {item}
                assert li.usable_count(live, after, offset) == usable + 1 <= L
                assert li.may_add(1, live, locked, False, offset)
                # Unlocking never makes another item waiting.
                assert all(li.may_use(i, after, False) for i in live if li.may_use(i, locked, False))
            else:
                assert after is None


def test_restore_of_a_waiting_item_is_always_allowed() -> None:
    rng = random.Random(7)
    for _ in range(ROUNDS):
        live, locked, trash, offset = _vault(rng)
        for item in trash:
            ok = li.may_restore(item, live, locked, False, offset)
            assert ok is (item in locked or li.may_add(1, live, locked, False, offset))


def test_place_arrivals_never_gives_more_than_the_free_places() -> None:
    rng = random.Random(8)
    for _ in range(ROUNDS * 2):
        usable = rng.randrange(0, 3 * L)
        costs = [rng.choice([0, 1, 1, 1, 2, 3]) for _ in range(rng.randrange(0, 25))]
        got = li.place_arrivals(costs, usable, False)
        assert len(got) == len(costs) and set(got) <= {li.USABLE, li.LOCKED}
        taken = sum(c for c, p in zip(costs, got, strict=True) if p == li.USABLE)
        assert taken <= max(0, L - usable)
        assert usable + taken <= max(L, usable)  # never beyond the limit, and a legacy vault never grows
        remaining = max(0, L - usable)
        for cost, placement in zip(costs, got, strict=True):
            if cost == 0:
                assert placement == li.USABLE  # updates and replaces never wait on their own
            # Greedy: a row is usable exactly when it fits what is left at that point.
            assert (placement == li.USABLE) is (cost <= remaining)
            if placement == li.USABLE:
                remaining -= cost


def test_place_arrivals_with_room_for_everything_waits_nothing() -> None:
    for usable in range(0, L + 1):
        costs = [1] * (L - usable)
        assert li.place_arrivals(costs, usable, False) == [li.USABLE] * len(costs)
        assert li.place_arrivals([*costs, 1], usable, False)[-1] == li.LOCKED


# ---------------------------------------------------------------------------------------------------------------------
# I1 / I2: how the list changes


def test_arrivals_only_add_their_own_ids() -> None:
    rng = random.Random(9)
    for _ in range(ROUNDS):
        live, locked, _trash, _offset = _vault(rng)
        new = [f"n{i}" for i in range(rng.randrange(0, 6))]
        after = li.add_arrivals(locked, new)
        assert set(after) == set(locked) | set(new)
        assert len(after) == len(set(after))
        assert all(li.may_use(i, after, False) for i in live if li.may_use(i, locked, False))


def test_ids_leave_only_by_the_named_ways() -> None:
    rng = random.Random(10)
    for _ in range(ROUNDS):
        live, locked, trash, _offset = _vault(rng)
        pruned = li.prune(locked, [*live, *trash])
        assert set(pruned) == {i for i in locked if i in set(live) | set(trash)}
        assert [i for i in dict.fromkeys(locked) if i in set(pruned)] == list(pruned)
        gone = rng.sample(locked, k=min(len(locked), 2))
        assert set(li.remove_ids(locked, gone)) == set(locked) - set(gone)
        assert li.clear_on_pro(locked, False) == tuple(dict.fromkeys(locked))


def test_pro_clears_once_and_losing_pro_never_rebuilds() -> None:
    rng = random.Random(11)
    for _ in range(ROUNDS // 4):
        live, locked, _trash, offset = _vault(rng)
        cleared = li.clear_on_pro(locked, True)
        assert cleared == ()
        # Pro lost: the list stays empty, so every live item stays usable whatever the count.
        assert li.clear_on_pro(cleared, False) == ()
        assert all(li.may_use(i, cleared, False) for i in live)


# ---------------------------------------------------------------------------------------------------------------------
# L1: reading and writing the list


def test_parse_result_is_always_valid_and_never_raises() -> None:
    rng = random.Random(12)
    alphabet = ["a", "A", " ", "-", "\u00e9", "e\u0301", "\U0001f511", ":", "0"]
    for _ in range(ROUNDS * 2):
        ids: list[Any] = ["".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 6)))
                          for _ in range(rng.randrange(0, 8))]
        if rng.random() < 0.2:
            ids.append(rng.choice([None, 1, True, [], {}, "x" * 129]))
        raw: Any = {"schema": rng.choice([1, 1, 1, 2, 0, True, 1.0]), "ids": ids}
        got = li.parse_list(raw)
        assert all(li.valid_id(i) for i in got) and len(got) == len(set(got))
        valid = type(raw["schema"]) is int and raw["schema"] == 1 and all(li.valid_id(i) for i in ids)
        assert got == (tuple(dict.fromkeys(ids)) if valid else ())
        if valid:
            assert li.parse_list(li.dump_list(got)) == got


def test_id_length_is_counted_in_code_points() -> None:
    assert li.valid_id("\U0001f511" * li.MAX_ID_LENGTH)
    assert not li.valid_id("\U0001f511" * (li.MAX_ID_LENGTH + 1))
    assert li.valid_id("e\u0301" * (li.MAX_ID_LENGTH // 2))
    assert not li.valid_id("")
    assert not li.valid_id(5)


def test_too_many_ids() -> None:
    ids = [f"id-{i}" for i in range(li.MAX_IDS + 1)]
    assert li.parse_list({"schema": 1, "ids": ids}) == ()
    assert len(li.parse_list({"schema": 1, "ids": ids[:-1]})) == li.MAX_IDS
    with pytest.raises(ValueError):
        li.dump_list(ids)
    assert len(li.dump_list(ids[:-1])["ids"]) == li.MAX_IDS
    assert len(li.dump_list([*ids[:-1], "id-0"])["ids"]) == li.MAX_IDS


# ---------------------------------------------------------------------------------------------------------------------
# Caller errors and the module's own shape


@pytest.mark.parametrize("call", [
    lambda: li.may_add(-1, [], [], False),
    lambda: li.may_add(True, [], [], False),
    lambda: li.may_add(1, [], [], False, -1),
    lambda: li.may_add(1, [], [], True, -1),
    lambda: li.usable_count([], [], -1),
    lambda: li.place_arrivals([1, -1], 0, False),
    lambda: li.place_arrivals([1], -1, False),
    lambda: li.place_arrivals([1.0], 0, False),
    lambda: li.may_unlock_into_free_place("w", ["w"], ["w"], False, -1),
    lambda: li.may_restore("w", [], ["w"], False, -1),
])
def test_negative_or_non_integer_counts_are_caller_errors(call: Any) -> None:
    with pytest.raises(ValueError):
        call()


def test_limit_comes_from_the_licensing_constant() -> None:
    assert li.FREE_LIMIT == licensing.FREE_ITEM_LIMIT
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    numbers = {node.value for node in ast.walk(tree) if isinstance(node, ast.Constant)
               and type(node.value) is int}
    assert L not in numbers, "the free limit must not be written as a literal"


def test_module_is_pure() -> None:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            imported.add(("." * node.level) + (node.module or ""))
        elif isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
    assert imported <= {"__future__", "collections.abc", "typing", ".licensing"}, imported
