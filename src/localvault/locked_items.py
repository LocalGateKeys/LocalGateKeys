"""Items waiting for Pro: the pure rules (contract 2026-12-01 "free-import-locked-items", L1 and L2).

On the free plan, items that arrive through an import or a phone-backup restore while no free place is left are
stored like every other item but wait for Pro ("locked" in code). Which items wait is recorded ONLY in a device-local,
encrypted list ``{"schema": 1, "ids": [...]}`` (``payload["preferences"]["locked_items"]`` on Windows); it is never
derived from a count, so an item the user already uses can never become waiting (invariant I1).

This module holds the rules and nothing else: no I/O, no vault, no UI. Kotlin (``lgk-core`` ``pro/LockedItems.kt``)
and Swift (``AppShared/Pro/LockedItems.swift``) implement the same functions; ``tests/vectors/locked_items/gate.json``
(written by ``scripts/make_locked_items_vectors.py``) is the referee for all three.

Protection level: the list lives inside the user's own encrypted store, so it cannot be edited without the master
password. Anyone who can decrypt their own vault, or who runs an older build, gets every item usable, and export of
waiting items is allowed by design. The gate protects convenience (fill, copy, sync, codes, agents), not secrecy.
For that reason every malformed list reads as EMPTY (fail open): that gives what an older build gives and never takes
a usable item away.

Terms used below, for one vault on this device:

* ``live``: the ids the platform's existing live count counts (Windows ``live_item_count``: logins plus typed items;
  trash never counts). Ids are distinct on every platform.
* ``locked``: the parsed list; only its intersection with ``live`` counts.
* ``offset``: Windows ``item_limit_offset`` (live items in the user's other vaults); 0 on phones.
* ``usable = |live minus locked| + offset``.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import Final, Literal

from .licensing import FREE_ITEM_LIMIT

SCHEMA: Final = 1
"""The only list schema this build reads; any other value reads as the empty list."""
MAX_ID_LENGTH: Final = 128
"""Longest id, in Unicode code points (not UTF-16 units, not grapheme clusters)."""
MAX_IDS: Final = 40_000
"""Most entries a list may hold (Windows allows 20,000 logins plus 20,000 typed items)."""
FREE_LIMIT: Final = FREE_ITEM_LIMIT
"""How many items the free plan may use (the existing licensing constant, never a literal)."""

USABLE: Final = "usable"
LOCKED: Final = "locked"
Placement = Literal["usable", "locked"]


# ---------------------------------------------------------------------------------------------------------------------
# L1: the list


def valid_id(value: object) -> bool:
    """True for a string of 1..``MAX_ID_LENGTH`` code points. Ids are opaque: no trimming, no case folding."""
    return isinstance(value, str) and 1 <= len(value) <= MAX_ID_LENGTH


def parse_list(raw: object) -> tuple[str, ...]:
    """The waiting ids in ``raw`` (the decoded JSON value as stored), duplicates collapsed, first occurrence kept.

    Exactly ``{"schema": 1, "ids": [<id>, ...]}`` is accepted: an object with those two keys and no others, ``schema``
    the integer 1 (not ``true``, not ``1.0``, not ``"1"``), ``ids`` an array of at most ``MAX_IDS`` entries (counted
    before duplicates collapse), each a valid id. Anything else, including ``None`` (missing), a JSON text, one bad id
    or one entry too many, reads as the empty list (fail open). Never raises.
    """
    if not isinstance(raw, Mapping) or set(raw.keys()) != {"schema", "ids"}:
        return ()
    schema = raw["schema"]
    if type(schema) is not int or schema != SCHEMA:
        return ()
    ids = raw["ids"]
    if not isinstance(ids, list) or len(ids) > MAX_IDS:
        return ()
    if not all(valid_id(item) for item in ids):
        return ()
    return tuple(dict.fromkeys(ids))


def dump_list(ids: Iterable[str]) -> dict[str, object]:
    """The value to store for ``ids``: ``{"schema": 1, "ids": [...]}``, duplicates collapsed, order kept.

    Raises ``ValueError`` for an invalid id or more than ``MAX_IDS`` distinct ids: a writer must never store a list
    that ``parse_list`` would read as empty without meaning to. ``parse_list(dump_list(x)) == tuple(dict.fromkeys(x))``.
    """
    unique = list(dict.fromkeys(ids))
    for item in unique:
        if not valid_id(item):
            raise ValueError("a waiting-item id must be a string of 1 to 128 characters")
    if len(unique) > MAX_IDS:
        raise ValueError("too many waiting items for one list")
    return {"schema": SCHEMA, "ids": unique}


def add_arrivals(locked: Sequence[str], new_ids: Iterable[str]) -> tuple[str, ...]:
    """The list after an import or restore wrote ``new_ids`` as waiting: ``locked`` then the new ids, deduplicated.

    Invariant I1: this is the only way ids join the list (apart from a whole-vault restore of a Windows-format
    backup, which brings the backup's own list). Callers pass only ids of items created in the same write.
    """
    return tuple(dict.fromkeys([*locked, *new_ids]))


def remove_ids(locked: Sequence[str], ids: Iterable[str]) -> tuple[str, ...]:
    """The list without ``ids`` (import undo removing the created items, "Use this item"). Order kept."""
    gone = frozenset(ids)
    return tuple(item for item in dict.fromkeys(locked) if item not in gone)


def prune(locked: Sequence[str], known: Collection[str]) -> tuple[str, ...]:
    """The list without ids that are neither live nor in Recently deleted (``known`` = live ids plus trash ids).

    A waiting item in Recently deleted keeps its id in the list, so it comes back waiting when restored.
    """
    keep = known if isinstance(known, (set, frozenset)) else frozenset(known)
    return tuple(item for item in dict.fromkeys(locked) if item in keep)


def clear_on_pro(locked: Sequence[str], is_pro: bool) -> tuple[str, ...]:
    """L3: the first time Pro is seen while the vault is open, the list is deleted for good (returns ``()``).

    Nothing ever rebuilds it, so a later refund, revocation, expiry or removed licence locks nothing. Without Pro the
    list is returned unchanged (deduplicated).
    """
    return () if is_pro else tuple(dict.fromkeys(locked))


# ---------------------------------------------------------------------------------------------------------------------
# L2: the rules


def _count(name: str, value: int) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


def _as_set(locked: Collection[str]) -> Collection[str]:
    return locked if isinstance(locked, (set, frozenset)) else frozenset(locked)


def usable_count(live: Iterable[str], locked: Collection[str], offset: int = 0) -> int:
    """``|live minus locked| + offset``: the items that use free places. Waiting items never count toward the limit.

    Each element of ``live`` counts once per occurrence, so with an empty list this equals today's live count
    (plus the offset) exactly. Ids in ``locked`` that are not live (Recently deleted, pruned later, not an item at
    all) change nothing.
    """
    waiting = _as_set(locked)
    return sum(1 for item in live if item not in waiting) + _count("offset", offset)


def may_use(item_id: str, locked: Collection[str], is_pro: bool) -> bool:
    """Rule 1: may this item's secrets be shown, copied, filled or edited? ``is_pro or item_id not in locked``.

    An id that is not in the list is never waiting. Pass a ``frozenset`` when calling this for many items.
    """
    return is_pro or item_id not in locked


def may_add(n: int, live: Iterable[str], locked: Collection[str], is_pro: bool, offset: int = 0) -> bool:
    """Rule 2: may ``n`` new usable items be created? ``is_pro or usable + n <= FREE_LIMIT``.

    Replaces the count inside today's create gates. A vault already over the limit stays fully usable; it only
    cannot grow on the free plan.
    """
    _count("n", n)
    if is_pro:
        _count("offset", offset)
        return True
    return usable_count(live, locked, offset) + n <= FREE_LIMIT


def may_unlock_into_free_place(item_id: str, live: Iterable[str], locked: Collection[str], is_pro: bool,
                               offset: int = 0) -> bool:
    """Rule 3: may this waiting item take a free place ("Use this item")?

    ``not is_pro and item_id in locked and item_id in live and usable < FREE_LIMIT``. On Pro the action does not
    exist (everything is usable). A waiting item in Recently deleted cannot take a place until it is restored.
    """
    if is_pro:
        _count("offset", offset)
        return False
    live_ids = list(live)
    waiting = _as_set(locked)
    return item_id in waiting and item_id in live_ids and usable_count(live_ids, waiting, offset) < FREE_LIMIT


def unlock_into_free_place(item_id: str, live: Iterable[str], locked: Sequence[str], is_pro: bool,
                           offset: int = 0) -> tuple[str, ...] | None:
    """The "Use this item" action: the list without ``item_id``, or ``None`` when rule 3 refuses (list unchanged).

    The caller writes the new list in the same write that converts a 2FA key into the hidden custom field, exactly
    as importing the item into a free place would.
    """
    if not may_unlock_into_free_place(item_id, live, locked, is_pro, offset):
        return None
    return remove_ids(locked, (item_id,))


def may_restore(item_id: str, live: Iterable[str], locked: Collection[str], is_pro: bool, offset: int = 0) -> bool:
    """May this item come back from Recently deleted?

    A waiting item (its id is still in the list) always may: it takes no free place and comes back waiting. Any
    other item keeps today's rule, ``may_add(1)``.
    """
    if item_id in locked:
        _count("offset", offset)
        return True
    return may_add(1, live, locked, is_pro, offset)


def place_arrivals(costs: Sequence[int], usable: int, is_pro: bool) -> list[Placement]:
    """Rule 4: which import / restore rows become usable and which arrive waiting, in row order.

    ``remaining`` starts at infinity on Pro, else ``max(0, FREE_LIMIT - usable)``. A row whose cost fits
    (``cost <= remaining``) is ``"usable"`` and takes its cost; otherwise the WHOLE row is ``"locked"`` (a card and its
    extra-details note wait together). Greedy: a row that does not fit does not stop later, cheaper rows.

    ``cost`` is the number of new live items the row creates. A cost-0 row (an update, replace or merge onto an
    existing item) always fits and adds no id to the list: its target keeps its current state (usable stays usable,
    waiting stays waiting). Only ``"locked"`` rows, which always cost at least 1, put their new ids into the list
    (``add_arrivals``).
    """
    _count("usable", usable)
    for cost in costs:
        _count("cost", cost)
    if is_pro:
        return [USABLE for _ in costs]
    remaining = max(0, FREE_LIMIT - usable)
    out: list[Placement] = []
    for cost in costs:
        if cost <= remaining:
            remaining -= cost
            out.append(USABLE)
        else:
            out.append(LOCKED)
    return out


__all__ = [
    "FREE_LIMIT",
    "LOCKED",
    "MAX_IDS",
    "MAX_ID_LENGTH",
    "SCHEMA",
    "USABLE",
    "Placement",
    "add_arrivals",
    "clear_on_pro",
    "dump_list",
    "may_add",
    "may_restore",
    "may_unlock_into_free_place",
    "may_use",
    "parse_list",
    "place_arrivals",
    "prune",
    "remove_ids",
    "unlock_into_free_place",
    "usable_count",
]
