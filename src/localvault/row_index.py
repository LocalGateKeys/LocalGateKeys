"""Find a payload row by its id without scanning the whole list each time.

A batch of item changes (Select mode: favorite, trash, move to a collection) looks up one row per item; a scan per
lookup made a large selection quadratic. The index is kept on the session per list object and checked on every hit
(the row at the remembered position must still have that id, and a miss always rescans), so a changed list only
costs one rebuild. The result is always the first row with that id, as a scan would find it.
"""
from __future__ import annotations

from typing import Any

_ATTR = "_row_id_index"


def find_by_id(owner: Any, rows: Any, row_id: Any, *, key: str = "id") -> dict[str, Any] | None:
    """The first dict in ``rows`` whose ``key`` equals ``row_id``, or None (same answer as a linear scan)."""
    if not isinstance(rows, list):
        return None
    cache = getattr(owner, _ATTR, None)
    if not isinstance(cache, dict):
        cache = {}
        try:
            setattr(owner, _ATTR, cache)
        except AttributeError:
            cache = None
    if cache is not None:
        held = cache.get((id(rows), key))
        if held is not None and held[0] == len(rows):
            index = held[1].get(_hashable(row_id))
            if index is not None and index < len(rows):
                row = rows[index]
                if isinstance(row, dict) and row.get(key) == row_id:
                    return row
    positions: dict[Any, int] = {}
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        value = _hashable(row.get(key))
        if value is None:
            continue
        positions.setdefault(value, index)
    if cache is not None:
        if len(cache) > 8:
            cache.clear()
        cache[(id(rows), key)] = (len(rows), positions)  # no reference to the rows: they leave with the payload
    index = positions.get(_hashable(row_id))
    if index is not None:
        return rows[index]
    return None


def _hashable(value: Any) -> Any:
    try:
        hash(value)
    except TypeError:
        return None
    return value
