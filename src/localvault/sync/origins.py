"""Content origins: the vector at which the content of a stored state was written.

A state that wins a concurrent merge is stored under the merged vector, which forgets when its content was
written.  A *content origin* keeps that apart: a version vector ``O`` with ``{} != O <= state.vv`` such that
the write that created the state's content (its deleted flag, ``deleted_at`` or item) happened at a vector
``<= O``.  ``engine.merge_with_origins`` uses it to let a concurrent state that had already seen the other
side's content replace it without a conflict (rule B.5b).  Pure; no I/O.

Values (mirrored by Kotlin and Swift):

* ``BOTTOM`` (``None``): no information.  Its effective value is the state's own vector, which is always
  true, so a state with bottom origin merges exactly as before origins existed.
* An explicit vector strictly below ``state.vv``.
* ``TOP``: an origin equal to ``state.vv``.  It has the same effective value as bottom but absorbs in
  ``combine`` (bottom is the identity of the join, top is its absorbing element).  Keeping the two apart
  stops an origin from moving back down while the state stays the same.

``validate`` (rule B.V) turns anything that is not a valid origin of the given state into bottom: never an
error, never an issue.  Origins never change a merged vector, content or deleted flag; only the B.5b choice
of which side keeps the id depends on them.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING

from localvault.sync import engine

if TYPE_CHECKING:
    from localvault.sync.engine import ItemState

#: A content origin: ``None`` is bottom, a dict is a validated, normalised vector (top included).
ContentOrigin = dict[str, int] | None

BOTTOM: ContentOrigin = None


def norm(vv: Mapping[str, int]) -> dict[str, int]:
    """*vv* with sorted keys and without zero entries."""
    return {d: n for d, n in sorted(vv.items()) if n}


def leq(a: Mapping[str, int], b: Mapping[str, int]) -> bool:
    """``a <= b`` component by component (missing entries are 0)."""
    return engine.compare(a, b) in ("b", "equal")


def entries(origins: object) -> Mapping[str, object]:
    """An origin map as given by a caller, or an empty one when it is not a mapping."""
    return origins if isinstance(origins, Mapping) else {}


def validate(origin: object, state: ItemState) -> ContentOrigin:
    """Rule B.V: *origin* as a content origin of *state*, or bottom.

    Bottom unless *origin* is a valid version vector (``engine`` rules: identifier keys, int counters in
    0..2**53-1, bool rejected), non-empty after dropping zeros, and ``<= state.vv``.  Equal to ``state.vv``
    is kept (top).  Binding an origin to the exact stored or received state is the caller's job; this only
    checks the vector.
    """
    if not isinstance(origin, Mapping):
        return BOTTOM
    try:
        engine._check_vv(origin)
    except engine.EngineError:
        return BOTTOM
    o = norm(origin)
    if not o or not leq(o, state.vv):
        return BOTTOM
    return o


def eff(state: ItemState, origin: ContentOrigin) -> dict[str, int]:
    """Effective origin: the origin itself, else (bottom) the state's own vector."""
    return dict(state.vv) if origin is None else dict(origin)


def explicit(o: Mapping[str, int], vv: Mapping[str, int]) -> ContentOrigin:
    """Stored form of origin *o* for a NEW state at *vv*: bottom when it equals *vv*."""
    n = norm(o)
    return BOTTOM if n == norm(vv) else n


def combine(a: ContentOrigin, b: ContentOrigin) -> ContentOrigin:
    """Origins of two identical states at the same vector: bottom is the identity, else the join."""
    if a is None:
        return None if b is None else dict(b)
    if b is None:
        return dict(a)
    return engine._max_vv(a, b)


def kept(w: ItemState, wo: ContentOrigin, merged: Mapping[str, int]) -> ContentOrigin:
    """Rule B.R: origin of the content of *w* (origin *wo*) kept at vector *merged* (``w.vv <= merged``).

    *wo* unchanged (bottom, explicit or top) when *w* already sits at *merged*, else ``eff(w)``, which is
    then strictly below *merged*.  Turning a top into bottom here would make a merge depend on its
    direction.
    """
    return wo if norm(w.vv) == norm(merged) else norm(eff(w, wo))


def joined(a: ItemState, ao: ContentOrigin, b: ItemState, bo: ContentOrigin,
           merged: Mapping[str, int]) -> ContentOrigin:
    """Rule B.5a: origin of two identical concurrent states stored together at *merged*."""
    return explicit(engine._max_vv(eff(a, ao), eff(b, bo)), merged)


def superseding(loc: ItemState, lo: ContentOrigin, r: ItemState,
                ro: ContentOrigin) -> tuple[ItemState, ContentOrigin] | None:
    """Rule B.5b for two concurrent, differing states: the side that had seen the other's content, or None.

    ``loc`` has seen ``r``'s content when ``eff(r) <= loc.vv`` (and the other way round).  Exactly one side
    seeing wins; neither or both leaves the decision to today's clash rules.  With both origins bottom
    neither side sees (the vectors are concurrent), so this never applies without origins.
    """
    l_sees = leq(eff(r, ro), loc.vv)
    r_sees = leq(eff(loc, lo), r.vv)
    if l_sees == r_sees:
        return None
    return (loc, lo) if l_sees else (r, ro)


def of_content(s: ItemState, loc: ItemState, lo: ContentOrigin, r: ItemState, ro: ContentOrigin,
               merged: Mapping[str, int]) -> ContentOrigin:
    """Rule B.6: origin of state *s* stored for a clash between *loc* and *r* (merged vector *merged*).

    ``kept`` of the side whose content *s* holds exactly (deleted flag, ``deleted_at`` and canonical JSON of
    the item), else bottom: content a merge made is new and has no earlier origin.  Conflict copies are
    never passed here (their origin is bottom).
    """
    for side, so in ((loc, lo), (r, ro)):
        if _same_content(s, side):
            return kept(side, so, merged)  # <= merged <= s.vv; ``record`` re-validates against s
    return BOTTOM


def record(found: dict[str, dict[str, int]], state: ItemState, origin: ContentOrigin) -> None:
    """Store *origin* in *found* for the emitted *state*, re-validated: whatever is not a valid origin of
    *state* stays bottom (no entry)."""
    checked = validate(origin, state)
    if checked is not None:
        found[state.item_id] = checked


def _same_content(a: ItemState, b: ItemState) -> bool:
    return a.deleted_at == b.deleted_at and engine._identical(a, b)
