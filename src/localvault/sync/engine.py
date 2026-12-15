"""Pure version-vector merge engine for LocalGateKeys device sync.

No I/O, no clocks.  The desktop app and the iOS app implement exactly these
rules, so every decision is derived from version vectors and canonical JSON.

Rules (mirrored by iOS)
-----------------------
* Canonical JSON: sorted keys, compact separators, ensure_ascii=False, UTF-8.  The full byte rules
  (code-point key order, float formatting) are in the "Canonical JSON" block of ``keyring.py``.
* Identifiers (device ids, item ids, group ids, version-vector keys) are
  ASCII only: 1..128 chars from ``[A-Za-z0-9._:-]`` (uuid strings qualify).
  This keeps canonical JSON byte-identical across Python and Swift (no
  escaping, ordering or length ambiguity).
* Version vector: device id -> counter.  Counters are ints in 0..2**53-1
  (bool rejected).  Missing entries equal 0; zero entries are dropped and
  vectors are stored with sorted keys.
* Plausibility (a policy of the runner, not a format rule): ``implausible_vv`` bounds how far a
  REMOTE vector may advance (2**40, 2**20 for unknown keys, or 2**20 above the local counter);
  ``runner.run_merge`` quarantines a remote state that fails it, so a poisoned vector can never
  make a local ``bump`` overflow.  A ``bump`` that still overflows (a vector stored before this
  rule) skips only that item.
* ``item_id``: an identifier as above.
* ``deleted_at``: None or an int in 0..2**53-1.  ``item`` is None iff deleted,
  otherwise a dict that canonical JSON can encode (str keys; str/int/finite
  float/bool/None/list/dict values; no lone surrogates).
* Compare: ``a``/``b`` if one vector dominates, ``equal``, else ``concurrent``.
  Remote dominates -> apply it; local dominates -> nothing.
* Equal vectors with differing content are treated as concurrent, except that
  when the LOCAL state wins nothing is upserted (the merged vector equals the
  local one, so it would be a no-op) and the pair is reported as a conflict
  only if a conflict copy is emitted.  A second merge of the same remote after
  applying the first is therefore empty (idempotent).
* Concurrent, both deleted: one tombstone, merged vector, deleted_at = max,
  emitted only if it differs from local.  Identical live content: merged vector.
* Concurrent, one side deleted: the live side wins with the merged vector
  (upserted whichever side it came from); the pair is reported as a conflict.
* Concurrent, both live and different: the winner has the larger
  ``item["updated_at"]`` (a non-int, bool, negative or > 2**53-1 value counts as
  0, so a float is 0), tie broken by the larger sha256 hex of canonical JSON of
  the item.  The winner keeps the id with the merged vector.  The loser becomes
  a copy state: id = ``conflict_copy_id(item_id, sha256(canonical_json(loser
  item without "id")))`` (uuid5 under the item's namespace, name
  ``"lgk-copy:" + digest``), vector = loser's vector, item = loser item with
  "id" set to the copy id.  The id depends only on content, so it is
  independent of merge order.
* A copy whose id local already holds, or that the remote batch carries, is
  dropped by ``merge``.
* Wall-clock values never influence which state wins except ``updated_at``
  as above.
* Local edits and deletes bump the item's vector the standard way:
  ``vv[device] = vv.get(device, 0) + 1`` (see ``bump``).
* A copy generated in memory can be retired when its exact content is promoted
  back to the original ID. Unmarked copies are never retired. Persistence and
  wire decoding discard this evidence.

Known v1 limitations
--------------------
* A duplicate live item can remain after certain 3-device edit/delete/edit
  histories when the conflict copy was persisted or received from a peer.
  The local runner retains bounded witnesses for some such histories.
* A user-deleted conflict copy can reappear if the same loser content
  conflicts again at a vector its tombstone does not dominate.
* The content that keeps an id can depend on the order in which states
  arrive over separate merges.  A state that wins a concurrent clash is
  stored under the merged vector, which forgets the vector its content was
  written at; a later state that superseded only that content (a delete or
  edit made after it) is then concurrent instead of dominating.  E.g. with
  a = {A:2} live, c = {A:1, C:1} deleted, b = {A:2, B:1} deleted: a, b, c
  ends deleted, a, c, b ends with a live under {A:2, B:1, C:1}.  The merged
  vector is the same for every order and devices that exchange everything
  agree with each other.  ``merge`` (and every merge given no origins)
  keeps this behaviour; the sync paths do not carry origins yet.
* Content origins (``origins.py``, ``merge_with_origins``) keep the vector
  of the surviving content apart from the merged vector.  A concurrent
  state that had seen the other side's content (its vector covers that
  content's origin) replaces it with no conflict and no copy.  When every
  merge carries origins, a history in which no two differing live edits
  clash ends with the same vector, deleted flag and content for every id
  in every arrival order (the example above included).  Origins never
  change a merged vector, a deleted flag or content except through that
  choice, and a missing or invalid origin is "no information".
* An in-memory live/live projection retains its exact branch evidence until
  serialization or another change. A later delete can promote the surviving
  branch when its generated copy is still unchanged. Full order independence
  across devices requires authenticated sibling sets. Also not claimed:
  the same ``deleted_at`` in every order, the
  same origins on every device or in every order (only the states
  converge), and anything about states no real history can produce.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Literal, cast

from localvault.sync import field_merge
from localvault.updates import canonical_json

VersionVector = Mapping[str, int]

_MAX_INT = 2**53 - 1

_ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")


def is_valid_id(value: object) -> bool:
    """True for a format-1 identifier: ASCII ``[A-Za-z0-9._:-]``, 1..128 chars."""
    return isinstance(value, str) and _ID_RE.fullmatch(value) is not None


class EngineError(ValueError):
    """Malformed input to the merge engine."""


def _check_vv(vv: object) -> None:
    if not isinstance(vv, Mapping):
        raise EngineError("version vector must be a mapping")
    for dev, n in vv.items():
        if not is_valid_id(dev):
            raise EngineError(f"invalid device id: {dev!r}")
        if isinstance(n, bool) or not isinstance(n, int) or not 0 <= n <= _MAX_INT:
            raise EngineError(f"invalid counter for {dev!r}: {n!r}")


#: Plausibility of a REMOTE vector (audit 2026-10-24 M-6).  The format allows counters up to 2**53-1, but
#: a counter counts one device's edits of ONE item, so honest values stay tiny.  A peer (anyone holding
#: the group key) could otherwise publish 2**53-1 and make the next local edit of that item overflow.
MAX_VV_COUNTER = 2**40
#: A key that is neither a known device nor already in the local vector of that item gets this bound.
MAX_UNKNOWN_VV_COUNTER = 2**20
#: A counter may always move this far above the local value of the same key (honest edits past a bound).
MAX_VV_STEP = 2**20
MAX_VV_KEYS = 512


def implausible_vv(remote: VersionVector, local: VersionVector | None,
                   known: Iterable[str] | frozenset[str] = frozenset()) -> str | None:
    """Why the remote vector *remote* of an item is implausible next to its local vector, else None.

    Rules (mirrored by Kotlin ``Plausibility`` and Swift ``Plausibility``): more than ``MAX_VV_KEYS``
    keys is ``"too-many-keys"``.  A key whose remote counter is at most the local one is fine.  A
    key that advances must stay within its bound (``MAX_VV_COUNTER`` for a key in *known* or in the
    local vector, else ``MAX_UNKNOWN_VV_COUNTER``) OR within ``MAX_VV_STEP`` of the local counter;
    otherwise ``"implausible-counter"``.  A missing local vector is empty.
    """
    base_vv = local or {}
    known_ids = known if isinstance(known, (set, frozenset)) else frozenset(known)
    if len(remote) > MAX_VV_KEYS:
        return "too-many-keys"
    for dev, n in remote.items():
        base = base_vv.get(dev, 0)
        if n <= base:
            continue
        limit = MAX_VV_COUNTER if (dev in known_ids or dev in base_vv) else MAX_UNKNOWN_VV_COUNTER
        if n > limit and n - base > MAX_VV_STEP:
            return "implausible-counter"
    return None


def compare(a: VersionVector, b: VersionVector) -> Literal["equal", "a", "b", "concurrent"]:
    """Compare two vectors; ``"a"`` means *a* dominates.  Missing entries are 0."""
    _check_vv(a)
    _check_vv(b)
    a_ahead = b_ahead = False
    for dev in set(a) | set(b):
        x, y = a.get(dev, 0), b.get(dev, 0)
        if x > y:
            a_ahead = True
        elif y > x:
            b_ahead = True
    if a_ahead and b_ahead:
        return "concurrent"
    if a_ahead:
        return "a"
    if b_ahead:
        return "b"
    return "equal"


def bump(vv: VersionVector, device_id: str) -> dict[str, int]:
    """Vector for a local edit or delete by *device_id*: ``vv[device_id] += 1``.

    Standard version-vector increment (missing counts as 0); the result has
    sorted keys and no zero entries.
    """
    _check_vv(vv)
    _check_vv({device_id: 1})
    n = vv.get(device_id, 0) + 1
    if n > _MAX_INT:
        raise EngineError(f"counter for {device_id!r} overflows")
    out = {d: c for d, c in vv.items() if c}
    out[device_id] = n
    return dict(sorted(out.items()))


def _max_vv(a: VersionVector, b: VersionVector) -> dict[str, int]:
    return {d: n for d in sorted(set(a) | set(b)) if (n := max(a.get(d, 0), b.get(d, 0)))}


MAX_ITEM_INT = 2**63 - 1  # item integers must fit a signed 64-bit value on every platform
_HYPHENATED_UUID = re.compile(
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")


def _check_json(value: object, depth: int = 0) -> None:
    if depth > 64:
        raise EngineError("item nesting too deep")
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        if not -MAX_ITEM_INT <= value <= MAX_ITEM_INT:
            raise EngineError("integer out of range")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise EngineError("non-finite float in item")
        return
    if isinstance(value, list):
        for v in value:
            _check_json(v, depth + 1)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise EngineError("item keys must be strings")
            _check_json(v, depth + 1)
        return
    raise EngineError(f"unsupported item value type: {type(value).__name__}")


@dataclass(frozen=True)
class ItemState:
    item_id: str
    vv: dict[str, int]
    deleted: bool
    deleted_at: int | None
    item: dict[str, Any] | None
    # In-memory evidence only. Wire parsers and vault readers never reconstruct it.
    _siblings: _Projection | None = field(default=None, compare=False, repr=False)
    _generated_for: str | None = field(default=None, compare=False, repr=False)

    def __post_init__(self) -> None:
        if not is_valid_id(self.item_id):
            raise EngineError("item_id must be 1..128 ASCII chars from [A-Za-z0-9._:-]")
        _check_vv(self.vv)
        # canonical form: zero entries equal missing entries, so drop them
        object.__setattr__(self, "vv", {d: n for d, n in sorted(self.vv.items()) if n})
        if not isinstance(self.deleted, bool):
            raise EngineError("deleted must be a bool")
        if self.deleted_at is not None and (
            isinstance(self.deleted_at, bool)
            or not isinstance(self.deleted_at, int)
            or not 0 <= self.deleted_at <= _MAX_INT
        ):
            raise EngineError("deleted_at must be None or an int in 0..2**53-1")
        if self.deleted != (self.item is None):
            raise EngineError("item must be None exactly when deleted")
        if self.item is not None and not isinstance(self.item, dict):
            raise EngineError("item must be a dict")
        if self.item is not None:
            _check_json(self.item)
            try:
                canonical_json(self.item)
            except (ValueError, TypeError, RecursionError) as exc:
                raise EngineError(f"item is not canonical-JSON safe: {exc}") from exc


@dataclass(frozen=True)
class MergeOutcome:
    upserts: tuple[ItemState, ...]
    deletes: tuple[ItemState, ...]
    conflicts: tuple[tuple[ItemState, ItemState], ...]  # (local, remote)
    copies: tuple[ItemState, ...] = ()  # conflict copies not already held locally or in the remote batch
    merged: tuple[tuple[ItemState, ItemState], ...] = ()  # (local, remote) pairs field-merged with no copy
    retired_copies: tuple[ItemState, ...] = ()  # exact, generated in-memory copies made redundant by promotion


@dataclass(frozen=True)
class _Projection:
    """Exact branches behind a projected live/live clash, valid only at this projection."""

    item_id: str
    vv: tuple[tuple[str, int], ...]
    digest: str
    winner_vv: tuple[tuple[str, int], ...]
    loser_vv: tuple[tuple[str, int], ...]
    loser_json: bytes


def _item_hash(item: dict[str, Any] | None) -> str:
    return hashlib.sha256(canonical_json(item)).hexdigest()


def _with_projection(state: ItemState, winner: ItemState, loser: ItemState) -> ItemState:
    # Never reinterpret a previously joined projection as an original branch.
    if (winner._siblings is not None or loser._siblings is not None
            or winner.item_id != state.item_id or loser.item_id != state.item_id
            or winner.item is None or loser.item is None or _item_hash(winner.item) != _item_hash(state.item)):
        return state
    proof = _Projection(state.item_id, tuple(sorted(state.vv.items())), _item_hash(state.item),
                        tuple(sorted(winner.vv.items())), tuple(sorted(loser.vv.items())), canonical_json(loser.item))
    return replace(state, _siblings=proof)


def _exact_state(a: ItemState, b: ItemState) -> bool:
    return (a.item_id == b.item_id and a.vv == b.vv and a.deleted == b.deleted
            and a.deleted_at == b.deleted_at and canonical_json(a.item) == canonical_json(b.item))


def _promotion(projection: ItemState, tomb: ItemState, local: Mapping[str, ItemState],
               remote: Mapping[str, ItemState]) -> tuple[ItemState, ItemState, str] | None:
    """Resolve only a witnessed clash whose generated copy remains exactly unchanged in memory."""
    proof = projection._siblings
    if (proof is None or projection.deleted or not tomb.deleted or projection.item_id != tomb.item_id
            or proof.item_id != projection.item_id
            or tuple(sorted(projection.vv.items())) != proof.vv or _item_hash(projection.item) != proof.digest
            or projection.vv != _max_vv(dict(proof.winner_vv), dict(proof.loser_vv))
            or compare(dict(proof.winner_vv), dict(proof.loser_vv)) != "concurrent"
            or compare(tomb.vv, dict(proof.winner_vv)) != "a"
            or compare(tomb.vv, dict(proof.loser_vv)) != "concurrent"):
        return None
    loser_item = json.loads(proof.loser_json)
    loser = ItemState(projection.item_id, dict(proof.loser_vv), False, None, loser_item)
    cid = conflict_copy_id(projection.item_id, _content_digest(loser_item))
    expected = ItemState(cid, loser.vv, False, None, {**loser_item, "id": cid})
    held, incoming = local.get(cid), remote.get(cid)
    # A pre-existing unmarked copy is user data. Never retire it, even if its content matches.
    if held is not None and (not _exact_state(held, expected) or held._generated_for != projection.item_id):
        return None
    if incoming is not None and (not _exact_state(incoming, expected)
                                 or incoming._generated_for != projection.item_id):
        return None
    if held is None and (incoming is None or incoming._generated_for != projection.item_id):
        return None
    vv = _max_vv(projection.vv, tomb.vv)
    return ItemState(projection.item_id, vv, False, None, loser_item), loser, cid


def _identical(a: ItemState, b: ItemState) -> bool:
    if a.deleted or b.deleted:
        return a.deleted and b.deleted
    return canonical_json(a.item) == canonical_json(b.item)


def _with_vv(s: ItemState, vv: dict[str, int], deleted_at: int | None) -> ItemState:
    return ItemState(s.item_id, vv, s.deleted, deleted_at, s.item)


def _updated_at(item: dict[str, Any]) -> int:
    v = item.get("updated_at", 0)
    if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= _MAX_INT:
        return v
    return 0


def _rank(s: ItemState) -> tuple[int, str]:
    # Only ranked between two live states, which always carry an item.
    return (_updated_at(cast("dict[str, Any]", s.item)), hashlib.sha256(canonical_json(s.item)).hexdigest())


#: Candidate bases per item id: ``(vector, wrapper)`` pairs (see ``field_merge.find_base``).
Bases = Mapping[str, Iterable[tuple[Mapping[str, int], Any]]]


def merge(local: Mapping[str, ItemState], remote: Iterable[ItemState], *, bases: Bases | None = None,
          device_id: str | None = None, accept: Callable[[dict[str, Any]], bool] | None = None) -> MergeOutcome:
    """Decide what to apply locally given remote states.  Pure; the order of *remote* does not matter.

    Exact in-memory projections can resolve a later branch-specific delete. Once
    serialized, their evidence is lost and separate arrivals can retain different
    content (see the module's known v1 limitations).

    Conflicts resolve deterministically so every device reaches the same state:
    the live side wins an edit/delete clash, and of two differing live states
    the one with the larger ``updated_at`` (then larger content hash) keeps the
    original id while the loser is preserved as an explicit copy state. Callers
    composing in-memory outcomes must also consume ``retired_copies`` after
    verifying that the held copies still match.

    Field merge (contract 2026-12-01): with *bases* and *device_id* given, two concurrent live
    states of namespace ``entry``/``item`` are merged unit by unit over the base held at exactly
    ``meet(local.vv, remote.vv)``; a copy is made only when a unit clashed.  *accept* (default:
    always true) may refuse a merged wrapper, which falls back to today's rule.  With *bases* or
    *device_id* None the result is byte-for-byte today's.
    """
    return _merge(local, remote, bases, device_id, accept, None, None).outcome


@dataclass(frozen=True)
class OriginMergeOutcome:
    """Result of ``merge_with_origins``: ``merge``'s outcome plus content origins (``origins.py``).

    ``content_origins`` holds the origin of every id in ``outcome.upserts`` / ``outcome.deletes`` and in
    ``origin_only`` whose origin is not bottom; an emitted id missing from it has origin bottom (drop any
    stored one).  Conflict copies always have origin bottom.  ``origin_only``: ids whose state stays as
    it is locally while its origin changes.  ``superseded``: (local, remote) pairs decided by rule B.5b
    (one side had seen the other's content): no conflict and no copy, so not in ``outcome.conflicts``.
    """
    outcome: MergeOutcome
    content_origins: dict[str, dict[str, int]]
    origin_only: tuple[str, ...] = ()
    superseded: tuple[tuple[ItemState, ItemState], ...] = ()


def merge_with_origins(local: Mapping[str, ItemState], remote: Iterable[ItemState], *,
                       local_origins: Mapping[str, object] | None = None,
                       remote_origins: Mapping[str, object] | None = None, bases: Bases | None = None,
                       device_id: str | None = None,
                       accept: Callable[[dict[str, Any]], bool] | None = None) -> OriginMergeOutcome:
    """``merge`` with content origins: *local_origins* / *remote_origins* map an item id to the origin of
    that id's state in *local* / *remote* (rules B.V-B.6 in ``origins.py``).

    An absent or invalid origin is bottom (never an error).  With no origins at all, ``outcome`` equals
    ``merge``'s for the same arguments and ``origin_only`` and ``superseded`` are empty;
    ``content_origins`` can still name the vector a clash winner's content was written at.  A caller
    that edits, deletes or restores a state locally drops its origin (B.7).
    """
    return _merge(local, remote, bases, device_id, accept, local_origins, remote_origins)


def _merge(local: Mapping[str, ItemState], remote: Iterable[ItemState], bases: Bases | None,
           device_id: str | None, accept: Callable[[dict[str, Any]], bool] | None,
           local_origins: Mapping[str, object] | None,
           remote_origins: Mapping[str, object] | None) -> OriginMergeOutcome:
    from localvault.sync import origins as co  # origins.py imports this module

    for key, st in local.items():
        if not isinstance(st, ItemState) or st.item_id != key:
            raise EngineError(f"local state keyed {key!r} is inconsistent")
    remote_list = list(remote)
    seen: set[str] = set()
    for r in remote_list:
        if not isinstance(r, ItemState):
            raise EngineError("remote entries must be ItemState")
        if r.item_id in seen:
            raise EngineError(f"duplicate remote item id: {r.item_id}")
        seen.add(r.item_id)

    upserts: list[ItemState] = []
    deletes: list[ItemState] = []
    conflicts: list[tuple[ItemState, ItemState]] = []
    copies: list[ItemState] = []
    merged_pairs: list[tuple[ItemState, ItemState]] = []
    field_on = bases is not None and device_id is not None
    check = accept if accept is not None else _accept_all
    # Content origins (origins.py): lo / ro are the validated origins of loc / r, None = bottom.
    local_in, remote_in = co.entries(local_origins), co.entries(remote_origins)
    found: dict[str, dict[str, int]] = {}
    origin_only: list[str] = []
    superseded: list[tuple[ItemState, ItemState]] = []
    retired: list[ItemState] = []
    remote_by_id = {r.item_id: r for r in remote_list}
    promotions: dict[str, tuple[ItemState, ItemState, str]] = {}
    skipped_copies: set[str] = set()
    for r in remote_list:
        loc = local.get(r.item_id)
        if loc is None:
            continue
        projection, tomb = (r, loc) if loc.deleted else (loc, r)
        result = _promotion(projection, tomb, local, remote_by_id)
        if result is not None:
            state, loser, cid = result
            promotions[r.item_id] = (state, loser, cid)
            skipped_copies.add(cid)
            if cid in local:
                retired.append(local[cid])

    for r in sorted(remote_list, key=lambda s: s.item_id):
        if r.item_id in skipped_copies:
            continue
        if r.item_id in promotions:
            state, loser, _cid = promotions[r.item_id]
            upserts.append(state)
            co.record(found, state, co.kept(loser, None, state.vv))
            continue
        loc = local.get(r.item_id)
        ro = co.validate(remote_in.get(r.item_id), r)
        if loc is None:  # B.1
            (deletes if r.deleted else upserts).append(r)
            co.record(found, r, ro)
            continue
        lo = co.validate(local_in.get(r.item_id), loc)
        rel = compare(loc.vv, r.vv)
        if rel == "a":  # B.2
            continue
        if rel == "b":  # B.3
            (deletes if r.deleted else upserts).append(r)
            co.record(found, r, ro)
            continue
        merged = _max_vv(loc.vv, r.vv)
        if loc.deleted and r.deleted:
            stamps = [t for t in (loc.deleted_at, r.deleted_at) if t is not None]
            at = max(stamps) if stamps else None
            o = co.combine(lo, ro) if rel == "equal" else co.joined(loc, lo, r, ro, merged)  # B.4a / B.5a
            if rel != "equal" or at != loc.deleted_at:
                deletes.append(_with_vv(r, merged, at))
                co.record(found, deletes[-1], o)
            elif o != lo:
                origin_only.append(r.item_id)
                co.record(found, loc, o)
            continue
        if rel == "equal" and _identical(loc, r):  # B.4a
            o = co.combine(lo, ro)
            if o != lo:
                origin_only.append(r.item_id)
                co.record(found, loc, o)
            continue
        # concurrent (or equal vectors with differing content, treated as concurrent)
        if _identical(loc, r):  # B.5a
            upserts.append(_with_vv(r, merged, None))
            co.record(found, upserts[-1], co.joined(loc, lo, r, ro, merged))
            continue
        sup = co.superseding(loc, lo, r, ro) if rel == "concurrent" else None
        if sup is not None:  # B.5b: the side that had seen the other's content wins, no conflict
            win, win_o = sup
            target = deletes if win.deleted else upserts
            target.append(_with_vv(win, merged, win.deleted_at))
            co.record(found, target[-1], co.kept(win, win_o, merged))
            superseded.append((loc, r))
            continue
        # B.6: today's clash rules; a stored state keeps the origin of the side whose content it holds
        if loc.deleted or r.deleted:
            live = r if r.deleted is False else loc
            # Equal vectors and the local live state wins: merged == local vector, so
            # re-upserting it would change nothing and repeat on every round.
            if live is r or rel != "equal":
                upserts.append(_with_vv(live, merged, None))
                co.record(found, upserts[-1], co.of_content(upserts[-1], loc, lo, r, ro, merged))
                conflicts.append((loc, r))
        else:
            win, lose = (r, loc) if _rank(r) > _rank(loc) else (loc, r)
            if field_on:
                done = _field_merge_pair(loc, r, rel, win, lose, merged, cast("Bases", bases),
                                         cast("str", device_id), check, local, seen)
                if done is not None:
                    upserts.extend(done.upserts)
                    for s in done.upserts:  # bottom when the field merge made new content
                        co.record(found, s, co.of_content(s, loc, lo, r, ro, merged))
                    copies.extend(done.copies)
                    if done.clash:
                        conflicts.append((loc, r))
                    elif done.counted:
                        merged_pairs.append((loc, r))
                    continue
            changed = win is r or rel != "equal"
            if changed:
                upserts.append(_with_vv(win, merged, None))
                co.record(found, upserts[-1], co.of_content(upserts[-1], loc, lo, r, ro, merged))
            lose_item = cast("dict[str, Any]", lose.item)  # both states are live here
            cid = conflict_copy_id(r.item_id, _content_digest(lose_item))
            if cid not in local and cid not in seen:
                body = {k: v for k, v in lose_item.items() if k != "id"}
                copies.append(ItemState(cid, dict(lose.vv), False, None, {**body, "id": cid},
                                        _generated_for=r.item_id))
                if rel == "concurrent" and changed:
                    upserts[-1] = _with_projection(upserts[-1], win, lose)
                changed = True
            if changed:
                conflicts.append((loc, r))

    outcome = MergeOutcome(tuple(upserts), tuple(deletes), tuple(conflicts), tuple(copies), tuple(merged_pairs),
                           tuple(retired))
    return OriginMergeOutcome(outcome, found, tuple(origin_only), tuple(superseded))


def _accept_all(_wrapper: dict[str, Any]) -> bool:
    return True


@dataclass(frozen=True)
class _PairResult:
    upserts: tuple[ItemState, ...]
    copies: tuple[ItemState, ...]
    clash: bool
    counted: bool  # a field merge without a clash (counted in ``merged``); False for F4.7


def _loser_copy(r: ItemState, lose: ItemState, local: Mapping[str, ItemState], seen: set[str]) -> ItemState | None:
    lose_item = cast("dict[str, Any]", lose.item)  # both states are live here
    cid = conflict_copy_id(r.item_id, _content_digest(lose_item))
    if cid in local or cid in seen:
        return None
    body = {k: v for k, v in lose_item.items() if k != "id"}
    return ItemState(cid, dict(lose.vv), False, None, {**body, "id": cid})


def _field_merge_pair(loc: ItemState, r: ItemState, rel: str, win: ItemState, lose: ItemState,
                      joined: dict[str, int], bases: Bases, device_id: str,
                      accept: Callable[[dict[str, Any]], bool], local: Mapping[str, ItemState],
                      seen: set[str]) -> _PairResult | None:
    """F4.2 for two live, differing states; None means today's rule applies."""
    if r.vv.get(device_id, 0) > loc.vv.get(device_id, 0):
        # The peer knows a later change by this device than this device holds: this vault was rolled back
        # (a restored backup, a lost save).  A bump now could reuse a counter already published with other
        # content, so this pair merges by today's rule, which never bumps.
        return None
    l_item = cast("dict[str, Any]", loc.item)
    r_item = cast("dict[str, Any]", r.item)
    w_item = cast("dict[str, Any]", win.item)
    ns = l_item.get("ns")
    if ns not in ("entry", "item") or r_item.get("ns") != ns:
        return None
    result: tuple[dict[str, Any], bool, bool] | None = None
    if rel == "concurrent":
        base = field_merge.find_base(bases.get(r.item_id), loc.vv, r.vv)
        if base is not None:
            fm = field_merge.field_merge(base, l_item, r_item, w_item)
            if fm is not None and _accepted(accept, fm.wrapper):
                result = (fm.wrapper, fm.clash, False)
    if result is None:
        mm = field_merge.metadata_merge(l_item, r_item, w_item)
        if mm is not None and _accepted(accept, mm):
            result = (mm, False, True)
    if result is None:
        return None
    m_item, clash, metadata_only = result
    m_bytes = canonical_json(m_item)
    if m_bytes == canonical_json(w_item):
        vv = joined
    else:
        try:
            vv = bump(joined, device_id)
        except EngineError:
            return None  # overflow: today's rule for this item
    try:
        state = ItemState(r.item_id, vv, False, None, m_item)
    except EngineError:
        return None
    upserts: tuple[ItemState, ...] = ()
    if not (rel == "equal" and win is loc and m_bytes == canonical_json(l_item)):
        upserts = (state,)
    copies: tuple[ItemState, ...] = ()
    if clash:
        copy = _loser_copy(r, lose, local, seen)
        copies = (copy,) if copy is not None else ()
    return _PairResult(upserts, copies, clash, not clash and not metadata_only)


def _accepted(accept: Callable[[dict[str, Any]], bool], wrapper: dict[str, Any]) -> bool:
    try:
        return bool(accept(wrapper))
    except Exception:  # noqa: BLE001 - a failing check means today's rule, never a crash
        return False


def _content_digest(item: dict[str, Any]) -> str:
    body = {k: v for k, v in item.items() if k != "id"}
    return hashlib.sha256(canonical_json(body)).hexdigest()


def conflict_copy_id(item_id: str, content_digest: str) -> str:
    """Deterministic id for the conflict copy of *item_id* holding *content_digest*.

    The digest is the sha256 hex of canonical JSON of the loser item without "id".
    """
    if not isinstance(item_id, str) or not isinstance(content_digest, str) or not content_digest:
        raise EngineError("item_id and content_digest must be non-empty strings")
    if _HYPHENATED_UUID.fullmatch(item_id):
        ns = uuid.UUID(item_id)
    else:
        ns = uuid.uuid5(uuid.NAMESPACE_URL, "lgk-item:" + item_id)
    return str(uuid.uuid5(ns, "lgk-copy:" + content_digest))
