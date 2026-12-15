"""Property tests for sync: version vectors, merge convergence, content origins, sealed view files,
view signatures and the per-network pre-auth limit (sync/transport.py _source_prefix)."""
from __future__ import annotations

import ipaddress
import itertools
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519
from hypothesis import assume, example, given, note
from hypothesis import strategies as st

from localvault.sync import engine as E
from localvault.sync import group as G
from localvault.sync import origins as co
from localvault.sync import transport as T
from localvault.updates import canonical_json

DEVICES = ["A", "B", "C", "dev-4"]
vv = st.dictionaries(st.sampled_from(DEVICES), st.integers(0, 4), max_size=4)
big_vv = st.dictionaries(st.from_regex(r"[A-Za-z0-9._:-]{1,8}", fullmatch=True), st.integers(0, 2**53 - 1), max_size=6)


# ------------------------------------------------------------- version vector laws
@given(big_vv, big_vv)
def test_compare_antisymmetric(a, b):
    flip = {"a": "b", "b": "a", "equal": "equal", "concurrent": "concurrent"}
    assert E.compare(a, b) == flip[E.compare(b, a)]


@given(big_vv)
def test_compare_reflexive(a):
    assert E.compare(a, a) == "equal"
    assert E.compare(a, {"zz-absent": 0, **a}) == "equal"  # an explicit zero equals a missing entry


@given(big_vv, big_vv, big_vv)
def test_max_vv_is_a_join(a, b, c):
    m = E._max_vv
    assert m(a, b) == m(b, a)
    assert m(m(a, b), c) == m(a, m(b, c))
    assert m(a, a) == {k: v for k, v in sorted(a.items()) if v}
    j = m(a, b)
    assert E.compare(j, a) in ("a", "equal") and E.compare(j, b) in ("a", "equal")


@given(big_vv, st.sampled_from(DEVICES))
def test_bump_dominates(a, dev):
    try:
        b = E.bump(a, dev)
    except E.EngineError:
        assert a.get(dev, 0) == 2**53 - 1
        return
    assert E.compare(b, a) == "a"


# ------------------------------------------------------------- merge convergence
item = st.fixed_dictionaries({"updated_at": st.integers(0, 3), "v": st.integers(0, 2)})


@st.composite
def state(draw, item_id="item-1"):
    deleted = draw(st.booleans())
    return E.ItemState(item_id, draw(vv), deleted, draw(st.one_of(st.none(), st.integers(0, 5))) if deleted else None,
                       None if deleted else draw(item))


def _apply(local: dict, outcome: E.MergeOutcome) -> dict:
    out = dict(local)
    for s in outcome.retired_copies:
        assert out.get(s.item_id) == s
        del out[s.item_id]
    for s in outcome.upserts + outcome.deletes + outcome.copies:
        out[s.item_id] = s
    return out


def _fingerprint(states: dict) -> dict:
    return {k: (tuple(sorted(s.vv.items())), s.deleted, None if s.item is None else canonical_json(s.item))
            for k, s in states.items()}


@given(state(), state())
def test_two_device_merge_converges(left, right):
    one = _apply({left.item_id: left}, E.merge({left.item_id: left}, [right]))
    two = _apply({right.item_id: right}, E.merge({right.item_id: right}, [left]))
    note(f"one={one}\ntwo={two}")
    # Both sides must hold the same winner for the original id.
    assert _fingerprint(one)["item-1"][:2] == _fingerprint(two)["item-1"][:2]
    assert _fingerprint(one)["item-1"][2] == _fingerprint(two)["item-1"][2]


@given(state(), state())
def test_merge_idempotent(left, right):
    first = _apply({left.item_id: left}, E.merge({left.item_id: left}, [right]))
    again = E.merge(first, [right])
    assert _fingerprint(_apply(first, again)) == _fingerprint(first)
    # Finding S-1 (fixed): equal vectors + different content must not re-report a conflict every round.
    assert not again.upserts and not again.deletes and not again.copies and not again.conflicts, again


def _run(order) -> dict:
    """One device holding order[0] merges the others one call at a time, in that order."""
    local = {order[0].item_id: order[0]}
    for remote in order[1:]:
        local = _apply(local, E.merge(local, [remote]))
    return local


def _live(vv: dict, v: int, updated_at: int = 0) -> E.ItemState:
    return E.ItemState("item-1", vv, False, None, {"updated_at": updated_at, "v": v})


def _tomb(vv: dict) -> E.ItemState:
    return E.ItemState("item-1", vv, True, None, None)


# ------------------------------------------------------------- content origins (engine.merge_with_origins)
# A state that wins a concurrent clash is stored under the merged vector, so a later delete or edit that
# superseded only that content no longer dominates it (engine.py Known v1 limitations).  Content origins
# (sync/origins.py) keep the vector of the content apart.  Arbitrary random states encode histories no device
# can produce, so order independence is claimed only for HONEST histories (devices that create, edit and
# delete with a bump and sync whole views), and only when no two differing live edits clash.
def _fingerprint_nodel(states: dict) -> dict:
    """``_fingerprint`` already leaves out deleted_at, which is not claimed to be order independent."""
    return _fingerprint(states)


def _apply_o(local: dict, origins: dict, out: E.OriginMergeOutcome) -> tuple[dict, dict]:
    """A device's (states, stored origins) after an outcome: emitted states drop their stored origin, then
    every ``content_origins`` entry is stored (origin-only changes included)."""
    st, og = dict(local), dict(origins)
    for s in out.outcome.retired_copies:
        assert st.get(s.item_id) == s
        del st[s.item_id]
        og.pop(s.item_id, None)
    for s in out.outcome.upserts + out.outcome.deletes + out.outcome.copies:
        st[s.item_id] = s
        og.pop(s.item_id, None)
    for item_id in out.origin_only:
        og.pop(item_id, None)
    og.update(out.content_origins)
    return st, og


def _live_clash(local: dict, remote: list, out: E.OriginMergeOutcome) -> bool:
    """The merge met two differing live states that no supersession decided (today's clash rule)."""
    decided = {r.item_id for _l, r in out.superseded}
    for r in remote:
        loc = local.get(r.item_id)
        if loc is None or loc.deleted or r.deleted or E._identical(loc, r) or r.item_id in decided:
            continue
        if E.compare(loc.vv, r.vv) in ("equal", "concurrent"):
            return True
    return False


def _run_o(order) -> tuple[dict, dict, bool]:
    """``_run`` with origins: order is a list of (states, origins) snapshots; also says if a live clash met."""
    st, og = dict(order[0][0]), dict(order[0][1])
    clash = False
    for rst, rog in order[1:]:
        remote = list(rst.values())
        out = E.merge_with_origins(st, remote, local_origins=og, remote_origins=rog)
        clash |= _live_clash(st, remote, out)
        st, og = _apply_o(st, og, out)
    return st, og, clash


@st.composite
def valid_origin(draw, s: E.ItemState):
    """Bottom, a strict lower vector, or top (the state's own vector)."""
    kind = draw(st.sampled_from(["bottom", "lower", "top"]))
    if kind == "bottom" or not s.vv:
        return None
    if kind == "top":
        return dict(s.vv)
    lower = {d: draw(st.integers(0, n)) for d, n in s.vv.items()}
    return {d: n for d, n in lower.items() if n} or None


@st.composite
def state_with_origin(draw, item_id="item-1"):
    s = draw(state(item_id))
    return s, draw(valid_origin(s))


def _om(item_id: str, o) -> dict:
    return {} if o is None else {item_id: o}


@given(state_with_origin(), state_with_origin())
def test_origin_merge_commutative_and_idempotent(left, right):
    (lft, lo), (rgt, ro) = left, right
    one = E.merge_with_origins({lft.item_id: lft}, [rgt], local_origins=_om(lft.item_id, lo),
                               remote_origins=_om(rgt.item_id, ro))
    st1, og1 = _apply_o({lft.item_id: lft}, _om(lft.item_id, lo), one)
    two = E.merge_with_origins({rgt.item_id: rgt}, [lft], local_origins=_om(rgt.item_id, ro),
                               remote_origins=_om(lft.item_id, lo))
    st2, og2 = _apply_o({rgt.item_id: rgt}, _om(rgt.item_id, ro), two)
    note(f"one={st1} {og1}\ntwo={st2} {og2}")
    assert _fingerprint(st1) == _fingerprint(st2)
    assert og1 == og2
    again = E.merge_with_origins(st1, [rgt], local_origins=og1, remote_origins=_om(rgt.item_id, ro))
    o = again.outcome
    assert not (o.upserts or o.deletes or o.copies or o.conflicts or again.origin_only), again


def _frozen_merge(local: dict, remote: list) -> E.MergeOutcome:
    """The merge rule as it was before content origins (no field merge), kept here as the reference."""
    seen: set = set()
    for r in remote:
        if r.item_id in seen:
            raise E.EngineError("duplicate")
        seen.add(r.item_id)
    upserts, deletes, conflicts, copies = [], [], [], []
    for r in sorted(remote, key=lambda s: s.item_id):
        loc = local.get(r.item_id)
        if loc is None:
            (deletes if r.deleted else upserts).append(r)
            continue
        rel = E.compare(loc.vv, r.vv)
        if rel == "a":
            continue
        if rel == "b":
            (deletes if r.deleted else upserts).append(r)
            continue
        merged = E._max_vv(loc.vv, r.vv)
        if loc.deleted and r.deleted:
            stamps = [t for t in (loc.deleted_at, r.deleted_at) if t is not None]
            at = max(stamps) if stamps else None
            if rel != "equal" or at != loc.deleted_at:
                deletes.append(E._with_vv(r, merged, at))
            continue
        if rel == "equal" and E._identical(loc, r):
            continue
        if E._identical(loc, r):
            upserts.append(E._with_vv(r, merged, None))
        elif loc.deleted or r.deleted:
            live = r if r.deleted is False else loc
            if live is r or rel != "equal":
                upserts.append(E._with_vv(live, merged, None))
                conflicts.append((loc, r))
        else:
            win, lose = (r, loc) if E._rank(r) > E._rank(loc) else (loc, r)
            changed = win is r or rel != "equal"
            if changed:
                upserts.append(E._with_vv(win, merged, None))
            cid = E.conflict_copy_id(r.item_id, E._content_digest(lose.item))
            if cid not in local and cid not in seen:
                body = {k: v for k, v in lose.item.items() if k != "id"}
                copies.append(E.ItemState(cid, dict(lose.vv), False, None, {**body, "id": cid}))
                changed = True
            if changed:
                conflicts.append((loc, r))
    return E.MergeOutcome(tuple(upserts), tuple(deletes), tuple(conflicts), tuple(copies))


@st.composite
def batch(draw):
    """Local states, remote states (several ids, conflict copies already held on either side)."""
    ids = draw(st.lists(st.sampled_from(["item-1", "item-2", "x", "y"]), min_size=1, max_size=4, unique=True))
    local = {i: draw(state(i)) for i in ids if draw(st.booleans())}
    remote = [draw(state(i)) for i in ids if draw(st.booleans())]
    for s in list(local.values()) + remote:
        if s.item is not None and draw(st.integers(0, 4)) == 0:
            cid = E.conflict_copy_id(s.item_id, E._content_digest(s.item))
            cs = E.ItemState(cid, dict(s.vv), False, None, {**s.item, "id": cid})
            if draw(st.booleans()):
                local[cid] = cs
            elif cid not in {r.item_id for r in remote}:
                remote.append(cs)
    return local, remote


@given(batch())
def test_no_origins_is_todays_merge(b):
    local, remote = b
    today = _frozen_merge(local, remote)
    assert E.merge(local, remote) == today
    for lo, ro in ((None, None), ({}, {})):
        out = E.merge_with_origins(local, remote, local_origins=lo, remote_origins=ro)
        assert out.outcome == today and not out.origin_only and not out.superseded


def test_no_origins_is_todays_merge_on_the_pinned_vectors():
    from tests.test_sync_vectors import DEVICES, _dump, _json, _view_states

    views = {name: _view_states(name) for name in DEVICES}
    expected = _json("expected_merge.json")["engine_states"]
    for order in itertools.permutations(DEVICES):
        local = {s.item_id: s for s in views[order[0]]}
        origins: dict = {}
        for name in order[1:]:
            local, origins = _apply_o(local, origins, E.merge_with_origins(local, views[name], local_origins={},
                                                                           remote_origins={}))
        assert _dump(local.values()) == expected, order


# Honest histories: devices create, edit and delete with a bump (B.7: a local write drops the origin) and
# pull whole views from each other.  ``gt`` keeps the ground-truth vector of every write of each content.
HDEVS = ["A", "B", "C", "D", "dev-5"]


class _World:
    def __init__(self, n_dev: int, old=frozenset(), strip=frozenset()):
        self.names = HDEVS[:n_dev]
        self.st = {d: {} for d in self.names}
        self.og = {d: {} for d in self.names}
        self.old, self.strip = old, strip  # origin-blind devices; (reader, source) pairs whose origins are lost
        self.gt: dict = {}
        self.clash = False
        self.violations: list = []
        self.next_id = 3
        a = self.names[0]
        for k, v in (("item-1", 1), ("item-2", 2)):
            self._write(a, E.ItemState(k, {a: 1}, False, None, {"updated_at": 0, "v": v}))

    def _write(self, d, s):
        self.st[d][s.item_id] = s
        self.og[d].pop(s.item_id, None)  # B.7
        if s.item is not None:
            self.gt.setdefault((s.item_id, canonical_json(s.item)), set()).add(tuple(sorted(s.vv.items())))

    def write(self, d, op: int, val: int, step: int):
        st_d = self.st[d]
        live = sorted(k for k, s in st_d.items() if not s.deleted)
        if op < 4 or not st_d:
            k = f"item-{self.next_id}"
            self.next_id += 1
            self._write(d, E.ItemState(k, {d: 1}, False, None, {"updated_at": step, "v": val}))
        elif live and op < 34:
            k = live[val % len(live)]
            item = {"updated_at": 0, "v": 0} if val == 9 else {"updated_at": step, "v": val}
            self._write(d, E.ItemState(k, E.bump(st_d[k].vv, d), False, None, item))
        elif live:
            k = live[val % len(live)]
            self._write(d, E.ItemState(k, E.bump(st_d[k].vv, d), True, step, None))

    def published(self, src, reader):
        if src in self.old or (reader, src) in self.strip:
            return {}
        return dict(self.og[src])

    def pull(self, d, src):
        before = dict(self.st[d])
        remote = list(self.st[src].values())
        if d in self.old:
            out = E.merge(self.st[d], remote)
            self.st[d], _ = _apply_o(self.st[d], {}, E.OriginMergeOutcome(out, {}))
            self.og[d] = {}
            copies = out.copies
        else:
            o = E.merge_with_origins(self.st[d], remote, local_origins=self.og[d],
                                     remote_origins=self.published(src, d))
            self.clash |= _live_clash(self.st[d], remote, o)
            self.st[d], self.og[d] = _apply_o(self.st[d], self.og[d], o)
            copies = o.outcome.copies
        for c in copies:
            self.gt.setdefault((c.item_id, canonical_json(c.item)), set()).add(tuple(sorted(c.vv.items())))
        self.check(before, remote, self.st[d])

    def check(self, before, remote, after):
        """No unseen overwrite: live content that a merge leaves out (the local one replaced, or a remote one
        not taken) and whose body is in no item afterwards must have been covered, BEFORE the merge, by the
        vector of the side that won: that side's history had already met a ground-truth write of it."""
        bodies = {_body(s.item) for s in after.values() if s.item is not None}
        rem = {r.item_id: r for r in remote}

        def kept(k, s):
            a = after.get(k)
            if a is not None and a.item is not None and canonical_json(a.item) == canonical_json(s.item):
                return True
            return _body(s.item) in bodies

        def met(k, s, other):
            writes = self.gt.get((k, canonical_json(s.item)), set())
            return other is not None and any(E.compare(dict(w), other.vv) in ("b", "equal") for w in writes)

        for k, s in before.items():
            if s.item is not None and not kept(k, s) and not met(k, s, rem.get(k)):
                self.violations.append(("local", k, s, rem.get(k), after.get(k)))
        for k, r in rem.items():
            if r.item is not None and not kept(k, r) and not met(k, r, before.get(k)):
                self.violations.append(("remote", k, r, before.get(k), after.get(k)))


def _body(item: dict) -> bytes:
    return canonical_json({k: v for k, v in item.items() if k != "id"})


step_list = st.lists(st.tuples(st.integers(0, 4), st.integers(0, 4), st.integers(0, 99), st.integers(0, 9)),
                     min_size=4, max_size=22)


def _play(world: _World, steps) -> None:
    n = len(world.names)
    for i, (d, src, op, val) in enumerate(steps, start=1):
        d, src = world.names[d % n], world.names[src % n]
        if op < 50:
            if src != d and world.st[src]:
                world.pull(d, src)
        else:
            world.write(d, op - 50, val, i)


@st.composite
def honest_snapshots(draw):
    """Three device snapshots (states, origins) of an honest history, and whether it met a live clash."""
    world = _World(draw(st.integers(3, 5)))
    _play(world, draw(step_list))
    snaps = [(dict(world.st[d]), dict(world.og[d])) for d in world.names if world.st[d]]
    assume(len(snaps) >= 3)
    picked = draw(st.permutations(range(len(snaps))))[:3]
    return tuple(snaps[i] for i in picked), world.clash


_EX1 = ((({"item-1": _live({"A": 2}, 0)}, {}), ({"item-1": _tomb({"A": 2, "B": 1})}, {}),
         ({"item-1": _tomb({"A": 1, "C": 1})}, {})), False)


@given(honest_snapshots())
# Documented example 1 (bare states, origins bottom): A edits; C deletes the older version; B deletes after
# seeing A's edit.  Today two different results; with origins every order ends deleted.
@example(_EX1)
def test_three_way_order_independence_without_live_clash(history):
    snaps, clash = history
    results = []
    for order in itertools.permutations(snaps):
        st_, _og, met = _run_o(order)
        clash |= met
        results.append(_fingerprint_nodel(st_))
    if clash:
        return  # the documented residual: not claimed
    note("\n".join(map(str, results)))
    assert all(r == results[0] for r in results)


def test_three_way_order_independence_live_clash_residual_plain_merge():
    # Shared contract vector; keeps the plain merge path covered separately from origin-aware merge.
    vector_path = Path(__file__).parents[1] / "fixtures" / "sync" / "siblings" / "live_clash_delete.json"
    vector = json.loads(vector_path.read_text(encoding="utf-8"))
    states = tuple(E.ItemState(s["id"], s["vv"], s["deleted"], s["deleted_at"], s["item"])
                   for name in ("a", "b", "c") for s in vector["snapshots"][name])
    expected = {s.item_id: s for s in (E.ItemState(row["id"], row["vv"], row["deleted"], row["deleted_at"], row["item"])
                                       for row in vector["expected_after_sibling_sets"])}
    results = [_fingerprint_nodel(_run(order)) for order in itertools.permutations(states)]
    assert all(result == _fingerprint_nodel(expected) for result in results)


def test_three_way_order_independence_live_clash_residual_with_origins():
    vector_path = Path(__file__).parents[1] / "fixtures" / "sync" / "siblings" / "live_clash_delete.json"
    vector = json.loads(vector_path.read_text(encoding="utf-8"))
    states = tuple(E.ItemState(s["id"], s["vv"], s["deleted"], s["deleted_at"], s["item"])
                   for name in ("a", "b", "c") for s in vector["snapshots"][name])
    expected = {s.item_id: s for s in (E.ItemState(row["id"], row["vv"], row["deleted"], row["deleted_at"], row["item"])
                                       for row in vector["expected_after_sibling_sets"])}
    results = [_fingerprint_nodel(_run_o([({s.item_id: s}, {}) for s in order])[0])
               for order in itertools.permutations(states)]
    assert all(result == _fingerprint_nodel(expected) for result in results)


@given(state_with_origin(), state_with_origin(), state_with_origin())
def test_three_way_vector_order_independent_and_devices_converge(a, b, c):
    # What does hold in every arrival order: the original id ends at the join of the three vectors.
    joined = tuple(sorted(E._max_vv(E._max_vv(a[0].vv, b[0].vv), c[0].vv).items()))
    for order in itertools.permutations((a[0], b[0], c[0])):
        assert _fingerprint(_run(order))["item-1"][0] == joined, order
    snaps = [({s.item_id: s}, _om(s.item_id, o)) for s, o in (a, b, c)]
    for order in itertools.permutations(snaps):
        assert _fingerprint(_run_o(order)[0])["item-1"][0] == joined, order
    for with_origins in (False, True):
        # Three devices that exchange their states until nothing changes (origins included) end up holding
        # the same states.
        devices = [dict(sn[0]) for sn in snaps]
        origins = [dict(sn[1]) if with_origins else {} for sn in snaps]
        for _ in range(10):
            changed = False
            for p, q in itertools.permutations(range(3), 2):
                if with_origins:
                    out = E.merge_with_origins(devices[p], list(devices[q].values()), local_origins=origins[p],
                                               remote_origins=origins[q])
                    new, new_og = _apply_o(devices[p], origins[p], out)
                else:
                    new, new_og = _apply(devices[p], E.merge(devices[p], list(devices[q].values()))), {}
                if _fingerprint(new) != _fingerprint(devices[p]) or new_og != origins[p]:
                    devices[p], origins[p], changed = new, new_og, True
            if not changed:
                break
        else:
            raise AssertionError("exchange does not settle")
        note(f"{devices}\n{origins}")
        assert _fingerprint(devices[0]) == _fingerprint(devices[1]) == _fingerprint(devices[2])


@given(st.integers(3, 5), step_list, st.lists(st.booleans(), min_size=5, max_size=5),
       st.sets(st.tuples(st.integers(0, 4), st.integers(0, 4)), max_size=8))
def test_no_unseen_overwrite(n_dev, steps, old_flags, stripped):
    names = HDEVS[:n_dev]
    old = frozenset(d for d, flag in zip(names, old_flags, strict=False) if flag)
    strip = frozenset((names[r % n_dev], names[s % n_dev]) for r, s in stripped)
    world = _World(n_dev, old=old, strip=strip)
    _play(world, steps)
    for _ in range(15):  # full exchange until nothing changes
        before = ({d: _fingerprint(world.st[d]) for d in names}, {d: dict(world.og[d]) for d in names})
        for p, q in itertools.permutations(names, 2):
            world.pull(p, q)
        if before == ({d: _fingerprint(world.st[d]) for d in names}, {d: dict(world.og[d]) for d in names}):
            break
    else:
        raise AssertionError("exchange does not settle")
    note(f"{world.violations}")
    assert world.violations == []


def _not_lower(old, new) -> bool:
    """For one fixed state: bottom < every vector; vectors ordered component by component."""
    return old is None or (new is not None and E.compare(old, new) in ("b", "equal"))


@given(state(), st.data())
# Run-2 oscillation: the join reaches the vector (top) and the honest {"dev-5": 2} does not lower it again.
@example(E.ItemState("item-1", {"D": 1, "dev-5": 2}, False, None, {"updated_at": 0, "v": 0}), None)
def test_origin_monotone_for_fixed_state(s, data):
    if data is None:
        lo, seq = {"dev-5": 2}, [{"D": 1}, {"dev-5": 2}, {"D": 1}, {"dev-5": 2}]
    else:
        lo = data.draw(valid_origin(s))
        seq = data.draw(st.lists(valid_origin(s), max_size=6))
    stored = _om(s.item_id, lo)
    for ro in seq:
        out = E.merge_with_origins({s.item_id: s}, [s], local_origins=stored, remote_origins=_om(s.item_id, ro))
        assert not (out.outcome.upserts or out.outcome.deletes or out.outcome.copies)
        st_, new = _apply_o({s.item_id: s}, stored, out)
        assert st_ == {s.item_id: s}
        assert _not_lower(stored.get(s.item_id), new.get(s.item_id)), (stored, ro, new)
        stored = new
    if data is None:
        assert stored == {"item-1": {"D": 1, "dev-5": 2}}


forged_value = st.one_of(
    st.none(), st.just({}), st.integers(), st.text(max_size=3),
    st.dictionaries(st.sampled_from(DEVICES + ["zz"]), st.integers(-1, 6), max_size=5),
    st.dictionaries(st.sampled_from(DEVICES), st.sampled_from([True, 1.5, "1", 2**53]), min_size=1, max_size=2),
)


@given(batch(), st.data())
def test_forged_origin_bounds(b, data):
    local, remote = b
    lo = {k: o for k, s in local.items() if (o := data.draw(valid_origin(s))) is not None}
    forged = {k: data.draw(forged_value) for k in data.draw(
        st.lists(st.sampled_from(["item-1", "item-2", "x", "y", "unbound"]), unique=True, max_size=5))}
    out = E.merge_with_origins(local, remote, local_origins=lo, remote_origins=forged)
    today = E.merge(local, remote)
    # never a different result vector: the same ids change, each to the same vector
    vv = {s.item_id: s.vv for s in out.outcome.upserts + out.outcome.deletes}
    assert vv == {s.item_id: s.vv for s in today.upserts + today.deletes}
    # never an origin for, or an effect on, an id outside the forger's batch
    remote_ids = {r.item_id for r in remote}
    assert set(out.content_origins) <= remote_ids and set(out.origin_only) <= remote_ids
    # never lowers an origin a device already holds for an unchanged state
    for item_id in out.origin_only:
        assert _not_lower(lo.get(item_id), out.content_origins.get(item_id))
    # ignored when not a valid origin of that exact remote state (> vv, {}, malformed) or unbound
    by_id = {r.item_id: r for r in remote}
    valid = {k: v for k, v in forged.items() if k in by_id and co.validate(v, by_id[k]) is not None}
    assert E.merge_with_origins(local, remote, local_origins=lo, remote_origins=valid) == out


# ------------------------------------------------------------- sealed views
GK = G.GroupKey("group-1", 1, bytes(range(32)))
GK_OTHER = G.GroupKey("group-1", 2, bytes(range(32)))


@st.composite
def states(draw):
    ids = draw(st.lists(st.from_regex(r"[a-z0-9-]{1,10}", fullmatch=True), unique=True, max_size=4))
    return [draw(state(item_id=i)) for i in ids]


@given(states(), st.data())
def test_view_rejects_any_mutation(sts, data):
    raw = G.encode_view(GK, "dev-1", 7, sts, 1000)
    view = G.decode_view(GK, raw, expected_device_id="dev-1")
    assert [s.item_id for s in view.states] == sorted(s.item_id for s in sts)
    kind = data.draw(st.sampled_from(["flip", "truncate", "extend", "insert"]))
    if kind == "flip":
        pos = data.draw(st.integers(0, len(raw) - 1))
        mutated = bytearray(raw)
        mutated[pos] ^= 1 << data.draw(st.integers(0, 7))
        mutated = bytes(mutated)
    elif kind == "truncate":
        mutated = raw[:data.draw(st.integers(0, len(raw) - 1))]
    elif kind == "extend":
        mutated = raw + data.draw(st.binary(min_size=1, max_size=16))
    else:
        pos = data.draw(st.integers(0, len(raw)))
        mutated = raw[:pos] + data.draw(st.binary(min_size=1, max_size=4)) + raw[pos:]
    try:
        G.decode_view(GK, mutated, expected_device_id="dev-1")
    except G.SyncFormatError:
        return
    raise AssertionError(f"mutated view accepted ({kind})")


@given(states())
def test_view_bound_to_epoch_and_device(sts):
    raw = G.encode_view(GK, "dev-1", 7, sts, 1000)
    for kwargs, gk in (({"expected_device_id": "dev-2"}, GK), ({}, GK_OTHER),
                       ({}, G.GroupKey("group-1", 1, bytes(32)))):
        try:
            G.decode_view(gk, raw, **kwargs)
        except G.SyncFormatError:
            continue
        raise AssertionError(kwargs)


SIGNER = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))


@given(states(), st.data())
def test_view_signature_rejects_mutation(sts, data):
    raw = G.encode_view(GK, "dev-1", 7, sts, 1000)
    sig = G.sign_view(raw, SIGNER)
    header, _hb, _end = G._read_header(raw)
    assert G.verify_view_signature(sig, raw, header) == SIGNER.public_key().public_bytes_raw()
    pos = data.draw(st.integers(0, len(sig) - 1))
    mutated = bytearray(sig)
    mutated[pos] ^= 1 << data.draw(st.integers(0, 7))
    try:
        G.verify_view_signature(bytes(mutated), raw, header)
    except G.SyncFormatError:
        return
    raise AssertionError("mutated signature accepted")


# ------------------------------------------------------------- pre-auth per-network limit
v4 = st.ip_addresses(v=4)
v6 = st.ip_addresses(v=6)
scope = st.sampled_from(["", "%1", "%eth0", "%25", "%", "%%", "%é"])


@given(st.one_of(st.text(max_size=60), st.from_regex(r"[0-9a-fA-F:.%]{0,45}", fullmatch=True)))
def test_source_prefix_total(text):
    out = T._source_prefix(text)
    assert isinstance(out, str)


@given(v4, scope)
def test_mapped_and_scoped_share_the_ipv4_bucket(addr, sc):
    plain = T._source_prefix(str(addr))
    assert plain == str(ipaddress.ip_network(f"{addr}/24", strict=False))
    assert T._source_prefix(f"::ffff:{addr}") == plain
    assert T._source_prefix(f"::ffff:{addr}{sc}") == plain
    assert T._source_prefix(f"::FFFF:{addr}") == plain


@given(v6, scope)
def test_ipv6_scope_ignored(addr, sc):
    assume(addr.ipv4_mapped is None)
    assert T._source_prefix(f"{addr}{sc}") == T._source_prefix(str(addr))
    assert T._source_prefix(str(addr).upper()) == T._source_prefix(str(addr))


@given(v4, v4)
def test_ipv4_same_bucket_iff_same_24(a, b):
    same = int(a) >> 8 == int(b) >> 8
    assert (T._source_prefix(str(a)) == T._source_prefix(str(b))) == same


class _Sock:
    pass


@given(st.lists(st.tuples(st.sampled_from(["admit", "auth", "release"]),
                          st.one_of(v4.map(str), v4.map(lambda a: f"::ffff:{a}"),
                                    st.sampled_from(["10.0.0.1", "10.0.0.2", "10.0.0.3", "::ffff:10.0.0.4",
                                                     "fe80::1%3", "fe80::2%4", "fe80::1", "junk"])),
                          st.integers(0, 7)), max_size=40))
def test_reserve_inbound_invariants(ops):
    t = T.SyncTransport()
    socks = [_Sock() for _ in range(8)]
    for op, address, index in ops:
        sock = socks[index]
        if op == "admit" and sock not in t._inbound:
            t._reserve_inbound(sock, address)
        elif op == "auth":
            t._inbound_authenticated(sock)
        elif op == "release":
            t._release_inbound(sock)
        assert len(t._inbound) <= T.MAX_INBOUND_CONNECTIONS
        per_prefix: dict[str, int] = {}
        for prefix in t._pre_auth.values():
            per_prefix[prefix] = per_prefix.get(prefix, 0) + 1
        assert all(n <= T.MAX_PRE_AUTH_PER_PREFIX for n in per_prefix.values())
        per_addr: dict[str, int] = {}
        for a in t._inbound.values():
            per_addr[a] = per_addr.get(a, 0) + 1
        assert all(n <= T.MAX_INBOUND_PER_ADDRESS for n in per_addr.values())
        assert set(t._pre_auth) <= set(t._inbound)
