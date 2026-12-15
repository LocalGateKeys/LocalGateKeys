"""Seeded random convergence of field merge (contract 2026-12-01, F6 and F10).

2 to 4 simulated devices hold engine states, a base store each (``vault_bridge_bases``) and a published
folder file each.  In random order they edit units of the same logins, delete, create, sync over Wi-Fi
(both sides merge the other's view) and through the folder (fold every other file, then publish), lose
bases to pruning, restore an old backup (states and bases roll back, then catch up from every peer before
the next edit), and one device may join late with no bases and its own copy of the seed items.  Some
devices run the old rule: a kept copy of the pre-2026-12 ``engine.merge`` and runner fold, no bases.

After the random steps, quiet rounds run until nothing changes.  Asserted:

* convergence: every device holds byte-identical states (vector, deleted, deleted_at, item);
* no ping-pong: one more full round after convergence changes nothing, within ``MAX_QUIET_ROUNDS``;
* no silent loss: every value an edit wrote, unless a causally later edit of the same unit (or a delete
  of the item) replaced it, is in the final item or in a conflict copy of it.

The normal suite runs ``FAST_RUNS`` seeds; the ``fuzz`` marker test runs ``LGK_FUZZ_ITERATIONS // 10``.
"""
from __future__ import annotations

import copy
import os
import random
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, cast

import pytest

from localvault.sync import vault_bridge_bases as vbb
from localvault.sync.engine import (
    EngineError,
    ItemState,
    MergeOutcome,
    _content_digest,
    _identical,
    _max_vv,
    _rank,
    _with_vv,
    bump,
    compare,
    conflict_copy_id,
)
from localvault.sync.group import View
from localvault.sync.runner import _combine
from localvault.updates import canonical_json

FAST_RUNS = 40
FAST_STEPS = 45
FUZZ_RUNS = max(20, int(os.environ.get("LGK_FUZZ_ITERATIONS", "2000")) // 10)
FUZZ_STEPS = 90
MAX_QUIET_ROUNDS = 4


# --- the old rule: a kept copy of today's (pre-2026-12) merge and fold ------------------------------------


def _old_merge(local: Mapping[str, ItemState], remote: Iterable[ItemState]) -> MergeOutcome:
    remote_list = list(remote)
    seen = {r.item_id for r in remote_list}
    upserts: list[ItemState] = []
    deletes: list[ItemState] = []
    conflicts: list[tuple[ItemState, ItemState]] = []
    copies: list[ItemState] = []
    for r in sorted(remote_list, key=lambda s: s.item_id):
        loc = local.get(r.item_id)
        if loc is None:
            (deletes if r.deleted else upserts).append(r)
            continue
        rel = compare(loc.vv, r.vv)
        if rel == "a":
            continue
        if rel == "b":
            (deletes if r.deleted else upserts).append(r)
            continue
        merged = _max_vv(loc.vv, r.vv)
        if loc.deleted and r.deleted:
            stamps = [t for t in (loc.deleted_at, r.deleted_at) if t is not None]
            at = max(stamps) if stamps else None
            if rel != "equal" or at != loc.deleted_at:
                deletes.append(_with_vv(r, merged, at))
            continue
        if rel == "equal" and _identical(loc, r):
            continue
        if _identical(loc, r):
            upserts.append(_with_vv(r, merged, None))
        elif loc.deleted or r.deleted:
            live = r if r.deleted is False else loc
            if live is r or rel != "equal":
                upserts.append(_with_vv(live, merged, None))
                conflicts.append((loc, r))
        else:
            win, lose = (r, loc) if _rank(r) > _rank(loc) else (loc, r)
            changed = win is r or rel != "equal"
            if changed:
                upserts.append(_with_vv(win, merged, None))
            lose_item = cast("dict[str, Any]", lose.item)
            cid = conflict_copy_id(r.item_id, _content_digest(lose_item))
            if cid not in local and cid not in seen:
                body = {k: v for k, v in lose_item.items() if k != "id"}
                copies.append(ItemState(cid, dict(lose.vv), False, None, {**body, "id": cid}))
                changed = True
            if changed:
                conflicts.append((loc, r))
    return MergeOutcome(tuple(upserts), tuple(deletes), tuple(conflicts), tuple(copies))


def _old_fold(local: Mapping[str, ItemState], views: list[View]) -> MergeOutcome:
    working: dict[str, ItemState] = dict(local)
    pending: set[str] = set()
    conflicts: list[tuple[ItemState, ItemState]] = []
    for view in views:
        trial, trial_pending = dict(working), set(pending)
        for item_id in {s.item_id for s in view.states} & trial_pending:
            del trial[item_id]
            trial_pending.discard(item_id)
        try:
            out = _old_merge(trial, view.states)
        except EngineError:
            continue
        for state in (*out.upserts, *out.deletes):
            trial[state.item_id] = state
            trial_pending.discard(state.item_id)
        for state in out.copies:
            trial[state.item_id] = state
            trial_pending.add(state.item_id)
        working, pending = trial, trial_pending
        conflicts.extend(out.conflicts)
    changed = [working[i] for i in sorted(working) if local.get(i) != working[i]]
    return MergeOutcome(tuple(s for s in changed if not s.deleted and s.item_id not in pending),
                        tuple(s for s in changed if s.deleted), tuple(conflicts),
                        tuple(s for s in changed if s.item_id in pending))


# --- devices --------------------------------------------------------------------------------------------


@dataclass
class Device:
    dev: str
    new_rule: bool
    states: dict[str, ItemState] = field(default_factory=dict)
    store: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    active: bool = True
    snapshot: tuple[dict[str, ItemState], dict[str, list[dict[str, Any]]]] | None = None
    skew: int = 0
    #: Restored and a peer's witness showed it (``vault-rollback``): today's rule only, no edits, until the
    #: user acknowledges (``acknowledge``), which the simulation does after a catch-up from every peer.
    suspect: bool = False


@dataclass(frozen=True)
class Event:
    item_id: str
    unit: tuple[str, ...]  # ("DELETE",) for a delete
    value: Any  # REMOVED for a removal (supersedes, never checked)
    author: str
    vv: dict[str, int]


REMOVED = object()
#: Toggles are edited (they exercise the merge) but not checked: a two-valued unit cannot tell "set back"
#: from "unchanged", so a concurrent toggle that lands on the base value merges as no change (F4.5, by
#: design of any three-way merge).  Every other edit writes a fresh value, so the check is exact for them.
TWO_VALUED = frozenset({("favorite",), ("ai",)})


def _seed_item(item_id: str, n: int, stamp: int) -> dict[str, Any]:
    record = {"id": item_id, "kind": "web", "created_at": 1000, "updated_at": stamp, "label": f"Site {n}",
              "username": "u-" + item_id, "password": "p0", "notes": "", "tags": [], "favorite": False,
              "password_history": [], "custom_fields": [], "policy": {"fill": "click"},
              "scope": {"origin": f"https://s{n}.example"}}
    return {"ns": "entry", "schema": 1, "updated_at": stamp, "record": record}


class Sim:
    def __init__(self, seed: int, steps: int) -> None:
        self.rng = random.Random(seed)  # noqa: S311 - a seeded test sequence, not a secret
        self.seed = seed
        self.steps = steps
        self.clock = 2000
        self.counter = 0
        self.events: list[Event] = []
        self.files: dict[str, tuple[ItemState, ...]] = {}
        n = self.rng.randint(2, 4)
        self.devices = [Device(f"dev{i}", self.rng.random() < 0.7, skew=self.rng.randint(-3, 3)) for i in range(n)]
        if all(not d.new_rule for d in self.devices):
            self.devices[0].new_rule = True
        self.late = self.devices[-1] if n >= 3 and self.rng.random() < 0.5 else None
        if self.late is not None:
            self.late.active = False
        self.ids = [f"item-{i}" for i in range(self.rng.randint(1, 3))]
        first = self.devices[0]
        for k, item_id in enumerate(self.ids):
            first.states[item_id] = ItemState(item_id, {first.dev: 1}, False, None, _seed_item(item_id, k, 1500))
        self.merged = 0
        self.copies = 0

    # ---- helpers
    def tick(self, d: Device) -> int:
        self.clock += 1
        return max(1, self.clock + d.skew)

    def now(self) -> int:
        return self.clock * 60

    def active(self) -> list[Device]:
        return [d for d in self.devices if d.active]

    def change(self, d: Device, state: ItemState) -> None:
        old = d.states.get(state.item_id)
        if d.new_rule and old is not None and not old.deleted and old != state:
            vbb.remember(d.store, old.item_id, cast("dict[str, Any]", old.item), old.vv, self.now())  # R1 / R2
        d.states[state.item_id] = state

    def prune(self, d: Device) -> None:
        vbb.prune(d.store, self.now(), lambda i: i in d.states and not d.states[i].deleted)

    # ---- operations
    def edit(self, d: Device) -> None:
        live = [i for i in self.ids if i in d.states and not d.states[i].deleted]
        if not live:
            return
        item_id = self.rng.choice(live)
        old = d.states[item_id]
        wrapper = copy.deepcopy(cast("dict[str, Any]", old.item))
        rec = wrapper["record"]
        stamp = self.tick(d)
        vv = bump(old.vv, d.dev)
        written: list[tuple[tuple[str, ...], Any]] = []
        for kind in self.rng.sample(["label", "password", "notes", "tag", "untag", "field", "unfield", "fill",
                                     "ai", "origin", "favorite"], self.rng.randint(1, 2)):
            self.counter += 1
            n = self.counter
            if kind == "label":
                rec["label"] = f"label-{n}"
                written.append((("label",), rec["label"]))
            elif kind == "password":
                rec["password_history"] = [{"changed_at": stamp, "password": rec["password"]},
                                           *rec["password_history"]][:10]
                rec["password"] = f"pw-{n}"
                written.append((("password",), rec["password"]))
            elif kind == "notes":
                rec["notes"] = f"note-{n}"
                written.append((("notes",), rec["notes"]))
            elif kind == "tag":
                rec["tags"] = [*rec["tags"], f"t{n}"]
                written.append((("tag", f"t{n}"), True))
            elif kind == "untag" and rec["tags"]:
                gone = self.rng.choice(rec["tags"])
                rec["tags"] = [t for t in rec["tags"] if t != gone]
                written.append((("tag", gone), REMOVED))
            elif kind == "field":
                name = self.rng.choice(["PIN", "Door", "Code"])
                rows = [r for r in rec["custom_fields"] if r["name"] != name]
                rec["custom_fields"] = [*rows, {"name": name, "value": f"v{n}"}]
                written.append((("field", name), f"v{n}"))
            elif kind == "unfield" and rec["custom_fields"]:
                name = self.rng.choice(rec["custom_fields"])["name"]
                rec["custom_fields"] = [r for r in rec["custom_fields"] if r["name"] != name]
                written.append((("field", name), REMOVED))
            elif kind == "fill":
                rec["policy"] = {**rec["policy"], "fill": f"f{n}"}
                written.append((("fill",), rec["policy"]["fill"]))
            elif kind == "ai":
                rec["scope"] = {**rec["scope"], "ai_agents": not rec["scope"].get("ai_agents", False)}
                written.append((("ai",), rec["scope"]["ai_agents"]))
            elif kind == "origin":
                rec["scope"] = {**rec["scope"], "origin": f"https://o{n}.example"}
                written.append((("origin",), rec["scope"]["origin"]))
            elif kind == "favorite":
                rec["favorite"] = not rec["favorite"]
                written.append((("favorite",), rec["favorite"]))
        if not written:
            return
        rec["updated_at"] = wrapper["updated_at"] = stamp
        self.change(d, ItemState(item_id, vv, False, None, wrapper))
        for unit, value in dict(written).items():  # a later write of the same unit in this edit wins
            self.events.append(Event(item_id, unit, value, d.dev, vv))

    def delete(self, d: Device) -> None:
        live = [i for i in self.ids if i in d.states and not d.states[i].deleted]
        if not live or self.rng.random() < 0.6:
            return
        item_id = self.rng.choice(live)
        vv = bump(d.states[item_id].vv, d.dev)
        self.change(d, ItemState(item_id, vv, True, self.tick(d), None))
        self.prune(d)
        self.events.append(Event(item_id, ("DELETE",), REMOVED, d.dev, vv))

    def create(self, d: Device) -> None:
        item_id = f"item-{len(self.ids)}"
        self.ids.append(item_id)
        d.states[item_id] = ItemState(item_id, {d.dev: 1}, False, None,
                                      _seed_item(item_id, len(self.ids), self.tick(d)))

    def fold(self, d: Device, views: list[View]) -> None:
        if not views:
            return
        if d.new_rule and not d.suspect:
            outcome, _origin, _used = _combine(dict(d.states), views, [], bases=vbb.candidates(d.store),
                                               device_id=d.dev)
        else:
            outcome = _old_fold(dict(d.states), views)
        for state in (*outcome.upserts, *outcome.deletes, *outcome.copies):
            self.change(d, state)
        self.merged += len(outcome.merged)
        self.copies += len(outcome.copies)
        if d.new_rule and not d.suspect:
            for loc, remote in (*outcome.conflicts, *outcome.merged):  # R3
                for side in (loc, remote):
                    if not side.deleted:
                        vbb.remember(d.store, side.item_id, cast("dict[str, Any]", side.item), side.vv, self.now())
            self.prune(d)

    def view(self, d: Device) -> View:
        return View({"device_id": d.dev}, tuple(d.states[i] for i in sorted(d.states)))

    def wifi(self, a: Device, b: Device) -> None:
        va, vb_ = self.view(a), self.view(b)
        self.fold(a, [vb_])
        self.fold(b, [va])

    def folder(self, d: Device) -> None:
        views = [View({"device_id": dev}, states) for dev, states in sorted(self.files.items()) if dev != d.dev]
        self.fold(d, views)
        self.files[d.dev] = self.view(d).states

    def lose_bases(self, d: Device) -> None:
        for item_id in list(d.store):
            if self.rng.random() < 0.5:
                del d.store[item_id]

    def restore(self, d: Device) -> None:
        if d.snapshot is None:
            return
        d.states, d.store = copy.deepcopy(d.snapshot)
        # Edits nobody holds any more were undone by the restore itself, not by sync.
        self.events = [e for e in self.events if any(
            (s := o.states.get(e.item_id)) is not None and s.vv.get(e.author, 0) >= e.vv[e.author]
            for o in self.active())]
        self.files[d.dev] = self.view(d).states  # its next folder run replaces its own file
        if self.rng.random() < 0.5:
            # A peer's witness reports the rollback (run_merge: field merge off), syncs go on with
            # today's rule and local edits wait until the user acknowledges it after a catch-up.
            d.suspect = True
        else:
            # Not reported (yet): the device catches up from every peer before its next edit, with field
            # merge on; the runner's rolled-back guard keeps the merge from reusing a published counter.
            self.fold(d, [self.view(o) for o in self.active() if o is not d])
            self.files[d.dev] = self.view(d).states

    def acknowledge(self, d: Device) -> None:
        self.fold(d, [self.view(o) for o in self.active() if o is not d])
        d.suspect = False
        self.files[d.dev] = self.view(d).states

    def join_late(self) -> None:
        d = self.late
        assert d is not None
        d.active = True
        for k, item_id in enumerate(self.ids[:2]):
            if self.rng.random() < 0.5:  # the same source item, restamped by an import on this device
                d.states[item_id] = ItemState(item_id, {d.dev: 1}, False, None,
                                              _seed_item(item_id, k, 1500 + self.rng.randint(0, 9)))

    def step(self) -> None:
        if self.late is not None and not self.late.active and self.rng.random() < 0.08:
            self.join_late()
        devs = self.active()
        d = self.rng.choice(devs)
        roll = self.rng.random()
        if d.suspect and roll < 0.46:
            if self.rng.random() < 0.3:
                self.acknowledge(d)
        elif roll < 0.38:
            self.edit(d)
        elif roll < 0.43:
            self.delete(d)
        elif roll < 0.46:
            self.create(d)
        elif roll < 0.66 and len(devs) > 1:
            self.wifi(d, self.rng.choice([o for o in devs if o is not d]))
        elif roll < 0.86:
            self.folder(d)
        elif roll < 0.91:
            self.lose_bases(d)
        elif roll < 0.95:
            d.snapshot = copy.deepcopy((d.states, d.store))
        else:
            self.restore(d)

    # ---- the end
    def fingerprint(self, d: Device) -> dict[str, tuple[Any, ...]]:
        return {i: (tuple(sorted(s.vv.items())), s.deleted, s.deleted_at,
                    canonical_json(s.item) if s.item is not None else None) for i, s in d.states.items()}

    def full_round(self) -> None:
        devs = self.active()
        for d in devs:
            self.folder(d)
        for i, a in enumerate(devs):
            for b in devs[i + 1:]:
                self.wifi(a, b)

    def run(self) -> int:
        for _ in range(self.steps):
            self.step()
        if self.late is not None and not self.late.active:
            self.join_late()
        for d in self.devices:
            d.skew = 0
            if d.suspect:
                self.acknowledge(d)
        for rounds in range(1, MAX_QUIET_ROUNDS + 1):
            self.full_round()
            prints = [self.fingerprint(d) for d in self.devices]
            if all(p == prints[0] for p in prints):
                self.full_round()  # no ping-pong: nothing moves any more
                assert [self.fingerprint(d) for d in self.devices] == prints, f"seed {self.seed}: ping-pong"
                return rounds
        raise AssertionError(f"seed {self.seed}: no convergence in {MAX_QUIET_ROUNDS} quiet rounds")

    def check_no_silent_loss(self) -> None:
        final = self.devices[0].states
        for e in self.events:
            if e.value is REMOVED or e.unit in TWO_VALUED:
                continue
            if any(o.item_id == e.item_id and o.unit in (e.unit, ("DELETE",)) and compare(o.vv, e.vv) == "a"
                   for o in self.events):
                continue  # a causally later edit of the unit (or a delete) replaced it
            holders = [s.item["record"] for s in final.values()
                       if not s.deleted and s.item["record"].get("username") == "u-" + e.item_id]
            assert any(_holds(r, e) for r in holders), (
                f"seed {self.seed}: {e.unit}={e.value!r} by {e.author} at {e.vv} on {e.item_id} lost")


def _holds(record: Mapping[str, Any], e: Event) -> bool:
    kind = e.unit[0]
    if kind == "tag":
        return e.unit[1] in record.get("tags", [])
    if kind == "field":
        return {"name": e.unit[1], "value": e.value} in record.get("custom_fields", [])
    if kind == "fill":
        return record.get("policy", {}).get("fill") == e.value
    if kind == "ai":
        return record.get("scope", {}).get("ai_agents", False) == e.value
    if kind == "origin":
        return record.get("scope", {}).get("origin") == e.value
    return record.get(kind) == e.value


def _run(seed: int, steps: int) -> Sim:
    sim = Sim(seed, steps)
    sim.run()
    sim.check_no_silent_loss()
    return sim


def test_random_devices_converge_without_silent_loss():
    merged = copies = 0
    for seed in range(FAST_RUNS):
        sim = _run(seed, FAST_STEPS)
        merged += sim.merged
        copies += sim.copies
    assert merged > 0  # the runs do exercise field merge
    assert copies > 0  # ...and the conflict-copy path for clashes the field merge cannot settle


@pytest.mark.fuzz
def test_random_devices_converge_without_silent_loss_fuzz():
    for seed in range(1000, 1000 + FUZZ_RUNS):
        _run(seed, FUZZ_STEPS)


def test_the_kept_old_rule_is_todays_merge_without_bases():
    from localvault.sync.engine import merge

    for seed in range(30):
        sim = Sim(seed, 25)
        for _ in range(25):
            sim.step()
        a, b = sim.devices[0], sim.devices[1]
        assert _old_merge(a.states, list(b.states.values())) == merge(a.states, list(b.states.values()))


def test_two_contents_under_one_vector_make_no_base():
    """Spec R2 defence: a store or fold that saw two contents at the meet never field-merges."""
    from localvault.sync.engine import merge

    base_a, base_b = _seed_item("item-0", 0, 1500), _seed_item("item-0", 0, 1501)
    base_b["record"]["notes"] = "other content at the same vector"
    loc = copy.deepcopy(base_a)
    loc["record"]["label"] = "L"
    rem = copy.deepcopy(base_a)
    rem["record"]["password"] = "R"
    rem["updated_at"] = rem["record"]["updated_at"] = 1600
    meet_vv = {"dev0": 1, "dev1": 1}
    out = merge({"item-0": ItemState("item-0", {"dev0": 2, "dev1": 1}, False, None, loc)},
                [ItemState("item-0", {"dev0": 1, "dev1": 2}, False, None, rem)],
                bases={"item-0": [(meet_vv, base_a), (meet_vv, base_b)]}, device_id="dev0")
    assert out.merged == () and len(out.copies) == 1  # today's rule


def _login(label: str, *, tags=(), password="p0", stamp=1500) -> dict[str, Any]:  # noqa: S107 - test data
    w = _seed_item("item-0", 0, stamp)
    w["record"].update(label=label, tags=list(tags), password=password)
    return w


def test_a_rolled_back_device_never_reuses_a_published_counter():
    """Restored dev0 folds dev1 (no trace of its lost edit) then dev2 (holds it): the lost edit survives.

    Without the runner's rolled-back guard the first merge bumps dev0 to 2, the counter of the lost edit
    dev2 holds, and dev2's version then looks dominated and is dropped.
    """
    base = _login("Site 0")
    restored = ItemState("item-0", {"dev0": 1, "dev1": 4, "dev2": 1}, False, None, _login("Mine", stamp=1600))
    from_dev1 = ItemState("item-0", {"dev1": 5, "dev2": 2}, False, None, _login("Site 0", password="new", stamp=1700))
    from_dev2 = ItemState("item-0", {"dev0": 2, "dev1": 4, "dev2": 2}, False, None,
                          _login("Mine", tags=["lost-edit"], stamp=1800))
    views = [View({"device_id": "dev1"}, (from_dev1,)), View({"device_id": "dev2"}, (from_dev2,))]
    outcome, _origin, _used = _combine({"item-0": restored}, views, [],
                                       bases={"item-0": [({"dev1": 4, "dev2": 1}, base)]}, device_id="dev0")
    held = [s.item["record"] for s in (*outcome.upserts, *outcome.copies) if not s.deleted]
    assert any("lost-edit" in r["tags"] for r in held)
    assert outcome.merged == ()  # today's rule for this id in this run
