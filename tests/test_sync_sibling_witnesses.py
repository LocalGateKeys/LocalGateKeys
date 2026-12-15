"""Production runner coverage for exact, device-local live-clash witnesses."""
from __future__ import annotations

import copy
import itertools
import time

import pytest

from localvault.sync.engine import ItemState, MergeOutcome, _content_digest, conflict_copy_id
from localvault.sync.group import View
from localvault.sync.runner import _combine, run_merge
from localvault.sync.vault_bridge import apply, local_view
from localvault.sync.vault_bridge_siblings import load
from localvault.vault import create_vault, unlock_vault

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
MASTER = "synthetic sibling test"


class Lease:
    def check(self) -> None:
        pass


def _snapshots(tmp_path):
    seed = create_vault(tmp_path / "seed.json", MASTER, kdf_overrides=KDF)
    iid = seed.upsert_web(origin="https://example.com", username="me", password="base")
    now = int(time.time())
    base = local_view(seed, Lease(), device_id="A", now=now)[iid].item
    a, c = copy.deepcopy(base), copy.deepcopy(base)
    a["record"]["password"] = "independent"
    a["record"]["updated_at"] = a["updated_at"] = now
    c["record"]["password"] = "other"
    c["record"]["updated_at"] = c["updated_at"] = now + 1
    states = {
        "a": ItemState(iid, {"A": 1, "D": 1}, False, None, a),
        "b": ItemState(iid, {"A": 1, "B": 2}, True, now, None),
        "c": ItemState(iid, {"A": 1, "B": 1}, False, None, c),
    }
    return iid, now, states


def _view(name, state):
    return View({"device_id": name}, (state,))


@pytest.mark.parametrize("order", list(itertools.permutations("abc")))
@pytest.mark.parametrize("restart", [False, True])
def test_three_device_live_clash_delete(tmp_path, order, restart):
    iid, now, states = _snapshots(tmp_path)
    path = tmp_path / "receiver.json"
    session = create_vault(path, MASTER, kdf_overrides=KDF)
    first, *rest = order
    initial = states[first]
    outcome = (MergeOutcome((), (initial,), (), ()) if initial.deleted
               else MergeOutcome((initial,), (), (), ()))
    apply(session, Lease(), outcome, device_id="receiver", now=now)
    for name in rest:
        if restart:
            session = unlock_vault(path, MASTER)
        report = run_merge(session, Lease(), device_id="receiver", views=[_view(name, states[name])], now=now)
        assert not report.issues
    final = local_view(session, Lease(), device_id="receiver", now=now)
    for extra in set(final) - {iid}:
        assert extra == conflict_copy_id(iid, _content_digest(states["a"].item))
        assert not final[extra].deleted
        assert final[extra].item["record"]["password"] == "independent"
        assert final[extra].item["record"]["label"].endswith(" (sync conflict)")
    assert len(final) <= 2
    assert final[iid].item["record"]["password"] == "independent"
    assert final[iid].vv == {"A": 1, "B": 2, "D": 1}


@pytest.mark.parametrize("order", list(itertools.permutations("abc")))
def test_three_device_live_clash_delete_one_batch(tmp_path, order):
    iid, now, states = _snapshots(tmp_path)
    session = create_vault(tmp_path / "receiver.json", MASTER, kdf_overrides=KDF)
    views = [_view(f"peer-{n}", states[name]) for n, name in enumerate(order)]
    report = run_merge(session, Lease(), device_id="receiver", views=views, now=now)
    assert not report.issues
    final = local_view(session, Lease(), device_id="receiver", now=now)
    assert final[iid].item["record"]["password"] == "independent"
    assert final[iid].vv == {"A": 1, "B": 2, "D": 1}
    assert set(final) == {iid}


def test_witness_invalidated_on_copy_edit(tmp_path):
    iid, now, states = _snapshots(tmp_path)
    session = create_vault(tmp_path / "receiver.json", MASTER, kdf_overrides=KDF)
    apply(session, Lease(), MergeOutcome((states["a"],), (), (), ()), device_id="receiver", now=now)
    report = run_merge(session, Lease(), device_id="receiver", views=[_view("c", states["c"])], now=now)
    assert not report.issues
    witnesses = load(session._payload)
    assert iid in witnesses
    copy_id = witnesses[iid]["copy_id"]
    session.update_entry_fields(copy_id, password="changed locally")
    assert not load(session._payload)
    report = run_merge(session, Lease(), device_id="receiver", views=[_view("b", states["b"])], now=now)
    assert not report.issues
    assert local_view(session, Lease(), device_id="receiver", now=now)[iid].item["record"]["password"] == "other"


def test_later_peer_copy_change_prevents_new_witness(tmp_path):
    iid, _now, states = _snapshots(tmp_path)
    cid = conflict_copy_id(iid, _content_digest(states["a"].item))
    changed = copy.deepcopy(states["a"].item)
    changed["id"] = cid
    changed["record"]["password"] = "changed copy"
    copy_state = ItemState(cid, {"A": 1, "D": 2}, False, None, changed)
    witnesses = []
    _combine({iid: states["a"]}, [_view("c", states["c"]), _view("d", copy_state)], [],
             sibling_witnesses=witnesses)
    assert not witnesses


def test_share_witness_is_scoped_and_forgotten_on_leave(tmp_path, monkeypatch):
    from test_vault_bridge_shared import Pair, note

    from localvault import licensing
    from localvault.sync.vault_bridge_documents import forget_share_meta

    monkeypatch.setattr(licensing, "item_limit", lambda st=None: None)
    pair = Pair(tmp_path)
    iid = note(pair.owner, "Shared", "base", [pair.cid])
    base = pair.view(pair.owner)[iid].item
    a, c = copy.deepcopy(base), copy.deepcopy(base)
    a["record"]["payload"]["body"] = "independent"
    c["record"]["payload"]["body"] = "other"
    c["record"]["updated_at"] = c["updated_at"] = a["updated_at"] + 1
    first = ItemState(iid, {"A": 1, "D": 1}, False, None, a)
    second = ItemState(iid, {"A": 1, "B": 1}, False, None, c)
    apply(pair.member, Lease(), MergeOutcome((first,), (), (), ()), device_id=pair.member_dev,
          now=int(time.time()), collection_id=pair.cid)
    report = run_merge(pair.member, Lease(), device_id=pair.member_dev, views=[_view("c", second)],
                       now=int(time.time()), collection_id=pair.cid)
    assert not report.issues
    assert iid in load(pair.member._payload, pair.cid)
    assert not load(pair.member._payload)
    payload = copy.deepcopy(pair.member._payload)
    forget_share_meta(payload, pair.cid)
    assert not load(payload, pair.cid)


@pytest.mark.parametrize("change", ["original-edit", "original-delete", "copy-delete"])
def test_witness_invalidated_on_local_changes(tmp_path, change):
    iid, now, states = _snapshots(tmp_path)
    session = create_vault(tmp_path / "receiver.json", MASTER, kdf_overrides=KDF)
    apply(session, Lease(), MergeOutcome((states["a"],), (), (), ()), device_id="receiver", now=now)
    run_merge(session, Lease(), device_id="receiver", views=[_view("c", states["c"])], now=now)
    witness = load(session._payload)[iid]
    if change == "original-edit":
        session.update_entry_fields(iid, password="changed locally")
    else:
        session.delete(iid if change == "original-delete" else witness["copy_id"])
    assert not load(session._payload)


@pytest.mark.parametrize("damage", ["missing", "extra-row", "bad-vector", "bad-payload"])
def test_missing_or_malformed_witness_never_promotes(tmp_path, damage):
    iid, now, states = _snapshots(tmp_path)
    session = create_vault(tmp_path / "receiver.json", MASTER, kdf_overrides=KDF)
    apply(session, Lease(), MergeOutcome((states["a"],), (), (), ()), device_id="receiver", now=now)
    run_merge(session, Lease(), device_id="receiver", views=[_view("c", states["c"])], now=now)
    store = session._payload["sync_siblings"]["items"]
    if damage == "missing":
        store.pop(iid)
    elif damage == "extra-row":
        store[iid].append(copy.deepcopy(store[iid][0]))
    elif damage == "bad-vector":
        store[iid][0]["loser_vv"] = {"A": -1}
    else:
        store[iid][0]["loser_item"]["record"]["password"] = "tampered"
    assert not load(session._payload)
    report = run_merge(session, Lease(), device_id="receiver", views=[_view("b", states["b"])], now=now)
    assert not report.issues
    assert local_view(session, Lease(), device_id="receiver", now=now)[iid].item["record"]["password"] == "other"


def test_witness_age_rejects_future_and_expired_entries(tmp_path):
    iid, now, states = _snapshots(tmp_path)
    session = create_vault(tmp_path / "receiver.json", MASTER, kdf_overrides=KDF)
    apply(session, Lease(), MergeOutcome((states["a"],), (), (), ()), device_id="receiver", now=now)
    run_merge(session, Lease(), device_id="receiver", views=[_view("c", states["c"])], now=now)
    assert iid in load(session._payload, now=now)
    assert not load(session._payload, now=now - 1)
    assert not load(session._payload, now=now + 90 * 86400 + 1)
