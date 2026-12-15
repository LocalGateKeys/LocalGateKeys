# ruff: noqa: F811 - pytest fixtures imported from other test modules are used as parameters
"""Field merge with real vaults (contract 2026-12-01, F10 and F11).

Two (or three) vaults in ``tmp_path`` (data folder isolated by ``tests/conftest.py``): folder and Wi-Fi sync,
the base store hooks R1/R2/R3, what drops bases, a corrupted store, typed items, a share group, the
phone-restore preview, the rollback gate, and F11 R1: no publisher ever seals two contents under one vector.
"""
from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest
import test_sync_folder_transport as folder_tests
from test_folder_sync_shared import Share, items, pro  # noqa: F401 - fixture
from test_sync_folder_transport import kinds, root  # noqa: F401 - fixture
from test_sync_lan import _group_ab, devs  # noqa: F401 - fixture
from test_sync_vault_bridge import NOW, FakeLease, _vault

from localvault.item_service import ItemService
from localvault.phone_backup import read_phone_backup, write_phone_backup
from localvault.sync import folder_transport_sync as fts
from localvault.sync import lan_sync_serve, runner
from localvault.sync import vault_bridge_bases as vbb
from localvault.sync.group import View
from localvault.sync.phone_restore import plan_restore, restore
from localvault.sync.service_adapters import reset_sync
from localvault.sync.vault_bridge import BridgeError, local_view, save_sync_state
from localvault.sync.vault_bridge_documents import forget_share_meta
from localvault.updates import canonical_json

A, B = "pc-a", "pc-b"


@pytest.fixture
def lease() -> FakeLease:
    return FakeLease()


def _pull(dst, dst_id: str, src, src_id: str, lease, *, field: bool = True) -> runner.RunReport:
    """*dst* runs one sync with *src*'s published view (local_view -> run_merge), as a transport does."""
    states = tuple(local_view(src, lease, device_id=src_id, now=NOW).values())
    return runner.run_merge(dst, lease, device_id=dst_id, views=[View({"device_id": src_id}, states)], now=NOW,
                            known_devices=[src_id], field_merge=field)


def _both(a, b, lease, *, field_a: bool = True, field_b: bool = True) -> list[runner.RunReport]:
    return [_pull(a, A, b, B, lease, field=field_a), _pull(b, B, a, A, lease, field=field_b)]


def _entries(session) -> list[dict[str, Any]]:
    return sorted(session._payload["entries"], key=lambda e: e["id"])


def _entry(session, entry_id: str) -> dict[str, Any]:
    return next(e for e in session._payload["entries"] if e["id"] == entry_id)


def _same(a, b) -> bool:
    """The two vaults publish the same synced content for every id (local-only fields aside)."""
    lease = FakeLease()

    def view(session, dev):
        return {i: (s.deleted, canonical_json(s.item) if s.item is not None else None)
                for i, s in local_view(session, lease, device_id=dev, now=NOW).items()}

    return view(a, A) == view(b, B)


def _synced_pair(tmp_path: Path, lease):
    a, b = _vault(tmp_path, "a"), _vault(tmp_path, "b")
    entry_id = a.upsert_web(origin="https://bank.example.com", username="sam", password="Maple-Orbit-7731",
                            label="Bank")
    _both(a, b, lease)
    _both(a, b, lease)
    return a, b, entry_id


def _store(session, scope=None) -> dict[str, list[dict[str, Any]]]:
    return vbb.load_items(session._payload, scope)


def _meta_vv(session, entry_id: str) -> dict[str, int]:
    return dict(session._payload["sync_meta"]["items"][entry_id]["vv"])


# --- the folder, case 1 and the rollback gate -----------------------------------------------------------


def test_folder_two_vaults_case_1_merges_without_a_copy(tmp_path: Path, root: Path) -> None:
    a, b = folder_tests._group(tmp_path, root, n=2)
    entry_id = folder_tests._web(a, "bank")
    for _ in range(2):
        folder_tests._round([a, b])
    a.session.update_entry_fields(entry_id, password="Cedar-Lamp-0912")
    b.session.set_entry_extras(entry_id, notes="Security questions are in the safe.")
    reports = folder_tests._round([a, b]) + folder_tests._round([a, b])
    assert all(kinds(r) == [] for r in reports)
    assert sum(r.conflicts for r in reports) == 0 and sum(r.merged for r in reports) == 1
    for d in (a, b):
        (entry,) = d.session._payload["entries"]
        assert entry["password"] == "Cedar-Lamp-0912" and entry["notes"] == "Security questions are in the safe."
    views = [local_view(d.session, d.lease, device_id=d.device_id, now=folder_tests.NOW)[entry_id] for d in (a, b)]
    assert views[0].vv == views[1].vv and canonical_json(views[0].item) == canonical_json(views[1].item)


def test_folder_rollback_suspected_turns_field_merge_off(tmp_path: Path, root: Path) -> None:
    a, b = folder_tests._group(tmp_path, root, n=2)
    entry_id = folder_tests._web(a, "bank")
    for _ in range(2):
        folder_tests._round([a, b])
    save_sync_state(b.session, dataclasses.replace(b.state, rollback_suspected=7))
    a.session.update_entry_fields(entry_id, password="Cedar-Lamp-0912")
    b.session.set_entry_extras(entry_id, notes="n")
    a.sync()
    report = b.sync()
    assert report.merged == 0 and report.conflicts == 1  # today's rule: winner and a copy
    assert len(b.session._payload["entries"]) == 2


# --- clash, old-rule peer, R1/R2/R3 -----------------------------------------------------------------------


def test_clash_keeps_the_losers_other_change_and_makes_a_copy(tmp_path: Path, lease) -> None:
    a, b, entry_id = _synced_pair(tmp_path, lease)
    a.update_entry_fields(entry_id, password="from-a-1234")
    a.set_entry_extras(entry_id, notes="note from a")
    b.update_entry_fields(entry_id, password="from-b-5678", label="Bank (b)")
    reports = _both(a, b, lease) + _both(a, b, lease)
    assert sum(r.conflicts for r in reports) >= 1 and sum(r.merged for r in reports) == 0
    assert _same(a, b)
    original = _entry(a, entry_id)
    assert original["notes"] == "note from a" and original["label"] == "Bank (b)"
    copies = [e for e in _entries(a) if e["id"] != entry_id]
    assert len(copies) == 1
    assert {original["password"], copies[0]["password"]} == {"from-a-1234", "from-b-5678"}


def test_an_old_rule_peer_converges_with_one_redundant_copy(tmp_path: Path, lease) -> None:
    a, b, entry_id = _synced_pair(tmp_path, lease)
    a.update_entry_fields(entry_id, password="from-a-1234")
    b.set_entry_extras(entry_id, notes="note from b")
    reports = []
    for _ in range(3):
        reports += _both(a, b, lease, field_b=False)  # B runs the build from before field merge
    assert _same(a, b)
    original = _entry(a, entry_id)
    assert original["password"] == "from-a-1234" and original["notes"] == "note from b"  # F6: A's merge wins
    assert len(_entries(a)) <= 2  # at most the old peer's copy


def test_r1_editor_edit_bulk_tags_and_ai_flag_remember_the_published_version(tmp_path: Path, lease) -> None:
    a, _b, entry_id = _synced_pair(tmp_path, lease)
    changes = [lambda: a.update_entry_fields(entry_id, password="Cedar-Lamp-0912"),
               lambda: a.add_entry_tags(entry_id, ["work"]),
               lambda: a.set_ai_agent_use(entry_id, True)]
    for change in changes:
        local_view(a, lease, device_id=A, now=NOW)  # publish
        published_vv = _meta_vv(a, entry_id)
        before = dict(_entry(a, entry_id))
        change()
        entries = _store(a)[entry_id]
        assert entries[0]["vvs"][0] == published_vv
        record = entries[0]["wrapper"]["record"]
        assert record["password"] == before["password"] and record.get("tags", []) == before.get("tags", [])
    assert len(_store(a)[entry_id]) <= vbb.BASE_MAX_ENTRIES


def test_r2_identical_join_remembers_the_version_at_the_old_vector(tmp_path: Path, lease) -> None:
    a, b, entry_id = _synced_pair(tmp_path, lease)
    a.update_entry_fields(entry_id, password="Same-Value-2026")
    b.update_entry_fields(entry_id, password="Same-Value-2026")
    local_view(a, lease, device_id=A, now=NOW)
    old_vv = _meta_vv(a, entry_id)
    _pull(a, A, b, B, lease)
    assert _meta_vv(a, entry_id) != old_vv  # joined vector, same content
    assert any(old_vv in e["vvs"] for e in _store(a)[entry_id])


def test_r3_remembers_both_sides_of_a_merged_pair(tmp_path: Path, lease) -> None:
    a, b, entry_id = _synced_pair(tmp_path, lease)
    a.update_entry_fields(entry_id, password="Cedar-Lamp-0912")
    b.set_entry_extras(entry_id, notes="n")
    local_vv = dict(local_view(a, lease, device_id=A, now=NOW)[entry_id].vv)
    remote_vv = dict(local_view(b, lease, device_id=B, now=NOW)[entry_id].vv)
    report = _pull(a, A, b, B, lease)
    assert report.merged == 1 and report.conflicts == 0
    vvs = [vv for e in _store(a)[entry_id] for vv in e["vvs"]]
    assert local_vv in vvs and remote_vv in vvs


# --- what drops bases, bounds, a corrupted store ----------------------------------------------------------


def test_trash_purge_reset_and_share_leave_drop_bases(tmp_path: Path, lease) -> None:
    a, b, entry_id = _synced_pair(tmp_path, lease)
    other = a.upsert_web(origin="https://shop.example.com", username="sam", password="Shop-Pass-1234")
    _both(a, b, lease)
    for eid, pw in ((entry_id, "new-pass-1234"), (other, "new-pass-5678")):
        a.update_entry_fields(eid, password=pw)
    assert {entry_id, other} <= set(_store(a))
    a.delete(entry_id)  # to the trash
    assert entry_id not in _store(a) and other in _store(a)
    a.purge_deleted(entry_id)
    assert entry_id not in _store(a)
    assert reset_sync(a, lease)
    assert "sync_bases" not in a._payload and "share_sync_bases" not in a._payload
    payload = {"share_sync_meta": {"cid": {"items": {}}},
               "share_sync_bases": {"cid": {"version": 1, "items": {}}, "other": {"version": 1, "items": {}}}}
    forget_share_meta(payload, "cid")
    assert payload["share_sync_bases"] == {"other": {"version": 1, "items": {}}}


def test_a_corrupted_store_is_dropped_and_sync_still_works(tmp_path: Path, lease) -> None:
    a, b, entry_id = _synced_pair(tmp_path, lease)
    with a.transaction():
        a._require_typed_catalog()["sync_bases"] = {"version": 1, "items": {entry_id: "garbage"}}
    a.update_entry_fields(entry_id, password="Cedar-Lamp-0912")
    b.set_entry_extras(entry_id, notes="n")
    reports = _both(a, b, lease) + _both(a, b, lease)
    assert all(not kinds(r) for r in reports)
    assert _same(a, b)
    raw = a._payload.get("sync_bases")
    assert raw is None or vbb.load_items(a._payload, None) == raw["items"]  # valid again (or gone)


# --- typed items, a share group, the phone-restore preview -------------------------------------------------


def test_typed_note_title_and_body_merge(tmp_path: Path, lease) -> None:
    a, b = _vault(tmp_path, "a"), _vault(tmp_path, "b")
    nid = ItemService(a).create_note("Locker", "Gym locker", fields=[{"name": "PIN", "value": "1111",
                                                                     "hidden": True}])
    _both(a, b, lease)
    _both(a, b, lease)
    ItemService(a).update_item(nid, title="Locker (gym)")
    ItemService(b).update_item(nid, body="Gym locker 42")
    reports = _both(a, b, lease) + _both(a, b, lease)
    assert sum(r.merged for r in reports) == 1 and sum(r.conflicts for r in reports) == 0
    for d in (a, b):
        (item,) = d._payload["items"]
        assert item["title"] == "Locker (gym)" and item["payload"]["body"] == "Gym locker 42"


def test_typed_wifi_schema_2_merges(tmp_path: Path, lease) -> None:
    a, b = _vault(tmp_path, "a"), _vault(tmp_path, "b")
    wid = ItemService(a).create_wifi("Home", ssid="home", password="wifi-pass-1")
    ItemService(a).update_item(wid, fields=[{"name": "Router", "value": "admin", "hidden": False}])
    _both(a, b, lease)
    _both(a, b, lease)
    ItemService(a).update_item(wid, title="Home Wi-Fi")
    ItemService(b).update_item(wid, notes="router in the hall")
    reports = _both(a, b, lease) + _both(a, b, lease)
    assert sum(r.conflicts for r in reports) == 0 and sum(r.merged for r in reports) == 1
    for d in (a, b):
        (item,) = d._payload["items"]
        assert item["title"] == "Home Wi-Fi" and item["payload"]["notes"] == "router in the hall"
    assert local_view(a, lease, device_id=A, now=NOW)[wid].item["schema"] == 2


def test_share_group_merge(tmp_path: Path, pro) -> None:
    s = Share(tmp_path)
    nid = ItemService(s.owner).create_note("Wi-Fi", "family wifi", collection_ids=[s.cid])
    s.join()
    for session in (s.member, s.owner, s.member):
        s.run(session)
    ItemService(s.owner).update_item(nid, title="Family Wi-Fi")
    ItemService(s.member).update_item(nid, body="new family wifi")
    reports = [s.run(x) for x in (s.owner, s.member, s.owner, s.member)]
    assert sum(r.conflicts for r in reports) == 0 and sum(r.merged for r in reports) == 1
    for session in (s.owner, s.member):
        item = items(session)[nid]
        assert item["title"] == "Family Wi-Fi" and item["payload"]["body"] == "new family wifi"
    assert vbb.load_items(s.member._payload, s.cid) or vbb.load_items(s.owner._payload, s.cid)


def test_phone_restore_preview_equals_the_restore(tmp_path: Path, lease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    entry_id = phone.upsert_web(origin="https://bank.example.com", username="sam", password="Maple-Orbit-7731")
    for _ in range(2):
        _pull(desk, "pc", phone, "phone", lease)
        _pull(phone, "phone", desk, "pc", lease)
    phone.update_entry_fields(entry_id, password="Cedar-Lamp-0912")
    desk.set_entry_extras(entry_id, notes="n")
    states = list(local_view(phone, lease, device_id="phone", now=NOW).values())
    data = write_phone_backup(states, password="backup password", device_id="phone", platform="android",
                              app_version="1.0", created_at=NOW, pro_hint=False,
                              kdf={"name": "argon2id", "time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1})
    plan = plan_restore(desk, lease, read_phone_backup(data, "backup password"), now=NOW)
    report = restore(desk, lease, plan, now=NOW)
    assert (plan.new, plan.updated) == (report.new, report.updated) == (0, 1)
    (entry,) = desk._payload["entries"]
    assert entry["password"] == "Cedar-Lamp-0912" and entry["notes"] == "n"


# --- F11 R1: no publisher seals two contents under one vector --------------------------------------------


class Published:
    """Every state a publisher seals, keyed by (group, device, id, vector): one content per key."""

    def __init__(self) -> None:
        self.seen: dict[tuple[Any, ...], bytes] = {}

    def wrap(self, real):
        def encode(gk, device_id, counter, states, *args, **kwargs):
            states = tuple(states)
            for s in states:
                key = (gk.group_id, device_id, s.item_id, tuple(sorted(s.vv.items())))
                body = b"deleted" if s.deleted else canonical_json(s.item)
                assert self.seen.setdefault(key, body) == body, f"two contents under one vector: {key}"
            return real(gk, device_id, counter, states, *args, **kwargs)

        return encode


def _interrupt_once(monkeypatch) -> None:
    real = runner.apply
    calls = {"n": 0}

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise BridgeError("disk full", reason="apply-failed")
        return real(*args, **kwargs)

    monkeypatch.setattr(runner, "apply", flaky)


def test_folder_publishers_never_seal_two_contents_under_one_vector(tmp_path: Path, root: Path,
                                                                    monkeypatch) -> None:
    rec = Published()
    monkeypatch.setattr(fts, "encode_view", rec.wrap(fts.encode_view))
    devs3 = folder_tests._group(tmp_path, root, n=3)
    a, b, c = devs3
    ids = [folder_tests._web(a, name) for name in ("bank", "shop")]
    for _ in range(2):
        folder_tests._round(devs3)
    for n in range(3):
        a.session.update_entry_fields(ids[0], password=f"a-pass-{n}-1234")
        b.session.set_entry_extras(ids[0], notes=f"b note {n}")
        c.session.update_entry_fields(ids[1], label=f"Shop {n}")
        b.session.update_entry_fields(ids[1], label=f"Shop b {n}")  # a clash
        if n == 1:
            _interrupt_once(monkeypatch)  # one run fails after its merge, publishes its old view
        folder_tests._round(devs3)
        a.session.update_entry_fields(ids[0], password=f"a-pass-{n}-5678")  # an edit between two runs
        folder_tests._round([c, b, a])
    for _ in range(3):
        folder_tests._round(devs3)
    labels = [d.labels() for d in devs3]
    assert labels[0] == labels[1] == labels[2]
    assert rec.seen


def test_wifi_initiator_and_responder_never_seal_two_contents_under_one_vector(devs, monkeypatch) -> None:
    rec = Published()
    monkeypatch.setattr(lan_sync_serve, "encode_view", rec.wrap(lan_sync_serve.encode_view))
    a, b = _group_ab(devs)
    eid = a.session.upsert_web(origin="https://bank.example.com", username="me", password="pw-123456",
                               label="Bank")
    a.sync_with(b)
    b.sync_with(a)
    for n in range(3):
        a.session.update_entry_fields(eid, password=f"a-pass-{n}-1234")
        b.session.set_entry_extras(eid, notes=f"b note {n}")
        if n == 1:
            b.session.update_entry_fields(eid, password=f"b-pass-{n}-9999")  # a clash
        a.sync_with(b)
        b.session.add_entry_tags(eid, [f"t{n}"])  # an edit between the two directions
        b.sync_with(a)
    a.sync_with(b)
    b.sync_with(a)
    assert sorted(e["password"] for e in a.session._payload["entries"]) == \
        sorted(e["password"] for e in b.session._payload["entries"])
    assert rec.seen


# --- F3.4: an older build keeps the new keys -------------------------------------------------------------


def test_an_older_build_unlocks_and_keeps_a_vault_with_base_stores(tmp_path: Path, lease) -> None:
    """``vault_schema`` (unchanged by field merge, so what older builds run) has no top-level allowlist."""
    from localvault.vault import unlock_vault
    from localvault.vault_schema import CATALOG_VERSION, _validate_payload

    a, b, entry_id = _synced_pair(tmp_path, lease)
    a.update_entry_fields(entry_id, password="Cedar-Lamp-0912")
    stores = {"sync_bases": a._payload["sync_bases"]}
    _validate_payload({**a._payload, "share_sync_bases": {"cid": a._payload["sync_bases"]}}, CATALOG_VERSION)
    again = unlock_vault(Path(a.path), folder_tests.MASTER)
    assert {k: again._payload[k] for k in stores} == stores
    again.set_entry_extras(entry_id, notes="saved by any build")  # a later save keeps them too
    assert unlock_vault(Path(a.path), folder_tests.MASTER)._payload.get("sync_bases")
