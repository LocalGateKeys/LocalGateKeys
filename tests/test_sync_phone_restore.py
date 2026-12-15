"""Restoring a phone backup into the desktop vault through the sync merge."""
from __future__ import annotations

from pathlib import Path

import pytest
from test_sync_vault_bridge import NOW, FakeLease, _file, _state, _sync, _vault

from localvault import waiting_items
from localvault.phone_backup import PhoneBackup, read_phone_backup, write_phone_backup
from localvault.sync.phone_restore import (
    PhoneRestoreError,
    desktop_device_id,
    plan_restore,
    restore,
)
from localvault.sync.vault_bridge import BridgeError, local_view, save_sync_state

FAST_KDF = {"name": "argon2id", "time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1}
PHONE, PC = "phone", "pc"
PASSWORD = "backup password"


@pytest.fixture
def lease() -> FakeLease:
    return FakeLease()


def _backup(phone, lease: FakeLease) -> PhoneBackup:
    states = list(local_view(phone, lease, device_id=PHONE, now=NOW).values())
    data = write_phone_backup(states, password=PASSWORD, device_id=PHONE, platform="android",
                              app_version="1.0", created_at=NOW, pro_hint=False, kdf=FAST_KDF)
    return read_phone_backup(data, PASSWORD)


def _ids(session) -> set[str]:
    return {r["id"] for r in (*session._payload["entries"], *session._payload["items"])}


def test_restore_into_empty_vault_adds_every_live_item(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    entry_id = phone.upsert_web(origin="https://example.com", username="me", password="pw-123456")
    note_id = phone.item_service.create_note("Note", "body")
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    assert (plan.new, plan.updated, plan.unchanged, plan.held_back) == (2, 0, 0, 0)
    report = restore(desk, lease, plan, now=NOW)
    assert report.issues == () and report.new == 2
    assert _ids(desk) == {entry_id, note_id}


def test_restore_keeps_newer_desktop_version(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    entry_id = phone.upsert_web(origin="https://example.com", username="me", password="old-pass-1")
    backup = _backup(phone, lease)
    _sync(desk, PC, phone, PHONE, lease)
    desk.update_entry_fields(entry_id, password="newer-pass-2")
    plan = plan_restore(desk, lease, backup, now=NOW)
    assert (plan.new, plan.updated, plan.unchanged) == (0, 0, 1)
    restore(desk, lease, plan, now=NOW)
    assert next(e for e in desk._payload["entries"] if e["id"] == entry_id)["password"] == "newer-pass-2"


def test_unknown_tombstones_change_nothing(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    entry_id = phone.upsert_web(origin="https://example.com", username="me", password="pw-123456")
    local_view(phone, lease, device_id=PHONE, now=NOW)
    phone.delete(entry_id)
    backup = _backup(phone, lease)
    assert backup.states and all(s.deleted for s in backup.states)
    plan = plan_restore(desk, lease, backup, now=NOW)
    assert (plan.new, plan.updated, plan.unchanged, plan.held_back) == (0, 0, 0, 0)
    report = restore(desk, lease, plan, now=NOW)
    assert report.issues == ()
    assert not desk._payload.get("trash")
    assert _ids(desk) == set()


def test_restore_twice_is_idempotent(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    phone.upsert_web(origin="https://example.com", username="me", password="pw-123456")
    phone.item_service.create_note("Note", "body")
    backup = _backup(phone, lease)
    restore(desk, lease, plan_restore(desk, lease, backup, now=NOW), now=NOW)
    again = plan_restore(desk, lease, backup, now=NOW)
    assert again.new == again.updated == 0 and again.unchanged == 2


def test_free_plan_caps_only_new_items(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    entry_id = phone.upsert_web(origin="https://example.com", username="me", password="pw-123456")
    _sync(desk, PC, phone, PHONE, lease)
    local_view(phone, lease, device_id=PHONE, now=NOW)
    phone.update_entry_fields(entry_id, password="changed-pass-9")
    phone.item_service.create_note("N1", "x")
    phone.item_service.create_note("N2", "y")
    desk.item_limit = desk.live_item_count()
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    # Contract 2026-12-01 L7: the two new notes no longer stay behind, they arrive waiting for Pro.
    assert (plan.updated, plan.new, plan.waiting, plan.held_back) == (1, 2, 2, 0)
    report = restore(desk, lease, plan, now=NOW)
    assert report.issues == () and (report.new, report.waiting, report.held_back) == (2, 2, 0)
    assert entry_id in _ids(desk) and not waiting_items.is_waiting(desk, entry_id)
    assert set(waiting_items.waiting_live_ids(desk)) == _ids(desk) - {entry_id}
    assert desk._payload["entries"][0]["password"] == "changed-pass-9"


def test_cap_keeps_the_newest_items(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    b = phone.item_service.create_note("b", "x")
    a = phone.item_service.create_note("a", "y")
    for item in phone._payload["items"]:
        item["created_at"] = 1
        item["updated_at"] = 20 if item["id"] == a else 10
    desk.item_limit = 1
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    assert (plan.new, plan.ready, plan.waiting, plan.held_back) == (2, 1, 1, 0)
    restore(desk, lease, plan, now=NOW)
    assert _ids(desk) == {a, b} and waiting_items.waiting_live_ids(desk) == [b]  # the newest takes the place


def test_free_plan_keeps_new_two_factor_keys_as_hidden_fields(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    entry_id = phone.upsert_web(origin="https://example.com", username="me", password="pw-123456")
    phone.set_entry_extras(entry_id, totp={"secret": "JBSWY3DPEHPK3PXP"})
    desk.pro_features = frozenset()
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    assert plan.totp_as_field == 1
    report = restore(desk, lease, plan, now=NOW)
    assert report.issues == () and report.totp_as_field == 1
    stored = desk._payload["entries"][0]
    assert stored.get("totp") is None
    assert any(f["name"] == "Two-factor key (needs Pro)" for f in stored["custom_fields"])


def test_pro_plan_keeps_two_factor_keys(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    entry_id = phone.upsert_web(origin="https://example.com", username="me", password="pw-123456")
    phone.set_entry_extras(entry_id, totp={"secret": "JBSWY3DPEHPK3PXP"})
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    assert plan.totp_as_field == 0
    restore(desk, lease, plan, now=NOW)
    assert desk._payload["entries"][0]["totp"]["secret"] == "JBSWY3DPEHPK3PXP"


def test_desktop_device_id_prefers_group_then_meta_then_new(tmp_path: Path, lease: FakeLease) -> None:
    desk = _vault(tmp_path, "desk")
    fresh = desktop_device_id(desk)
    assert fresh and desktop_device_id(desk) != fresh  # a new id each time until one is stored
    local_view(desk, lease, device_id="meta-dev", now=NOW)
    assert desktop_device_id(desk) == "meta-dev"
    save_sync_state(desk, _state())
    assert desktop_device_id(desk) == "device-a"


def test_failed_merge_leaves_vault_bytes_unchanged(tmp_path: Path, lease: FakeLease, monkeypatch) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    phone.upsert_web(origin="https://example.com", username="me", password="pw-123456")
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    before = _file(desk)

    def boom(*args, **kwargs):
        raise BridgeError("full", reason="trash-full")

    monkeypatch.setattr("localvault.sync.runner.apply", boom)
    report = restore(desk, lease, plan, now=NOW)
    assert report.issues == ("trash-full",)
    assert _file(desk) == before


def test_free_plan_restore_twice_changes_nothing(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    entry_id = phone.upsert_web(origin="https://example.com", username="me", password="pw-123456")
    phone.set_entry_extras(entry_id, totp={"secret": "JBSWY3DPEHPK3PXP"})
    desk.pro_features = frozenset()
    backup = _backup(phone, lease)
    first = restore(desk, lease, plan_restore(desk, lease, backup, now=NOW), now=NOW)
    assert (first.new, first.totp_as_field) == (1, 1)
    before = _file(desk)
    again = plan_restore(desk, lease, backup, now=NOW)
    assert again.new == again.updated == again.totp_as_field == 0 and again.unchanged == 1
    second = restore(desk, lease, again, now=NOW)
    assert (second.new, second.updated, second.totp_as_field, second.issues) == (0, 0, 0, ())
    assert _file(desk) == before
    fields = desk._payload["entries"][0]["custom_fields"]
    assert [f["name"] for f in fields].count("Two-factor key (needs Pro)") == 1


def test_conflict_copy_takes_a_free_slot(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    entry_id = phone.upsert_web(origin="https://example.com", username="me", password="pw-123456")
    _sync(desk, PC, phone, PHONE, lease)
    desk.update_entry_fields(entry_id, password="desk-edit-1")
    local_view(desk, lease, device_id=PC, now=NOW)
    local_view(phone, lease, device_id=PHONE, now=NOW)
    phone.update_entry_fields(entry_id, password="phone-edit-2")
    backup = _backup(phone, lease)
    # unlimited: the concurrent edit makes a conflict copy, counted as new
    assert plan_restore(desk, lease, backup, now=NOW).new == 1
    desk.item_limit = desk.live_item_count()
    plan = plan_restore(desk, lease, backup, now=NOW)
    assert (plan.new, plan.updated, plan.held_back) == (0, 0, 1)
    report = restore(desk, lease, plan, now=NOW)
    assert report.issues == () and report.held_back == 1
    assert desk.live_item_count() == desk.item_limit
    assert desk._payload["entries"][0]["password"] == "desk-edit-1"


def test_report_counts_what_was_applied(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    phone.upsert_web(origin="https://example.com", username="me", password="pw-123456")
    phone.item_service.create_note("Note", "body")
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    # a stale plan: the same view restored once already
    restore(desk, lease, plan, now=NOW)
    report = restore(desk, lease, plan, now=NOW)
    assert (report.new, report.updated) == (0, 0)


def test_cap_tie_keeps_the_smaller_id(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    ids = [phone.item_service.create_note("x", "1"), phone.item_service.create_note("y", "2")]
    for item in phone._payload["items"]:
        item["created_at"] = 1
        item["updated_at"] = 10
    desk.item_limit = 1
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    restore(desk, lease, plan, now=NOW)
    assert _ids(desk) == set(ids) and waiting_items.waiting_live_ids(desk) == [max(ids)]


def test_backup_from_this_computer_is_refused(tmp_path: Path, lease: FakeLease) -> None:
    desk = _vault(tmp_path, "desk")
    desk.item_service.create_note("Note", "body")
    local_view(desk, lease, device_id=PC, now=NOW)
    data = write_phone_backup(list(local_view(desk, lease, device_id=PC, now=NOW).values()), password=PASSWORD,
                              device_id=PC, platform="android", app_version="1.0", created_at=NOW,
                              pro_hint=False, kdf=FAST_KDF)
    before = _file(desk)
    with pytest.raises(PhoneRestoreError, match="nothing to restore"):
        plan_restore(desk, lease, read_phone_backup(data, PASSWORD), now=NOW)
    assert _file(desk) == before


def _backup_with(states, lease=None) -> PhoneBackup:
    data = write_phone_backup(states, password=PASSWORD, device_id=PHONE, platform="android",
                              app_version="1.0", created_at=NOW, pro_hint=False, kdf=FAST_KDF)
    return read_phone_backup(data, PASSWORD)


def test_unreadable_record_is_skipped_and_takes_no_free_slot(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    good_id = phone.item_service.create_note("Good", "body")
    newer_id = phone.item_service.create_note("Newer", "body")
    for item in phone._payload["items"]:
        item["created_at"] = 1
        item["updated_at"] = 30 if item["id"] == newer_id else 10
    view = local_view(phone, lease, device_id=PHONE, now=NOW)
    # the newer note arrives in the engine form of a conflict copy, which apply refuses
    bad = view[newer_id]
    bad = type(bad)("copy-of-newer", bad.vv, False, None, {**bad.item, "id": "copy-of-newer"})
    backup = _backup_with([view[good_id], bad])
    desk.item_limit = 1
    plan = plan_restore(desk, lease, backup, now=NOW)
    assert (plan.new, plan.held_back, plan.skipped) == (1, 0, 1)
    report = restore(desk, lease, plan, now=NOW)
    assert report.issues == () and (report.new, report.skipped) == (1, 1)
    assert _ids(desk) == {good_id}


def test_phone_deletions_are_counted(tmp_path: Path, lease: FakeLease) -> None:
    phone, desk = _vault(tmp_path, "phone"), _vault(tmp_path, "desk")
    keep = phone.item_service.create_note("Keep", "body")
    gone = phone.item_service.create_note("Gone", "body")
    _sync(desk, PC, phone, PHONE, lease)
    local_view(phone, lease, device_id=PHONE, now=NOW)
    phone.item_service.delete_item(gone)
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    assert (plan.new, plan.updated, plan.unchanged, plan.deleted) == (0, 0, 1, 1)
    report = restore(desk, lease, plan, now=NOW)
    assert report.issues == () and report.deleted == 1
    assert _ids(desk) == {keep}
    assert gone in {row["entry"]["id"] for row in desk._payload["trash"]}


# --------------------------------------------------------------------------------------------- waiting for Pro
# Contract 2026-12-01 L7: on the free plan new items past the free places are restored and wait for Pro.
def _dated_phone(tmp_path: Path, notes: int):
    """A phone with one login (2FA key, oldest) and *notes* notes, newest first by ``updated_at``."""
    phone = _vault(tmp_path, "phone")
    login = phone.upsert_web(origin="https://waits.test", username="me", password="pw-waits-1")
    phone.set_entry_extras(login, totp={"secret": "JBSWY3DPEHPK3PXP"})
    note_ids = [phone.item_service.create_note(f"Note {i}", f"secret body {i}") for i in range(notes)]
    phone._payload["entries"][0]["updated_at"] = 1
    for item in phone._payload["items"]:
        item["created_at"] = 1
        item["updated_at"] = 100 - note_ids.index(item["id"])
    return phone, login, note_ids


def _count_saves(session, monkeypatch) -> list[int]:
    saves: list[int] = []
    real = session._save_locked

    def counted(*args, **kwargs):
        saves.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(session, "_save_locked", counted)
    return saves


def test_free_restore_past_the_free_places_restores_everything_and_the_rest_waits(tmp_path: Path, lease: FakeLease,
                                                                                  monkeypatch) -> None:
    from test_sync_vault_bridge import MASTER

    from localvault.export import collect_export_records
    from localvault.vault import unlock_vault
    from localvault.vault_errors import ItemLocked

    phone, login, notes = _dated_phone(tmp_path, 3)
    desk = _vault(tmp_path, "desk")
    mine = desk.upsert_web(origin="https://mine.test", username="me", password="pw-mine-1")
    desk.item_limit, desk.pro_features = 3, frozenset()  # two free places, codes need Pro
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    assert (plan.new, plan.ready, plan.waiting, plan.held_back) == (4, 2, 2, 0)
    assert plan.totp_as_field == 0  # the login waits, so its key stays a key
    saves = _count_saves(desk, monkeypatch)
    report = restore(desk, lease, plan, now=NOW)
    assert report.issues == () and (report.new, report.ready, report.waiting, report.held_back) == (4, 2, 2, 0)
    assert len(saves) == 1  # the records and the list in one save
    assert _ids(desk) == {mine, login, *notes}
    waiting = {login, notes[2]}
    assert set(waiting_items.waiting_live_ids(desk)) == waiting
    assert set(waiting_items.stored_ids(unlock_vault(desk.path, MASTER))) == waiting  # on disk
    assert desk.usable_item_count() == desk.item_limit and waiting_items.free_places(desk) == 0
    # The core read gate refuses the waiting ones; the others and the existing login stay usable (I1).
    with pytest.raises(ItemLocked):
        desk.get_entry(login)
    with pytest.raises(ItemLocked):
        desk.item_service.get_item(notes[2], include_protected=True)
    assert desk.get_entry(mine)["password"] == "pw-mine-1"
    assert desk.item_service.get_item(notes[0], include_protected=True)["title"] == "Note 0"
    assert desk.get_entry(login, allow_locked=True)["totp"]["secret"] == "JBSWY3DPEHPK3PXP"
    # Exportable with their secrets.
    records, _skipped = collect_export_records(desk)
    assert "Note 2" in {record.title for record in records}
    assert any(record.password == "pw-waits-1" for record in records)


def test_free_restore_twice_changes_nothing_and_waits_no_more(tmp_path: Path, lease: FakeLease) -> None:
    phone, _login, _notes = _dated_phone(tmp_path, 3)
    desk = _vault(tmp_path, "desk")
    desk.item_limit, desk.pro_features = 2, frozenset()
    backup = _backup(phone, lease)
    restore(desk, lease, plan_restore(desk, lease, backup, now=NOW), now=NOW)
    listed = waiting_items.stored_ids(desk)
    before = _file(desk)
    again = plan_restore(desk, lease, backup, now=NOW)
    assert (again.new, again.updated, again.waiting, again.unchanged) == (0, 0, 0, 4)
    report = restore(desk, lease, again, now=NOW)
    assert (report.new, report.waiting, report.issues) == (0, 0, ())
    assert _file(desk) == before and waiting_items.stored_ids(desk) == listed


def test_pro_restore_makes_nothing_wait(tmp_path: Path, lease: FakeLease) -> None:
    phone, login, notes = _dated_phone(tmp_path, 3)
    desk = _vault(tmp_path, "desk")
    assert desk.item_limit is None
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    assert (plan.new, plan.ready, plan.waiting, plan.held_back) == (4, 4, 0, 0)
    report = restore(desk, lease, plan, now=NOW)
    assert (report.new, report.waiting) == (4, 0)
    assert _ids(desk) == {login, *notes} and waiting_items.stored_ids(desk) == ()


def test_over_limit_vault_without_a_list_keeps_its_items_and_every_new_one_waits(tmp_path: Path,
                                                                                lease: FakeLease) -> None:
    phone, login, notes = _dated_phone(tmp_path, 1)
    desk = _vault(tmp_path, "desk")
    mine = [desk.upsert_web(origin=f"https://mine{i}.test", username="me", password=f"pw-mine-{i}") for i in range(3)]
    desk.item_limit = 2  # over the limit already, as after the free plan began; no list
    assert waiting_items.stored_ids(desk) == ()
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    assert (plan.new, plan.ready, plan.waiting) == (2, 0, 2)
    report = restore(desk, lease, plan, now=NOW)
    assert (report.new, report.waiting) == (2, 2)
    assert set(waiting_items.stored_ids(desk)) == {login, *notes}
    for i, item_id in enumerate(mine):  # I1: nothing the vault already held waits
        assert not waiting_items.is_waiting(desk, item_id)
        assert desk.get_entry(item_id)["password"] == f"pw-mine-{i}"


def test_a_failed_save_leaves_the_vault_and_the_list_unchanged(tmp_path: Path, lease: FakeLease,
                                                               monkeypatch) -> None:
    from localvault.vault_errors import VaultError

    phone, _login, _notes = _dated_phone(tmp_path, 3)
    desk = _vault(tmp_path, "desk")
    desk.item_limit = 2
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    assert plan.waiting == 2
    before = _file(desk)

    def broken(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(desk, "_save_locked", broken)
    with pytest.raises(VaultError):
        restore(desk, lease, plan, now=NOW)
    assert _file(desk) == before
    assert _ids(desk) == set() and waiting_items.stored_ids(desk) == ()


def test_a_failed_merge_with_waiting_items_writes_nothing(tmp_path: Path, lease: FakeLease, monkeypatch) -> None:
    phone, _login, _notes = _dated_phone(tmp_path, 3)
    desk = _vault(tmp_path, "desk")
    desk.item_limit = 2
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    before = _file(desk)

    def boom(*args, **kwargs):
        raise BridgeError("full", reason="trash-full")

    monkeypatch.setattr("localvault.sync.runner.apply", boom)
    report = restore(desk, lease, plan, now=NOW)
    assert report.issues == ("trash-full",) and (report.new, report.waiting) == (0, 0)
    assert _file(desk) == before and waiting_items.stored_ids(desk) == ()


def test_a_place_taken_since_the_preview_makes_the_last_ready_item_wait(tmp_path: Path, lease: FakeLease) -> None:
    phone, login, notes = _dated_phone(tmp_path, 3)
    desk = _vault(tmp_path, "desk")
    desk.item_limit = 2
    plan = plan_restore(desk, lease, _backup(phone, lease), now=NOW)
    assert plan.ready_ids == (notes[0], notes[1]) and plan.waiting_ids == {notes[2], login}
    added = desk.item_service.create_note("Added meanwhile", "body")  # takes one of the two places
    report = restore(desk, lease, plan, now=NOW)
    assert (report.new, report.waiting) == (4, 3)
    assert set(waiting_items.stored_ids(desk)) == {notes[1], notes[2], login}
    assert not waiting_items.is_waiting(desk, added) and not waiting_items.is_waiting(desk, notes[0])
    assert desk.usable_item_count() == desk.item_limit
