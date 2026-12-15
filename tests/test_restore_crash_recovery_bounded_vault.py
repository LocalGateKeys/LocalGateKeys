from __future__ import annotations

import io
import os
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from localvault import backup as B
from localvault import outside_marks, vault_restore
from localvault import vault as V
from localvault.app.controller import WebController
from localvault.attachments import DocumentService
from localvault.backup import (
    export_encrypted_backup,
    export_full_backup,
    restore_full_backup,
    restore_verified_backup,
)
from localvault.config import atomic_write_json

MASTER = "synthetic restore master password"
BACKUP_PASSWORD = "synthetic restore backup password"
LOW_KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}


@pytest.fixture(autouse=True)
def _small_kdf(monkeypatch):
    monkeypatch.setattr(V, "DEFAULT_KDF", {**V.DEFAULT_KDF, **LOW_KDF})


def _rollback_marks(store) -> dict[str, str]:
    return {name: value for name, value in store.values.items() if name.startswith(V._ROLLBACK_MARK_PURPOSE)}


def _make_document_profile(profile: Path, text: bytes) -> tuple[Path, str]:
    profile.mkdir(parents=True)
    vault_path = profile / "vault.json"
    session = V.create_vault(vault_path, MASTER, kdf_overrides=LOW_KDF)
    fixture = profile / "fixture.txt"
    fixture.write_bytes(text)
    item_id = DocumentService(session).create(fixture, title="Restore fixture", mime_type="text/plain")
    session.lock()
    atomic_write_json(profile / "settings.json", {"profile_marker": text.decode("ascii")})
    return vault_path, item_id


def _profile_snapshot(vault_path: Path) -> dict[str, bytes]:
    profile = vault_path.parent
    result = {name: (profile / name).read_bytes() for name in ("vault.json", "vault.generation.json", "settings.json")}
    attachments = profile / "Attachments"
    result.update({f"Attachments/{item.name}": item.read_bytes() for item in attachments.glob("*.blob")})
    return result


def test_single_restore_interrupted_between_marks_and_anchor_recovers_on_unlock(
        tmp_path: Path, monkeypatch, outside_marks_store) -> None:
    vault_path, _item_id = _make_document_profile(tmp_path / "single", b"old state")
    backup = tmp_path / "single.lgk"
    export_encrypted_backup(backup, vault_file=vault_path, settings_file=vault_path.parent / "settings.json",
                            profile_name="single", backup_password=BACKUP_PASSWORD, kdf_overrides=LOW_KDF)
    session = V.unlock_vault(vault_path, MASTER)
    try:
        session.save()
        session.save()
    finally:
        session.lock()

    before = _profile_snapshot(vault_path)
    before_marks = _rollback_marks(outside_marks_store)
    real_write_anchor = V._write_generation_anchor

    def interrupt_anchor(target, *args, **kwargs):
        if Path(target) == vault_path:
            raise SystemExit("simulated process stop after rollback marks")
        return real_write_anchor(target, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(V, "_write_generation_anchor", interrupt_anchor)
        with pytest.raises(SystemExit):
            restore_verified_backup(
                backup,
                vault_file=vault_path,
                settings_file=vault_path.parent / "settings.json",
                backup_password=BACKUP_PASSWORD,
                vault_password=MASTER,
                replace=True,
                allow_rollback=True,
            )

    assert (vault_path.parent / "vault.json.restore.json").exists()
    # Startup recovery runs before parsing or rollback checks and puts back the complete previous state.
    session = V.unlock_vault(vault_path, MASTER)
    try:
        assert _profile_snapshot(vault_path) == before
    finally:
        session.lock()
    assert _rollback_marks(outside_marks_store) == before_marks
    assert not (vault_path.parent / "vault.json.restore.json").exists()
    assert real_write_anchor is not interrupt_anchor


def test_single_restore_does_not_commit_when_a_target_mark_cannot_be_written(
        tmp_path: Path, monkeypatch, outside_marks_store) -> None:
    vault_path, _item_id = _make_document_profile(tmp_path / "single-mark", b"old state")
    backup = tmp_path / "single-mark.lgk"
    export_encrypted_backup(backup, vault_file=vault_path, settings_file=vault_path.parent / "settings.json",
                            profile_name="single-mark", backup_password=BACKUP_PASSWORD, kdf_overrides=LOW_KDF)
    before = _profile_snapshot(vault_path)
    before_marks = dict(outside_marks_store.values)
    real_write = outside_marks.write

    def deny_new_rollback_mark(name: str, value: str) -> bool:
        if name.startswith(V._ROLLBACK_MARK_PURPOSE) and before_marks.get(name) != value:
            return False
        return real_write(name, value)

    monkeypatch.setattr(outside_marks, "write", deny_new_rollback_mark)
    with pytest.raises(V.VaultError, match="rollback protection"):
        restore_verified_backup(
            backup,
            vault_file=vault_path,
            settings_file=vault_path.parent / "settings.json",
            backup_password=BACKUP_PASSWORD,
            vault_password=MASTER,
            replace=True,
            allow_rollback=True,
        )
    assert _profile_snapshot(vault_path) == before
    assert outside_marks_store.values == before_marks
    assert not vault_restore.vault_restore_journal_path(vault_path).exists()


def test_full_restore_restart_repeats_interrupted_rollback_safely(
        tmp_path: Path, monkeypatch, outside_marks_store) -> None:
    source_path, _source_item = _make_document_profile(tmp_path / "source", b"backup state")
    backup = tmp_path / "profile.lgk"
    export_full_backup(backup, profile_dir=source_path.parent, profile_name="source",
                       backup_password=BACKUP_PASSWORD, kdf_overrides=LOW_KDF)
    destination_path, destination_item = _make_document_profile(tmp_path / "destination", b"prior state")
    before = _profile_snapshot(destination_path)
    before_marks = _rollback_marks(outside_marks_store)
    real_replace = os.replace

    def stop_after_vault_publish(source, target):
        result = real_replace(source, target)
        source_path = Path(source)
        if Path(target) == destination_path and source_path.name == "vault.json" \
                and ".lgk-full-restore-" in str(source_path.parent):
            raise SystemExit("simulated process stop after vault publish")
        return result

    with monkeypatch.context() as patch:
        patch.setattr(B.os, "replace", stop_after_vault_publish)
        with pytest.raises(SystemExit):
            restore_full_backup(backup, profile_dir=destination_path.parent, backup_password=BACKUP_PASSWORD,
                                vault_password=MASTER, replace=True, allow_rollback=True)

    journal_path = vault_restore.vault_restore_journal_path(destination_path)
    assert journal_path.exists()
    real_restore_replace = vault_restore.replace_with_retry

    def stop_mid_rollback(source, target, *args, **kwargs):
        result = real_restore_replace(source, target, *args, **kwargs)
        if Path(target) == destination_path.with_name("vault.generation.json"):
            raise SystemExit("simulated second process stop during rollback")
        return result

    with monkeypatch.context() as patch:
        patch.setattr(vault_restore, "replace_with_retry", stop_mid_rollback)
        with pytest.raises(SystemExit):
            V.unlock_vault(destination_path, MASTER)

    assert journal_path.exists()
    session = V.unlock_vault(destination_path, MASTER)
    try:
        assert _profile_snapshot(destination_path) == before
        assert DocumentService(session).read(destination_item) == b"prior state"
    finally:
        session.lock()
    assert _rollback_marks(outside_marks_store) == before_marks
    assert not journal_path.exists()


def test_full_restore_keeps_journal_and_backup_when_rollback_is_locked(
        tmp_path: Path, monkeypatch, outside_marks_store) -> None:
    source_path, _source_item = _make_document_profile(tmp_path / "source", b"backup state")
    backup = tmp_path / "profile.lgk"
    export_full_backup(backup, profile_dir=source_path.parent, profile_name="source",
                       backup_password=BACKUP_PASSWORD, kdf_overrides=LOW_KDF)
    destination_path, destination_item = _make_document_profile(tmp_path / "destination", b"prior state")
    before = _profile_snapshot(destination_path)
    before_marks = _rollback_marks(outside_marks_store)
    real_replace = os.replace
    real_restore_replace = vault_restore.replace_with_retry

    def fail_publish(source, target):
        source_path = Path(source)
        if Path(target) == destination_path and source_path.name == "vault.json" \
                and ".lgk-full-restore-" in str(source_path.parent):
            raise OSError("simulated publish failure")
        return real_replace(source, target)

    def fail_rollback(source, target, *args, **kwargs):
        if Path(target) == destination_path:
            raise OSError("simulated locked rollback copy")
        return real_restore_replace(source, target, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(B.os, "replace", fail_publish)
        patch.setattr(vault_restore, "replace_with_retry", fail_rollback)
        with pytest.raises(B.BackupError, match="Could not recover the previous profile"):
            restore_full_backup(backup, profile_dir=destination_path.parent, backup_password=BACKUP_PASSWORD,
                                vault_password=MASTER, replace=True, allow_rollback=True)

    journal_path = vault_restore.vault_restore_journal_path(destination_path)
    assert journal_path.exists()
    assert list(destination_path.parent.glob(".lgk-restore-rollback-*/0-vault.json"))
    session = V.unlock_vault(destination_path, MASTER)
    try:
        assert _profile_snapshot(destination_path) == before
        assert DocumentService(session).read(destination_item) == b"prior state"
    finally:
        session.lock()
    assert _rollback_marks(outside_marks_store) == before_marks
    assert not journal_path.exists()


def test_full_restore_rolls_back_if_mark_finalization_fails(
        tmp_path: Path, monkeypatch, outside_marks_store) -> None:
    source_path, _source_item = _make_document_profile(tmp_path / "source", b"backup state")
    backup = tmp_path / "profile.lgk"
    export_full_backup(backup, profile_dir=source_path.parent, profile_name="source",
                       backup_password=BACKUP_PASSWORD, kdf_overrides=LOW_KDF)
    destination_path, _destination_item = _make_document_profile(tmp_path / "destination", b"prior state")
    before = _profile_snapshot(destination_path)
    before_marks = _rollback_marks(outside_marks_store)

    def fail_mark(_session, _path):
        raise V.VaultError("simulated rollback protection failure")

    monkeypatch.setattr(V.VaultSession, "mark_restored", fail_mark)
    with pytest.raises(V.VaultError, match="rollback protection"):
        restore_full_backup(backup, profile_dir=destination_path.parent, backup_password=BACKUP_PASSWORD,
                            vault_password=MASTER, replace=True, allow_rollback=True)
    assert _profile_snapshot(destination_path) == before
    assert _rollback_marks(outside_marks_store) == before_marks
    assert not vault_restore.vault_restore_journal_path(destination_path).exists()


def test_backup_strips_device_and_share_sibling_witnesses() -> None:
    payload = {"sync_bases": {"a": 1}, "sync_siblings": {"a": ["secret"]},
               "share_sync_bases": {"b": 2}, "share_sync_siblings": {"b": ["secret"]}}
    B.strip_share_records(payload)
    assert payload == {"sync_bases": {"a": 1}}


def test_restore_rejects_overlapping_and_reserved_targets_before_writing(tmp_path: Path) -> None:
    source_path, _source_item = _make_document_profile(tmp_path / "source", b"backup state")
    single = tmp_path / "single.lgk"
    full = tmp_path / "full.lgk"
    export_encrypted_backup(single, vault_file=source_path, settings_file=source_path.parent / "settings.json",
                            profile_name="source", backup_password=BACKUP_PASSWORD, kdf_overrides=LOW_KDF)
    export_full_backup(full, profile_dir=source_path.parent, profile_name="source",
                       backup_password=BACKUP_PASSWORD, kdf_overrides=LOW_KDF)
    destination = tmp_path / "destination"
    vault_path = destination / "vault.json"
    for name in ("vault.json", "VAULT.JSON", "vault.generation.json", "vault.json.lock",
                 "vault.json.restore.json", "vault.json.migration.json", ".lgk-restore-rollback-test"):
        settings = destination / name
        with pytest.raises(B.BackupError, match="unsafe or overlap"):
            restore_verified_backup(single, vault_file=vault_path, settings_file=settings,
                                    backup_password=BACKUP_PASSWORD, vault_password=MASTER, replace=True)
        with pytest.raises(B.BackupError, match="unsafe or overlap"):
            restore_full_backup(full, vault_file=vault_path, settings_file=settings,
                                backup_password=BACKUP_PASSWORD, vault_password=MASTER, replace=True)
        assert not destination.exists()


def test_restore_journal_rejects_invalid_record_before_creating_files(tmp_path: Path) -> None:
    vault_path = tmp_path / "missing" / "vault.json"
    rollback = vault_restore.restore_rollback_dir(vault_path)
    components = [{"target": "vault.json", "backup": "0-vault.json", "existed": False, "old_sha256": None}]
    for kind, ids in (("bad", []), ("single", ["a", "b", "c"]), ("single", [None])):
        with pytest.raises(V.VaultError):
            vault_restore.create_restore_journal(vault_path, kind=kind, rollback_dir=rollback,
                                                 components=components, vault_ids=ids)
        assert not vault_path.parent.exists()
    for header in ([], {"vault_id": None}, {"vault_id": "invalid"}):
        with pytest.raises(V.VaultError, match="malformed"):
            vault_restore.restore_vault_ids(header)


def test_restore_targets_reject_existing_hardlink_alias(tmp_path: Path, monkeypatch) -> None:
    vault_path = tmp_path / "vault.json"
    vault_path.write_bytes(b"encrypted")
    alias = tmp_path / "settings.json"
    alias.write_bytes(b"encrypted")
    # Simulate a filesystem identity match even where the test sandbox prohibits hard links.
    monkeypatch.setattr(Path, "samefile", lambda self, other: {self, other} == {vault_path, alias})
    with pytest.raises(V.VaultError, match="unsafe or overlap"):
        vault_restore.validate_restore_targets(vault_path, [vault_path, alias])
    assert vault_path.read_bytes() == alias.read_bytes() == b"encrypted"


def test_vault_read_rechecks_hard_limit_after_file_grows(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "vault.json"
    path.write_bytes(b"{}")
    monkeypatch.setattr(V, "MAX_VAULT_BYTES", 16)
    real_open = Path.open

    def growing_open(self, mode="r", *args, **kwargs):
        if self == path and mode == "rb":
            return io.BytesIO(b"{" + (b" " * 16) + b"}")
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", growing_open)
    with pytest.raises(V.VaultError, match="size limit"):
        V._read_vault_header(path)


def test_read_only_probe_does_not_create_writer_lock(tmp_path: Path) -> None:
    source = tmp_path / "source.json"
    session = V.create_vault(source, MASTER, kdf_overrides=LOW_KDF)
    session.lock()
    probe = tmp_path / "probe.json"
    probe.write_bytes(source.read_bytes())
    assert not probe.with_name(probe.name + ".lock").exists()
    session = V.unlock_vault(probe, MASTER, upgrade_envelope=False)
    session.lock()
    assert not probe.with_name(probe.name + ".lock").exists()


def test_full_restore_into_existing_empty_directory_does_not_leave_precheck_lock(
        tmp_path: Path, outside_marks_store) -> None:
    source_path, _item_id = _make_document_profile(tmp_path / "empty-source", b"backup state")
    backup = tmp_path / "empty-profile.lgk"
    export_full_backup(backup, profile_dir=source_path.parent, profile_name="empty-source",
                       backup_password=BACKUP_PASSWORD, kdf_overrides=LOW_KDF)
    destination = tmp_path / "empty-destination"
    destination.mkdir()
    destination_vault = destination / "vault.json"
    assert vault_restore.recover_vault_restore(destination_vault) is None
    assert not destination_vault.with_name(destination_vault.name + ".lock").exists()

    restore_full_backup(backup, profile_dir=destination, backup_password=BACKUP_PASSWORD,
                        vault_password=MASTER, replace=False)

    assert (destination / "vault.json").is_file()
    assert (destination / "vault.generation.json").is_file()
    session = V.unlock_vault(destination / "vault.json", MASTER)
    session.lock()


def test_profile_switch_recovers_a_missing_vault_before_reporting_existence(
        tmp_path: Path, outside_marks_store) -> None:
    destination = tmp_path / "recover-on-switch"
    destination.mkdir()
    vault_path = destination / "vault.json"
    rollback = vault_restore.restore_rollback_dir(vault_path)
    rollback.mkdir()
    previous = rollback / "0-vault.json"
    previous.write_bytes(b"the previous encrypted vault")
    journal = vault_restore.create_restore_journal(
        vault_path,
        kind="full",
        rollback_dir=rollback,
        components=[{"target": vault_path.name, "backup": previous.name, "existed": True,
                     "old_sha256": vault_restore.restore_component_digest(previous)}],
        vault_ids=[],
    )
    del journal

    records = [SimpleNamespace(id="first", name="First", color="blue"),
               SimpleNamespace(id="target", name="Target", color="green")]

    class Profiles:
        active_id = "first"

        def active_profile(self):
            return next(profile for profile in records if profile.id == self.active_id)

        def list_profiles(self):
            return records

        def set_active(self, profile_id):
            self.active_id = profile_id

        def vault_path(self, profile_id=None):
            return vault_path if profile_id == "target" else tmp_path / "first" / "vault.json"

    class Bus:
        def emit(self, *_args):
            pass

    controller = object.__new__(WebController)
    controller.profiles = Profiles()
    controller.settings = SimpleNamespace(auto_lock_seconds=0, appearance="system")
    controller.startup = None
    controller.session = None
    controller.handover = False
    controller.status = ""
    controller._lock = threading.RLock()
    controller.guard = SimpleNamespace(invalidate=lambda *_args: None)
    controller.before_lock = []
    controller.on_lock = []
    controller._bus = Bus()
    controller.is_unlocked = lambda: True

    state = controller.select_profile("target")

    assert state["vault_exists"] is True
    assert vault_path.read_bytes() == b"the previous encrypted vault"
    assert not vault_restore.vault_restore_journal_path(vault_path).exists()
