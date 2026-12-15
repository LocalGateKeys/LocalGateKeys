"""Profile delete never leaves a half-removed profile listed (scan 2026-11-19)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from localvault import profiles
from localvault.profiles import ProfileError, ProfileManager


def _two(tmp_path: Path):
    manager = ProfileManager(tmp_path)
    alice = manager.create_profile("Alice")
    manager.create_profile("Bob")
    manager.vault_path(alice.id).write_text("encrypted", encoding="utf-8")
    return manager, alice


def test_failed_rename_leaves_the_profile_whole_and_listed(tmp_path: Path, monkeypatch) -> None:
    manager, alice = _two(tmp_path)

    real = os.replace

    def held_open(src, dst):
        if "DeletedProfiles" in str(dst):
            raise PermissionError(32, "file in use")
        return real(src, dst)
    monkeypatch.setattr(profiles.os, "replace", held_open)
    with pytest.raises(ProfileError):
        manager.delete_profile(alice.id)
    assert any(p.id == alice.id for p in manager.list_profiles())
    assert manager.vault_path(alice.id).read_text(encoding="utf-8") == "encrypted"
    assert not list((tmp_path / "DeletedProfiles").glob(f"*-{alice.id}"))  # no partial copy


def test_failed_index_write_puts_the_folder_back(tmp_path: Path, monkeypatch) -> None:
    manager, alice = _two(tmp_path)

    def broken(raw):
        raise OSError("disk full")
    monkeypatch.setattr(manager, "_write_index", broken)
    with pytest.raises(OSError):
        manager.delete_profile(alice.id)
    assert any(p.id == alice.id for p in manager.list_profiles())
    assert (tmp_path / "Profiles" / alice.id / "vault.json").read_text(encoding="utf-8") == "encrypted"
    assert not list((tmp_path / "DeletedProfiles").glob(f"*-{alice.id}"))


def test_delete_still_archives_with_one_rename(tmp_path: Path, monkeypatch) -> None:
    manager, alice = _two(tmp_path)
    calls = []
    real = os.replace
    monkeypatch.setattr(profiles.os, "replace", lambda s, d: calls.append((s, d)) or real(s, d))
    manager.delete_profile(alice.id)
    assert len([d for _s, d in calls if "DeletedProfiles" in str(d)]) == 1 and all(p.id != alice.id for p in manager.list_profiles())
    assert len(list((tmp_path / "DeletedProfiles").glob(f"*-{alice.id}/vault.json"))) == 1
