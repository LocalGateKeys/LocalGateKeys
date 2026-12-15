"""The .lgk restore test says "old password" only for a wrong password; a key-file or damaged vault is unreadable."""
from __future__ import annotations

from pathlib import Path

import pytest

from localvault.backup import RestoreTestFailure, export_encrypted_backup, restore_to_scratch
from localvault.vault import FactorRequired, InvalidMasterPassword, create_vault

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
CHEAP = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1}
MASTER = "synthetic scratch master 01"
OTHER = "synthetic scratch master 02"


@pytest.fixture()
def backup(tmp_path: Path) -> Path:
    profile = tmp_path / "profile"
    profile.mkdir()
    session = create_vault(profile / "vault.json", MASTER, kdf_overrides=KDF)
    session.upsert_web(origin="https://site.test", username="u", password="synthetic-pw", label="L")
    session.lock()
    out = tmp_path / "b.lgk"
    export_encrypted_backup(out, vault_file=profile / "vault.json", settings_file=None, profile_name="P",
                            backup_password=MASTER, kdf_overrides=CHEAP)
    return out


def _reason(backup: Path, tmp_path: Path, **kwargs) -> str:
    with pytest.raises(RestoreTestFailure) as caught:
        restore_to_scratch(backup, MASTER, tmp_path / "scratch", **kwargs)
    return caught.value.reason


def test_wrong_master_password_is_old_password(backup: Path, tmp_path: Path) -> None:
    assert _reason(backup, tmp_path, vault_password=OTHER) == "old_password"


def test_wrong_backup_password_is_old_password(backup: Path, tmp_path: Path) -> None:
    with pytest.raises(RestoreTestFailure) as caught:
        restore_to_scratch(backup, OTHER, tmp_path / "scratch")
    assert caught.value.reason == "old_password"


@pytest.mark.parametrize("error", [FactorRequired(["keyfile"]), ValueError("damaged"), OSError("gone")])
def test_key_file_or_damaged_vault_is_unreadable(backup: Path, tmp_path: Path, monkeypatch, error) -> None:
    def refuse(*args, **kwargs):
        raise error

    monkeypatch.setattr("localvault.backup._open_backup_vault", refuse)
    assert _reason(backup, tmp_path) == "unreadable"


def test_invalid_master_password_from_the_vault_is_old_password(backup: Path, tmp_path: Path, monkeypatch) -> None:
    def refuse(*args, **kwargs):
        raise InvalidMasterPassword("Invalid master password")

    monkeypatch.setattr("localvault.backup._open_backup_vault", refuse)
    assert _reason(backup, tmp_path) == "old_password"


def test_good_backup_opens(backup: Path, tmp_path: Path) -> None:
    assert restore_to_scratch(backup, MASTER, tmp_path / "scratch").items == 1
