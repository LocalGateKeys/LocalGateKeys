"""A single-file (.lgk) restore clears the Windows Hello, face and security-key unlock, as the full restore does."""
from __future__ import annotations

from localvault.backup_single import export_encrypted_backup, restore_verified_backup
from localvault.vault import create_vault, unlock_vault

MASTER = "synthetic restore master password"
BACKUP_PASSWORD = "synthetic independent backup password"
KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1}


def test_single_restore_drops_device_unlock_bindings(tmp_path) -> None:
    vault_file = tmp_path / "source" / "vault.json"
    vault_file.parent.mkdir()
    session = create_vault(vault_file, MASTER, kdf_overrides=KDF)
    try:
        session.set_hello_binding("a" * 32)
        session.set_face_binding("b" * 32)
        session.set_fido_binding("c" * 32)
        session.save()
        assert session.hello_binding() == "a" * 32
    finally:
        session.lock()
    backup = tmp_path / "copy.lgk"
    export_encrypted_backup(backup, vault_file=vault_file, settings_file=None, profile_name="Test",
                            backup_password=BACKUP_PASSWORD, kdf_overrides=KDF)
    target = tmp_path / "restored" / "vault.json"
    target.parent.mkdir()
    restore_verified_backup(backup, vault_file=target, settings_file=None, backup_password=BACKUP_PASSWORD,
                            vault_password=MASTER)
    restored = unlock_vault(target, MASTER)
    try:
        assert (restored.hello_binding(), restored.face_binding(), restored.fido_binding()) == ("", "", "")
    finally:
        restored.lock()
