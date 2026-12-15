"""Free-plan transfer import keeps a login whose 2FA key cannot be kept as a field (Ruling B); restore test
failure reasons."""
from __future__ import annotations

from pathlib import Path

import pytest

from localvault import restore_test
from localvault.app.transfer_controller import import_limit_lines
from localvault.backup import BackupError
from localvault.transfer import _totp_field_fits, export_transfer, import_transfer, preview_transfer
from localvault.vault import FactorRequired, InvalidMasterPassword, create_vault

KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1, "hash_len": 32}
MASTER = "synthetic transfer master 01"
TRANSFER_PASSWORD = "synthetic transfer package 01"
TOTP = {"secret": "JBSWY3DPEHPK3PXP", "algorithm": "SHA1", "digits": 6, "period": 30}


def _login(session, label: str, fields: int, username: str = "ann") -> str:
    entry_id = session.create_web_login(urls=[{"url": f"https://{label}.test", "match": "exact_origin"}],
                                        username=username, password="synthetic-pw-123", label=label)
    session.set_details(entry_id, totp=dict(TOTP),
                        custom_fields=[{"name": f"f{n}", "value": "v", "hidden": False} for n in range(fields)])
    return entry_id


def _package(tmp_path: Path, fields: int, username: str = "ann") -> tuple[Path, str]:
    source = create_vault(tmp_path / "source.json", MASTER, kdf_overrides=KDF)
    entry_id = _login(source, "full", fields, username)
    package = tmp_path / "logins.lgt"
    export_transfer(source, package, TRANSFER_PASSWORD, ids=[entry_id])
    source.lock()
    return package, entry_id


def _free_destination(tmp_path: Path):
    destination = create_vault(tmp_path / "destination.json", MASTER, kdf_overrides=KDF)
    destination.pro_features = frozenset()
    return destination


@pytest.mark.parametrize(("fields", "username"), [(50, "ann"), (0, "語" * 512)], ids=["50-fields", "long-link"])
def test_free_plan_keeps_a_login_whose_two_factor_key_has_no_room(tmp_path: Path, fields: int, username: str) -> None:
    package, entry_id = _package(tmp_path, fields, username)
    destination = _free_destination(tmp_path)

    preview = preview_transfer(package, destination, TRANSFER_PASSWORD)
    assert preview["imported_ids"] == [entry_id] and preview["limit_skipped_ids"] == []
    assert not any("skipped" in line for line in import_limit_lines(preview))

    result = import_transfer(package, destination, TRANSFER_PASSWORD)
    assert result["imported_ids"] == [entry_id] and result["limit_skipped_ids"] == []
    entry = next(row for row in destination._require_payload()["entries"] if row["id"] == entry_id)
    assert entry["totp"]["secret"] == TOTP["secret"] and len(entry["custom_fields"]) == fields


@pytest.mark.parametrize("fields", [3, 49])
def test_free_plan_still_keeps_a_key_as_a_hidden_field_when_there_is_room(tmp_path: Path, fields: int) -> None:
    package, entry_id = _package(tmp_path, fields)
    destination = _free_destination(tmp_path)

    result = import_transfer(package, destination, TRANSFER_PASSWORD)
    assert result["imported_ids"] == [entry_id] and result["limit_skipped_ids"] == []
    entry = next(row for row in destination._require_payload()["entries"] if row["id"] == entry_id)
    assert not entry.get("totp")
    assert any(field["name"] == "Two-factor key (needs Pro)" and "JBSWY3DPEHPK3PXP" in field["value"]
               for field in entry["custom_fields"])


def test_limit_lines_count_every_limit_id_once() -> None:
    summary = {"item_limit": 7, "free_slots": 0, "committed": True, "limit_skipped_ids": ["a", "b", "c"]}
    lines = import_limit_lines(summary)
    assert len(lines) == 1 and lines[0].startswith("3 new records were skipped")


def test_totp_field_fits() -> None:
    fifty = [{"name": f"f{n}", "value": "v", "hidden": False} for n in range(50)]
    assert _totp_field_fits({"username": "ann", "totp": dict(TOTP), "custom_fields": []}, None)
    assert not _totp_field_fits({"username": "ann", "totp": dict(TOTP), "custom_fields": fifty}, None)
    # An unchanged key stays where it is: nothing has to fit.
    assert _totp_field_fits({"username": "ann", "totp": dict(TOTP), "custom_fields": fifty}, {"totp": dict(TOTP)})
    assert _totp_field_fits({"username": "ann", "custom_fields": fifty}, None)
    # A link longer than a custom field holds (4,096 characters) cannot be kept as one.
    assert not _totp_field_fits({"username": "語" * 512, "totp": dict(TOTP), "custom_fields": []}, None)


def _full_failure(monkeypatch, tmp_path: Path, exc: BaseException) -> str:
    def preflight(*args, **kwargs):
        raise exc

    monkeypatch.setattr("localvault.backup.preflight_full_backup", preflight)
    backup = tmp_path / "profile.lgkfull"
    backup.write_bytes(b"synthetic")
    result = restore_test.run(None, 2_000_000_000, backup_path=backup, backup_password="synthetic backup pw 01",
                              vault_password="synthetic vault pw 01")
    assert result.ok is False
    return result.reason


def _wrapped(cause: BaseException) -> BackupError:
    try:
        raise BackupError("Backup vault could not be unlocked with the supplied master password") from cause
    except BackupError as exc:
        return exc


def test_full_restore_test_old_password_only_for_a_wrong_password(monkeypatch, tmp_path: Path) -> None:
    assert _full_failure(monkeypatch, tmp_path, _wrapped(InvalidMasterPassword("wrong"))) == "old_password"
    assert _full_failure(monkeypatch, tmp_path, BackupError("Wrong backup password or modified full backup")) \
        == "old_password"


@pytest.mark.parametrize("exc", [
    FactorRequired(["keyfile"]),          # a key-file / YubiKey vault
    _wrapped(ValueError("bad vault")),    # a damaged vault behind a good backup password
    RuntimeError("damaged"),
], ids=["factor", "damaged-vault", "other"])
def test_full_restore_test_other_vault_failures_are_unreadable(monkeypatch, tmp_path: Path, exc) -> None:
    assert _full_failure(monkeypatch, tmp_path, exc) == "unreadable"
