"""Vault migration journal and crash recovery (re-exported by localvault.vault)."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .vault_constants import _LOG, MIGRATION_OPERATIONS, VAULT_MIGRATION_JOURNAL_VERSION
from .vault_crypto import _b64d
from .vault_errors import VaultError

if TYPE_CHECKING:
    from . import vault as _vault
else:  # looked up on vault when used, so a monkeypatched vault.<name> reaches this code
    from .vault_constants import VaultLookup

    _vault = VaultLookup()


def vault_migration_journal_path(path: Path) -> Path:
    """Return the journal used while promoting a vault to a newer format."""
    path = Path(path)
    return path.with_name(path.name + ".migration.json")


def _restore_bytes_atomically(path: Path, source: bytes) -> None:
    """Restore a known-good encrypted snapshot without test fault hooks."""
    path = Path(path)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.recover-", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(source)
            handle.flush()
            os.fsync(handle.fileno())
        _vault.replace_with_retry(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _keep_before_restore_copy(path: Path, current: bytes) -> Path:
    """Copy the encrypted vault about to be replaced to ``Backups/before-restore-*.json``.

    Same name as the copy a backup restore keeps, so the key-rotation report
    finds it. If the copy cannot be written, nothing is restored.
    """
    directory = Path(path).parent / "Backups"
    try:
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / f"before-restore-{time.time_ns()}.json"
        fd, name = tempfile.mkstemp(prefix=".lgk-", suffix=".tmp", dir=directory)
        temporary = Path(name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(current)
                handle.flush()
                os.fsync(handle.fileno())
            _vault.replace_with_retry(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)
    except OSError as exc:
        raise VaultError("Could not keep a copy of the vault before rolling back a migration") from exc
    return target


def _read_vault_migration_journal(path: Path) -> dict[str, Any] | None:
    journal_path = vault_migration_journal_path(path)
    try:
        raw = json.loads(journal_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError) as exc:
        raise VaultError("Vault migration journal is damaged; recovery is required") from exc
    if not isinstance(raw, dict):
        raise VaultError("Vault migration journal is malformed; recovery is required")
    try:
        version = int(raw.get("version", 0))
    except (TypeError, ValueError) as exc:
        raise VaultError("Vault migration journal version is malformed") from exc
    if version > VAULT_MIGRATION_JOURNAL_VERSION:
        raise VaultError("Vault migration journal was written by a newer version")
    if version < 1 or raw.get("operation") not in MIGRATION_OPERATIONS:
        raise VaultError("Unsupported vault migration journal")
    if version == 1 and raw.get("operation") != "catalog-v1-to-v2":
        raise VaultError("Unsupported vault migration journal")
    if raw.get("status") not in {"prepared", "publishing"}:
        raise VaultError("Vault migration journal status is unsupported")
    try:
        expected_path = Path(str(raw["vault_path"])).resolve()
        if expected_path != Path(path).resolve():
            raise ValueError
        backup = Path(str(raw["backup_path"])).resolve()
        backup.relative_to(Path(path).resolve().parent)
        if backup.is_symlink() or not backup.is_file():
            raise FileNotFoundError
        if len(str(raw["source_sha256"])) != 64 or len(str(raw["backup_sha256"])) != 64:
            raise ValueError
        source_generation = raw["source_generation"]
        if type(source_generation) is not int or not 0 <= source_generation <= 2**63 - 1:
            raise ValueError
        source_anchor = raw.get("source_anchor")
        if source_anchor is not None and (not isinstance(source_anchor, str) or len(source_anchor) > 128 * 1024):
            raise ValueError
    except (KeyError, TypeError, ValueError, OSError) as exc:
        raise VaultError("Vault migration journal is unsafe or incomplete") from exc
    return raw


def _recover_vault_migration(path: Path, *, in_process: bool = False) -> str | None:
    """Roll back an incomplete format promotion before opening the vault.

    The journal is unauthenticated (it is read before any key exists), so a
    journal found on disk may never lower the rollback anchor: the anchor on
    disk is kept, and a journal whose source generation is below it is
    discarded without restoring anything.  The anchor is only written after
    the promoted vault is published, so in that case the promotion completed.
    ``in_process`` is the failure path of a promotion this session just
    journaled; it restores the exact pre-migration anchor bytes as well.
    """
    path = Path(path)
    journal = _read_vault_migration_journal(path)
    if journal is None:
        return None
    if not in_process:
        anchor_generation, _upgrade = _vault._read_generation_anchor(path)
        if anchor_generation > int(journal["source_generation"]):
            _LOG.warning("Discarded a vault migration journal older than the rollback anchor.")
            vault_migration_journal_path(path).unlink(missing_ok=True)
            return "discarded"
    backup = Path(str(journal["backup_path"])).resolve()
    backup_bytes = _vault._read_bounded_bytes(backup)
    if hashlib.sha256(backup_bytes).hexdigest() != str(journal["backup_sha256"]):
        raise VaultError("Vault migration backup failed authentication")
    current = _vault._read_bounded_bytes(path) if path.exists() else b""
    source_digest = str(journal["source_sha256"])
    if hashlib.sha256(current).hexdigest() != source_digest:
        if current and not in_process:
            # The journal is unauthenticated: keep the vault it would replace.
            _keep_before_restore_copy(path, current)
        _restore_bytes_atomically(path, backup_bytes)
        # A journal found on disk keeps the current anchor, so the restored
        # copy must still satisfy it at the next unlock.
        if in_process:
            anchor = _vault._generation_anchor_path(path)
            source_anchor = journal.get("source_anchor")
            if isinstance(source_anchor, str):
                # Restore the exact pre-migration anchor bytes (MAC included).
                _restore_bytes_atomically(anchor, _b64d(source_anchor))
            else:
                anchor.unlink(missing_ok=True)
    vault_migration_journal_path(path).unlink(missing_ok=True)
    return "rolled_back"
