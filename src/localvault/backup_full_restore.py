"""Full backup (v2) reading, preflight and restore (re-exported by backup)."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
import uuid
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from localvault.module_lookup import ModuleLookup

from .backup_common import BackupError, _b64d, _kdf_parameters
from .backup_full_format import (
    FULL_BACKUP_AAD,
    FULL_BACKUP_FORMAT,
    FULL_BACKUP_VERSION,
    MAX_FULL_BACKUP_ENTRIES,
    MAX_FULL_BACKUP_HEADER_BYTES,
    MAX_FULL_BACKUP_MANIFEST_BYTES,
    MAX_FULL_BACKUP_MEMBER_BYTES,
    MAX_FULL_BACKUP_SETTINGS_BYTES,
    _current_device_settings,
    _full_cancelled,
    _full_canonical,
    _full_progress,
    _full_regular_file,
    _full_resolve_paths,
    _full_sha256,
    _full_validate_generation,
    _full_validate_json_object,
    _full_validate_settings,
    _full_validate_sidecar_header,
    _keep_device_settings,
    export_full_backup,
)
from .backup_single import (
    VAULT_PROMPT_ERRORS,
    _check_restore_rollback,
    _check_restore_targets,
    _current_catalog,
    _finish_phrase_restore,
    _forget_removal_watch,
    _restore_vault_ids,
    _sanitize_restored_session,
    _sanitize_restored_settings,
    _vault_secret,
    keep_current_shares,
)
from .file_lock import exclusive_writer
from .secret_text import SecretText
from .vault import (
    FactorSecrets,
)
from .vault_restore import (
    complete_restore_journal,
    create_restore_journal,
    recover_vault_restore,
    restore_component_digest,
    restore_rollback_dir,
    vault_restore_journal_path,
)

if TYPE_CHECKING:
    from . import backup as _backup
else:  # looked up on backup when used, so a monkeypatched backup.<name> reaches this code
    _backup = ModuleLookup("localvault.backup")


def _full_zip_read(archive: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int,
                   *, cancel: Callable[[], bool] | Any | None = None) -> bytes:
    if info.file_size > limit:
        raise BackupError("Full backup member is too large")
    chunks: list[bytes] = []
    total = 0
    try:
        with archive.open(info, "r") as handle:
            while True:
                _full_cancelled(cancel)
                chunk = handle.read(min(1024 * 1024, limit - total + 1))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > limit:
                    raise BackupError("Full backup member is too large")
    except BackupError:
        raise
    except (OSError, EOFError, RuntimeError, NotImplementedError, zipfile.BadZipFile) as exc:
        raise BackupError("Full backup is truncated or unreadable") from exc
    if total != info.file_size:
        raise BackupError("Full backup member length is inconsistent")
    return b"".join(chunks)


def _full_manifest_entries(manifest: dict[str, Any], header: dict[str, Any],
                           *, expected_version: int = FULL_BACKUP_VERSION) -> list[dict[str, Any]]:
    entries = manifest.get("entries")
    if manifest.get("version") != expected_version or not isinstance(entries, list):
        raise BackupError("Full backup manifest is malformed")
    if len(entries) != header.get("entry_count") or not 2 <= len(entries) <= MAX_FULL_BACKUP_ENTRIES:
        raise BackupError("Full backup entry count is invalid")
    profile_name = manifest.get("profile_name")
    if not isinstance(profile_name, str) or not 1 <= len(profile_name) <= 256 or "\x00" in profile_name:
        raise BackupError("Full backup profile name is malformed")
    result: list[dict[str, Any]] = []
    seen_members: set[str] = set()
    seen_targets: set[str] = set()
    kinds: set[str] = set()
    for index, raw in enumerate(entries):
        if not isinstance(raw, dict):
            raise BackupError("Full backup manifest entry is malformed")
        allowed = {"kind", "target", "size", "sha256", "member", "attachment_id", "sidecar_size"}
        if set(raw) - allowed:
            raise BackupError("Full backup manifest contains unsupported fields")
        kind, target, member = raw.get("kind"), raw.get("target"), raw.get("member")
        if kind not in {"vault", "settings", "generation", "attachment"} or not isinstance(target, str):
            raise BackupError("Full backup manifest entry type is invalid")
        expected_member = f"data/{index:08d}.bin"
        if member != expected_member or member in seen_members:
            raise BackupError("Full backup data member name is invalid")
        if kind == "vault" and target != "vault.json":
            raise BackupError("Full backup vault target is invalid")
        if kind == "settings" and target != "settings.json":
            raise BackupError("Full backup settings target is invalid")
        if kind == "generation" and target != "generation.json":
            raise BackupError("Full backup generation target is invalid")
        if kind == "attachment":
            attachment_id = raw.get("attachment_id")
            try:
                attachment_id = str(uuid.UUID(str(attachment_id)))
            except (ValueError, TypeError, AttributeError):
                raise BackupError("Full backup attachment ID is invalid") from None
            if target != f"{attachment_id}.blob" or raw.get("sidecar_size") is None:
                raise BackupError("Full backup attachment target is invalid")
            raw = {**raw, "attachment_id": attachment_id}
        if target in seen_targets:
            raise BackupError("Full backup contains duplicate targets")
        size = raw.get("size")
        digest = raw.get("sha256")
        if type(size) is not int or not 0 <= size <= MAX_FULL_BACKUP_MEMBER_BYTES:
            raise BackupError("Full backup member size is invalid")
        if (not isinstance(digest, str) or len(digest) != 64
                or any(char not in "0123456789abcdefABCDEF" for char in digest)):
            raise BackupError("Full backup member digest is invalid")
        if kind == "attachment" and (type(raw.get("sidecar_size")) is not int or raw["sidecar_size"] < 0):
            raise BackupError("Full backup sidecar size is invalid")
        seen_members.add(member)
        seen_targets.add(target)
        kinds.add(kind)
        result.append({**raw, "sha256": digest.lower()})
    if kinds & {"vault"} == set() or "settings" not in kinds:
        raise BackupError("Full backup is missing vault or settings")
    if sum(raw["kind"] == "vault" for raw in result) != 1 or sum(raw["kind"] == "settings" for raw in result) != 1:
        raise BackupError("Full backup contains duplicate vault or settings entries")
    if sum(raw["kind"] == "generation" for raw in result) > 1:
        raise BackupError("Full backup contains duplicate generation metadata")
    return result


def _full_read_container(
    source: Path,
    backup_password: str | SecretText,
    *,
    on_entry: Callable[[dict[str, Any], bytes], None],
    cancel: Callable[[], bool] | Any | None = None,
    progress: Callable[..., Any] | None = None,
    _data_key: bytes | bytearray | None = None,
) -> dict[str, Any]:
    """Read and authenticate a full backup.  Version 2 (password) is read below; version 3 (to a backup public key)
    branches to ``_full_read_v3`` right after the header parses.  ``_data_key`` is internal (the v3 writer's
    self-verify, design 9.1) and is refused for v2."""
    source = Path(source)
    _full_regular_file(source, "Full backup")
    try:
        if source.stat().st_size > _backup.MAX_FULL_BACKUP_BYTES:
            raise BackupError("Full backup is too large")
        with zipfile.ZipFile(source, "r") as archive:
            infos = archive.infolist()
            if len(infos) < 4 or len(infos) > MAX_FULL_BACKUP_ENTRIES + 2:
                raise BackupError("Full backup has too many archive members")
            info_by_name: dict[str, zipfile.ZipInfo] = {}
            for info in infos:
                name = info.filename
                if name in info_by_name or name not in {"header.json", "manifest.bin"} and not (
                    isinstance(name, str) and name.startswith("data/") and name.endswith(".bin")
                ):
                    raise BackupError("Full backup contains an unsafe archive member")
                if not isinstance(name, str) or "\x00" in name or name.startswith(("/", "\\")) or ".." in name.split("/"):
                    raise BackupError("Full backup contains an unsafe archive member")
                if info.flag_bits & 0x1 or info.compress_type != zipfile.ZIP_STORED:
                    raise BackupError("Full backup compression or ZIP encryption is unsupported")
                if info.file_size > MAX_FULL_BACKUP_MEMBER_BYTES + 64 * 1024:
                    raise BackupError("Full backup member is too large")
                info_by_name[name] = info
            if set(info_by_name) - {"header.json", "manifest.bin"} and any(
                not name.startswith("data/") for name in info_by_name if name not in {"header.json", "manifest.bin"}
            ):
                raise BackupError("Full backup contains an unsafe archive member")
            header_data = _full_zip_read(archive, info_by_name.get("header.json") or (_ for _ in ()).throw(BackupError("Missing full backup header")),
                                         MAX_FULL_BACKUP_HEADER_BYTES, cancel=cancel)
            header = _full_validate_json_object(header_data, "Full backup header")
            if (header.get("format") == FULL_BACKUP_FORMAT and type(header.get("version")) is int
                    and header.get("version") == _backup.FULL_BACKUP_V3_VERSION):
                return _backup._full_read_v3(archive, info_by_name, header_data, header, backup_password,
                                     data_key=_data_key, on_entry=on_entry, cancel=cancel, progress=progress)
            if _data_key is not None:
                raise BackupError("Unsupported full backup format")
            if header.get("format") != FULL_BACKUP_FORMAT or header.get("version") != FULL_BACKUP_VERSION:
                raise BackupError("Unsupported full backup format")
            kdf = header.get("kdf")
            cipher = header.get("cipher")
            if (not isinstance(kdf, dict) or not isinstance(cipher, dict)
                    or cipher.get("name") != "aes-256-gcm" or cipher.get("nonce_bytes") != 12
                    or cipher.get("tag_bytes") != 16):
                raise BackupError("Unsupported full backup encryption parameters")
            _kdf_parameters(kdf)
            salt = _b64d(kdf.get("salt", ""))
            if len(salt) != 16:
                raise BackupError("Malformed full backup KDF salt")
            entry_count = header.get("entry_count")
            if type(entry_count) is not int or not 2 <= entry_count <= MAX_FULL_BACKUP_ENTRIES:
                raise BackupError("Full backup entry count is invalid")
            manifest_info = info_by_name.get("manifest.bin")
            if manifest_info is None:
                raise BackupError("Missing full backup manifest")
            manifest_blob = _full_zip_read(archive, manifest_info, MAX_FULL_BACKUP_MANIFEST_BYTES + 64, cancel=cancel)
            if len(manifest_blob) < 12 + 16:
                raise BackupError("Full backup manifest is truncated")
            key = _backup._derive(backup_password, salt, kdf)
            try:
                manifest_data = AESGCM(key).decrypt(
                    manifest_blob[:12], manifest_blob[12:], FULL_BACKUP_AAD + header_data
                )
            except InvalidTag:
                raise BackupError("Wrong backup password or modified full backup") from None
            if len(manifest_data) > MAX_FULL_BACKUP_MANIFEST_BYTES:
                raise BackupError("Full backup manifest is too large")
            manifest = _full_validate_json_object(manifest_data, "Full backup manifest")
            entries = _full_manifest_entries(manifest, header)
            expected_names = {"header.json", "manifest.bin"} | {entry["member"] for entry in entries}
            if set(info_by_name) != expected_names:
                raise BackupError("Full backup members do not match its manifest")
            manifest_digest = hashlib.sha256(manifest_data).digest()
            for index, entry in enumerate(entries, start=1):
                _full_cancelled(cancel)
                info = info_by_name[entry["member"]]
                if info.file_size != entry["size"] + 12 + 16:
                    raise BackupError("Full backup member size does not match its manifest")
                blob = _full_zip_read(archive, info, MAX_FULL_BACKUP_MEMBER_BYTES + 64 * 1024, cancel=cancel)
                aad = FULL_BACKUP_AAD + header_data + manifest_digest + entry["member"].encode("ascii")
                try:
                    data = AESGCM(key).decrypt(blob[:12], blob[12:], aad)
                except InvalidTag:
                    raise BackupError("Wrong backup password or modified full backup") from None
                if len(data) != entry["size"] or _full_sha256(data) != entry["sha256"]:
                    raise BackupError("Full backup member authentication failed")
                on_entry(entry, data)
                _full_progress(progress, "import", index, len(entries))
            return {"manifest": manifest, "header": header, "entries": entries}
    except BackupError:
        raise
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, zipfile.BadZipFile, RecursionError,
            NotImplementedError, RuntimeError, EOFError) as exc:
        raise BackupError("Could not read full backup") from exc


def _full_validate_staged_vault(
    vault_path: Path,
    attachment_dir: Path,
    *,
    vault_password: SecretText | None,
    attachment_quota_bytes: int,
    cancel: Callable[[], bool] | Any | None = None,
    progress: Callable[..., Any] | None = None,
    factors: FactorSecrets | None = None,
    recovery_phrase: str | None = None,
) -> dict[str, Any]:
    from .vault import VaultError, _read_vault_header

    try:
        _read_vault_header(vault_path)
    except (VaultError, OSError, ValueError, TypeError) as exc:
        raise BackupError("Full backup contains an invalid encrypted vault") from exc
    if not 1 <= int(attachment_quota_bytes) <= 1024 * 1024 * 1024:
        raise BackupError("Attachment quota is outside the accepted bound")
    if vault_password is None:
        return {"verified": False, "entries": None, "attachments": None}
    try:
        session = _backup._open_backup_vault(vault_path, vault_password, factors=factors, recovery_phrase=recovery_phrase)
    except VAULT_PROMPT_ERRORS:
        raise
    except Exception as exc:  # noqa: BLE001 - do not leak vault parser details
        raise BackupError("Backup vault could not be unlocked with the supplied master password") from exc
    try:
        from .attachments import AttachmentStore
        store = AttachmentStore(session, quota_bytes=int(attachment_quota_bytes))
        store.root = Path(attachment_dir)
        records = list(session._payload.get("attachments", []))
        for index, record in enumerate(records, start=1):
            _full_cancelled(cancel)
            store.read_bytes(record["id"], cancel=cancel)
            _full_progress(progress, "validate-attachments", index, len(records))
        if store.usage_bytes() > int(attachment_quota_bytes):
            raise BackupError("Restored attachments exceed the attachment quota")
        return {
            "verified": True,
            "entries": len(session.summaries()),
            "deleted_entries": len(session.trash_summaries()),
            # Every saved item (logins and the other kinds), as the restore prompt counts them.
            "items": sum(len(session._payload.get(key) or []) for key in ("entries", "items")),
            "attachments": len(records),
        }
    except BackupError:
        raise
    except Exception as exc:  # noqa: BLE001 - normalize catalog/sidecar failures
        from .attachments import AttachmentError
        # Attachment/vault errors carry fixed, secret-free messages; surface
        # them so a failed check names the actual problem.
        detail = f": {exc}" if isinstance(exc, (AttachmentError, VaultError)) else f" ({type(exc).__name__})"
        raise BackupError(f"Backup catalog or attachment sidecar validation failed{detail}") from exc
    finally:
        session.lock()


def _full_sanitize_staged_vault(staged_vault: Path, vault_password: SecretText, *, destination_vault: Path,
                                allow_rollback: bool, factors: FactorSecrets | None = None,
                                recovery_phrase: str | None = None,
                                drop_current_shares: bool = False) -> tuple[list[str], Any]:
    """Apply the restore rollback check and sanitising to the staged copy before publication.

    With ``recovery_phrase`` the copy opens with the phrase and ``vault_password`` becomes its new master
    password; the dropped factor kinds are returned (``[]`` otherwise).  The staged copy's session is returned
    still open: once the copy is published, it sets the destination's rollback marks (``mark_restored``); the
    caller locks it.  Until then nothing outside the folder names the destination.
    """
    try:
        session = _backup._open_backup_vault(staged_vault, vault_password, factors=factors, recovery_phrase=recovery_phrase)
    except VAULT_PROMPT_ERRORS:
        raise
    except Exception as exc:  # noqa: BLE001 - do not leak vault parser details
        raise BackupError("Backup vault could not be unlocked with the supplied master password") from exc
    try:
        # Raises RollbackRequiresConfirmation before anything is written.
        _check_restore_rollback(session, destination_vault, allow_rollback=allow_rollback)
        # Shared collections are never restored from a backup: the replaced vault's shares are kept.
        current = _current_catalog(destination_vault, vault_password, factors=factors,
                                   drop_current_shares=drop_current_shares)
        with session.transaction():
            _sanitize_restored_session(session)  # also clears the Hello, face and security-key bindings
            keep_current_shares(session._require_payload(), current)
        removed = _finish_phrase_restore(session, vault_password) if recovery_phrase is not None else []
        return removed, session
    except BaseException:
        session.lock()
        raise


def _full_profile_nonempty(path: Path) -> bool:
    if not path.exists():
        return False
    if path.is_symlink() or not path.is_dir():
        return True
    try:
        return any(path.iterdir())
    except OSError:
        return True


def _full_existing(path: Path) -> bool:
    return path.is_symlink() or path.exists()


def _full_make_pre_restore_backup(
    *,
    destination_root: Path,
    vault_file: Path,
    settings_file: Path | None,
    attachment_dir: Path,
    backup_password: str | SecretText,
) -> Path:
    if not _full_existing(vault_file):
        raise BackupError("Replacement requires an existing vault to back up first")
    backup_dir = destination_root / "Backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    candidate = backup_dir / f"before-restore-{time.time_ns()}-{os.getpid()}.lgk"
    export_full_backup(
        candidate,
        vault_file=vault_file,
        settings_file=settings_file,
        attachment_store_dir=attachment_dir,
        profile_name=destination_root.name or "Previous profile",
        backup_password=backup_password,
    )
    return candidate


def _full_publish(
    stage_root: Path,
    *,
    profile_dir: Path | None,
    vault_file: Path,
    settings_file: Path | None,
    attachment_dir: Path,
    anchor: Path,
    replace: bool,
    journal_restore: bool = True,
    lock_held: bool = False,
) -> dict[str, Any] | None:
    targets: list[tuple[Path, Path, bool]] = [
        (stage_root / vault_file.name, vault_file, True),
        (stage_root / attachment_dir.name, attachment_dir, True),
    ]
    if settings_file is not None:
        targets.append((stage_root / settings_file.name, settings_file, True))
    stage_anchor = stage_root / anchor.name
    if stage_anchor.exists() or replace:
        targets.append((stage_anchor, anchor, stage_anchor.exists()))
    _check_restore_targets(vault_file, [target for _stage, target, _required in targets])
    rollback_parent = vault_file.parent
    rollback_dir = restore_rollback_dir(vault_file)
    moved_old: list[tuple[Path, Path]] = []
    moved_new: list[Path] = []
    created_parents: list[Path] = []
    journal: dict[str, Any] | None = None
    preserve_rollback = False
    try:
        # The recovery record lives beside the vault, so create its parent only when the commit starts.
        missing: list[Path] = []
        cursor = rollback_parent
        while not cursor.exists() and cursor.parent != cursor:
            missing.append(cursor)
            cursor = cursor.parent
        for parent in reversed(missing):
            parent.mkdir()
            created_parents.append(parent)
        for _stage, target, _required in targets:
            if target.parent.resolve() != rollback_parent.resolve():
                raise BackupError("Full restore profile components must share the vault directory")
            if target.exists() and (target.is_symlink() or getattr(target, "is_junction", lambda: False)()):
                raise BackupError("A profile component cannot be safely replaced")
        if journal_restore:
            components: list[dict[str, Any]] = []
            for index, (_stage, target, _required) in enumerate(targets):
                existed = _full_existing(target)
                components.append({"target": target.name, "backup": f"{index}-{target.name}",
                                   "existed": existed,
                                   "old_sha256": restore_component_digest(target) if existed else None})
            headers: list[Any] = []
            for candidate in (vault_file, stage_root / vault_file.name):
                if _full_existing(candidate):
                    headers.append(json.loads(_backup._read_bounded_bytes(candidate)))
            ids = _restore_vault_ids(*headers)
            journal = create_restore_journal(vault_file, kind="full", rollback_dir=rollback_dir,
                                             components=components, vault_ids=ids)
        else:
            rollback_dir.mkdir(parents=True, exist_ok=False)
        for index, (_stage, target, _required) in enumerate(targets):
            if _full_existing(target):
                if not replace:
                    raise BackupError("Destination already contains a profile component")
                old = rollback_dir / f"{index}-{target.name}"
                os.replace(target, old)
                moved_old.append((old, target))
        for stage, target, required in targets:
            if not stage.exists():
                if required:
                    raise BackupError("Full backup staging data is incomplete")
                continue
            if not target.parent.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                created_parents.append(target.parent)
            os.replace(stage, target)
            moved_new.append(target)
    except Exception as exc:
        if journal is not None:
            try:
                recover_vault_restore(vault_file, lock_held=lock_held)
            except Exception as recovery_error:
                raise BackupError(f"Could not recover the previous profile; it is kept in {rollback_dir}") \
                    from recovery_error
            raise BackupError("Could not publish restored profile") from exc
        for target in reversed(moved_new):
            try:
                if target.is_dir() and not target.is_symlink():
                    shutil.rmtree(target)
                else:
                    target.unlink(missing_ok=True)
            except OSError:
                # Best-effort file/OS step: failure is harmless here, so it is ignored.
                pass
        keep_rollback = False
        for old, target in reversed(moved_old):
            try:
                os.replace(old, target)
            except OSError:
                # The previous profile could not be put back: keep the rollback
                # copy (it holds the old vault) and name it in the error.
                keep_rollback = True
        if keep_rollback:
            preserve_rollback = True
            raise BackupError(f"Could not put the previous profile back; it is kept in {rollback_dir}") from exc
        if isinstance(exc, BackupError):
            raise
        raise BackupError("Could not publish restored profile") from exc
    finally:
        if not preserve_rollback and (journal is None or not vault_restore_journal_path(vault_file).exists()):
            shutil.rmtree(rollback_dir, ignore_errors=True)
        for parent in reversed(created_parents):
            try:
                parent.rmdir()
            except OSError:
                # Best-effort file/OS step: failure is harmless here, so it is ignored.
                pass
    return journal


def _full_restore_stage_parent(vault_file: Path, *, dry_run: bool, stage_parent: Path | None) -> Path:
    """Where a full restore stages its decrypted inner layer: never beside the backup file.

    A dry run stages in the owner-only private temporary folder.  A real restore stages there too when it is on
    the destination's volume, and otherwise in the destination's nearest existing folder, so the final
    ``os.replace`` stays on one volume.  The destination itself is never created here.
    """
    if stage_parent is not None:
        return Path(stage_parent)
    if dry_run:
        try:
            return _backup.private_temp_root()
        except OSError as exc:
            raise BackupError("Could not create the private staging folder") from exc
    existing = Path(vault_file).parent
    while not existing.exists() and existing.parent != existing:
        existing = existing.parent
    try:
        private = _backup.private_temp_root()
        if private.stat().st_dev == existing.stat().st_dev:
            return private
    except OSError:
        # Best-effort file/OS step: failure is harmless here, so it is ignored.
        pass
    return existing


def restore_full_backup(source: Path, **kwargs: Any) -> dict[str, Any]:
    """Preflight and atomically restore a complete v2 profile (see ``_restore_full_backup``).

    ``vault_password`` may be a ``str`` or a ``SecretText``; it is converted once here and the
    same buffer is used for every unlock.  A ``str`` copy is wiped before return, a ``SecretText``
    stays the caller's.
    """
    vault_password = kwargs.pop("vault_password", None)
    if vault_password is None:
        return _restore_full_backup(source, vault_password=None, **kwargs)
    secret, owned = _vault_secret(vault_password,
                                  "Backup vault could not be unlocked with the supplied master password")
    try:
        return _restore_full_backup(source, vault_password=secret, **kwargs)
    finally:
        if owned:
            secret.wipe()


def _restore_full_backup(
    source: Path,
    *,
    profile_dir: Path | None = None,
    vault_file: Path | None = None,
    settings_file: Path | None = None,
    attachment_store_dir: Path | None = None,
    attachment_store: Path | None = None,
    backup_password: str | SecretText,
    vault_password: SecretText | None = None,
    factors: FactorSecrets | None = None,
    recovery_phrase: str | None = None,
    validate_vault_password: bool = False,
    validate_master_password: bool = False,
    replace: bool = False,
    allow_rollback: bool = False,
    drop_current_shares: bool = False,
    dry_run: bool = False,
    attachment_quota_bytes: int = 1024 * 1024 * 1024,
    cancel: Callable[[], bool] | Any | None = None,
    progress: Callable[..., Any] | None = None,
    _data_key: bytes | bytearray | None = None,
    _stage_parent: Path | None = None,
    _heir_restore: bool = False,
    _mark_destination: bool = True,
) -> dict[str, Any]:
    """Preflight and atomically restore a complete v2 (or v3) profile.

    ``_data_key`` is internal: the v3 writer's self-verify (design 9.1) runs this as a dry run with the data key
    instead of a password.  It is refused for anything but a dry run.  ``_stage_parent`` (internal, dry runs
    only) names the staging folder; without it a dry run stages in ``private_temp_root()`` and a real restore on
    the destination's volume (``_full_restore_stage_parent``), never beside ``source``, which may be a mirror
    (cloud) folder.

    With the master password, the destination's rollback marks are set to the restored generation once the
    profile is published, never before.  ``_mark_destination=False`` (internal): the destination is itself a
    staging folder the caller renames into place and marks there (``recovery.restore_as_new_profile``,
    ``heir_flow.combine_and_restore``).

    ``vault_password`` is already a ``SecretText`` here; the caller owns it.

    A v4 vault (key file / YubiKey) needs ``factors``; without them every unlock below raises
    ``FactorRequired`` before its Argon2 runs, and nothing is published.  ``recovery_phrase`` opens the
    vault with its phrase instead: ``vault_password`` is then the restored vault's new master password,
    the factors are dropped and ``factors_removed`` in the result lists them.

    The only temporary files are encrypted vault JSON and already encrypted
    attachment sidecars.  Settings stay in memory until the destination commit.

    Like ``restore_verified_backup``, the restored profile has autostart,
    external requests and automatic sign-in switched off, and (when the vault
    master password is supplied) every credential's automatic sign-in and
    desktop-fill approval and the Windows Hello / camera bindings revoked.
    Replacing an existing vault requires the master password, and replacing
    one that is newer than the backup (or belongs to another key lineage)
    raises ``RollbackRequiresConfirmation`` before anything is written unless
    ``allow_rollback`` is set.
    """
    if (validate_vault_password or validate_master_password) and vault_password is None:
        raise BackupError("A vault master password is required for requested validation")
    if recovery_phrase is not None and vault_password is None:
        raise BackupError("A new vault master password is required for a recovery-phrase restore")
    # A data key opens a v3 file without its password: the writer's self-verify (a dry run), or an emergency
    # access restore (``heir_flow`` passes ``_heir_restore=True``), which also needs the vault's recovery phrase
    # to open the profile inside.  Nothing else may restore with a raw data key.
    heir_restore = _heir_restore is True and recovery_phrase is not None
    if (_data_key is not None and not dry_run and not heir_restore) or \
            (_stage_parent is not None and not dry_run):
        raise BackupError("A data key is accepted only for a verification dry run")
    root, vault_file, settings_file, attachment_dir, anchor = _full_resolve_paths(
        profile_dir=profile_dir,
        vault_file=vault_file,
        settings_file=settings_file,
        attachment_store_dir=attachment_store_dir,
        attachment_store=attachment_store,
    )
    original_vault_bytes = None
    if not dry_run:
        targets = [vault_file, attachment_dir, anchor]
        if settings_file is not None:
            targets.append(settings_file)
        _check_restore_targets(vault_file, targets)
        recover_vault_restore(vault_file)
        if _full_existing(vault_file) and (vault_file.is_symlink()
                                           or getattr(vault_file, "is_junction", lambda: False)()):
            raise BackupError("The destination vault cannot be safely replaced")
        original_vault_bytes = _backup._read_bounded_bytes(vault_file) if vault_file.exists() else None
    if profile_dir is not None and _full_existing(root) and not replace and _full_profile_nonempty(root):
        raise BackupError("Destination profile already exists")
    if not replace:
        for target in (vault_file, settings_file, attachment_dir, anchor):
            if target is not None and _full_existing(target):
                raise BackupError("Destination already contains a profile component")
    elif not dry_run and vault_password is None and (_full_existing(vault_file) or _full_existing(anchor)):
        raise BackupError("Replacing an existing vault requires the backup's vault master password")
    # Stage in a separate folder until every authenticated member and the vault have passed validation, so
    # dry-run and failed restores never create destination directories as a side effect.  Never
    # beside the source: it may be a mirror (cloud) folder, and the stage holds the backup's inner layer with the
    # backup-password layer removed (scan core 3, M1).
    stage_root = _backup._full_temp_dir(_full_restore_stage_parent(vault_file, dry_run=dry_run, stage_parent=_stage_parent),
                                ".lgk-full-restore-")
    stage_attachment_dir = stage_root / attachment_dir.name
    stage_attachment_dir.mkdir(parents=True, exist_ok=True)
    settings_holder: dict[str, Any] = {}
    counts = {"attachments": 0, "attachment_bytes": 0}

    def on_entry(entry: dict[str, Any], data: bytes) -> None:
        kind = entry["kind"]
        if kind == "vault":
            _backup._full_atomic_bytes(stage_root / vault_file.name, data)
        elif kind == "settings":
            if len(data) > MAX_FULL_BACKUP_SETTINGS_BYTES:
                raise BackupError("Restored settings are too large")
            settings_holder["value"] = _full_validate_settings(_full_validate_json_object(data, "Restored settings"))
        elif kind == "generation":
            _full_validate_generation(data)
            _backup._full_atomic_bytes(stage_root / anchor.name, data)
        elif kind == "attachment":
            attachment_id = entry["attachment_id"]
            parsed = _full_validate_sidecar_header(data, expected_id=attachment_id)
            if parsed["size"] != entry["sidecar_size"]:
                raise BackupError("Attachment sidecar metadata does not match its manifest")
            if counts["attachment_bytes"] + len(data) > int(attachment_quota_bytes) + 64 * 1024 * max(1, counts["attachments"] + 1):
                raise BackupError("Restored attachments exceed the attachment quota")
            _backup._full_atomic_bytes(stage_attachment_dir / f"{attachment_id}.blob", data)
            counts["attachments"] += 1
            counts["attachment_bytes"] += parsed["size"]
        else:
            raise BackupError("Unsupported full backup entry")

    pre_restore_backup: Path | None = None
    pre_restore_backup_dir = root / "Backups"
    pre_restore_backup_dir_existed = _full_existing(pre_restore_backup_dir)
    published = False
    staged_session: Any = None
    try:
        container_info = _full_read_container(
            source,
            backup_password,
            on_entry=on_entry,
            cancel=cancel,
            progress=progress,
            _data_key=_data_key,
        )
        if not settings_holder or not (stage_root / vault_file.name).exists():
            raise BackupError("Full backup is missing required profile data")
        validation = _full_validate_staged_vault(
            stage_root / vault_file.name,
            stage_attachment_dir,
            vault_password=vault_password,
            attachment_quota_bytes=int(attachment_quota_bytes),
            factors=factors,
            recovery_phrase=recovery_phrase,
        )
        # Quota is measured against the real sidecar ciphertext store as the
        # attachment service does, not only against plaintext record sizes.
        if sum(path.stat().st_size for path in stage_attachment_dir.glob("*.blob")) > int(attachment_quota_bytes):
            raise BackupError("Restored attachments exceed the attachment quota")
        info = {
            "version": container_info["header"]["version"],
            "profile_name": container_info["manifest"]["profile_name"],
            "entries": len(container_info["entries"]),
            "attachments": counts["attachments"],
            "attachment_bytes": counts["attachment_bytes"],
            "verified_vault": bool(validation.get("verified")),
            "dry_run": bool(dry_run),
        }
        if validation.get("entries") is not None:
            info.update({"vault_entries": validation["entries"], "deleted_entries": validation["deleted_entries"]})
            if type(validation.get("items")) is int:
                info["vault_items"] = validation["items"]
        if dry_run:
            return info
        _full_cancelled(cancel)
        _sanitize_restored_settings(settings_holder["value"])
        if vault_password is not None:
            removed, staged_session = _backup._full_sanitize_staged_vault(
                stage_root / vault_file.name, vault_password, destination_vault=vault_file,
                allow_rollback=allow_rollback, factors=factors, recovery_phrase=recovery_phrase,
                drop_current_shares=drop_current_shares)
            if removed:
                info["factors_removed"] = removed
        _full_cancelled(cancel)
        if not dry_run:
            headers = [_full_validate_json_object(_backup._read_bounded_bytes(stage_root / vault_file.name),
                                                 "Restore vault header")]
            if original_vault_bytes is not None:
                headers.append(_full_validate_json_object(original_vault_bytes, "Restore vault header"))
            _restore_vault_ids(*headers)
        # The destination parent is created by _full_publish only when the
        # final commit starts, and its rollback cleanup removes an empty one
        # if publication fails.
        if replace and (_full_existing(vault_file) or (profile_dir is not None and _full_profile_nonempty(root))):
            pre_restore_backup = _backup._full_make_pre_restore_backup(
                destination_root=root,
                vault_file=vault_file,
                settings_file=settings_file,
                attachment_dir=attachment_dir,
                backup_password=backup_password,
            )
        if settings_file is not None:
            _keep_device_settings(settings_holder["value"], _current_device_settings(settings_file))
            _backup._full_atomic_bytes(stage_root / settings_file.name, _full_canonical(settings_holder["value"]))
        with exclusive_writer(vault_file):
            recover_vault_restore(vault_file, lock_held=True)
            if staged_session is not None:
                _check_restore_rollback(staged_session, vault_file, allow_rollback=allow_rollback)
            current_vault_bytes = _backup._read_bounded_bytes(vault_file) if vault_file.exists() else None
            if current_vault_bytes != original_vault_bytes:
                raise BackupError("Vault changed while full restore was being prepared")
            journal = _backup._full_publish(
                stage_root,
                profile_dir=profile_dir,
                vault_file=vault_file,
                settings_file=settings_file,
                attachment_dir=attachment_dir,
                anchor=anchor,
                replace=replace,
                journal_restore=_mark_destination,
                lock_held=True,
            )
            published = True
            try:
                if staged_session is not None and _mark_destination:
                    # The destination marks belong to the published vault.
                    staged_session.mark_restored(vault_file)
                _forget_removal_watch(vault_file)
                if journal is not None:
                    complete_restore_journal(vault_file, journal)
            except Exception:
                # Keep the pre-restore backup if recovery fails. A crash leaves the journal for the next
                # opener, while an ordinary failure can restore the old profile immediately.
                if journal is not None:
                    if recover_vault_restore(vault_file, lock_held=True) == "rolled_back":
                        published = False
                raise
        return info
    except BackupError:
        raise
    except (OSError, ValueError, TypeError) as exc:
        raise BackupError("Full backup restore failed") from exc
    finally:
        if staged_session is not None:
            staged_session.lock()
        if not published:
            if pre_restore_backup is not None:
                pre_restore_backup.unlink(missing_ok=True)
            if not pre_restore_backup_dir_existed and pre_restore_backup_dir.is_dir():
                try:
                    next(pre_restore_backup_dir.iterdir())
                except StopIteration:
                    pre_restore_backup_dir.rmdir()
                except OSError:
                    # Best-effort file/OS step: failure is harmless here, so it is ignored.
                    pass
        shutil.rmtree(stage_root, ignore_errors=True)


def preflight_full_backup(source: Path, **kwargs: Any) -> dict[str, Any]:
    """Run full-backup restore validation without touching the destination."""
    kwargs["dry_run"] = True
    return _backup.restore_full_backup(source, **kwargs)


# Explicit aliases make the v2 API discoverable while retaining the shorter
# names used by early M3 callers.
export_encrypted_full_backup = export_full_backup
restore_encrypted_full_backup = restore_full_backup
verify_full_backup = preflight_full_backup
