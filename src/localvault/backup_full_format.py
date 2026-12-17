"""Full backup (v2) format, bounds, validators and export (re-exported by backup)."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import tempfile
import time
import uuid
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from localvault.module_lookup import ModuleLookup

from .backup_common import BACKUP_KDF, BackupError, _b64e, _new_kdf
from .config import read_json

if TYPE_CHECKING:
    from . import backup as _backup
    from .secret_text import SecretText
else:  # looked up on backup when used, so a monkeypatched backup.<name> reaches this code
    _backup = ModuleLookup("localvault.backup")


# Full profile backups are deliberately a separate format.  The v1 limit above
# is part of the compatibility contract and must not be raised for old .lgk
# envelopes.
FULL_BACKUP_VERSION = 2
FULL_BACKUP_FORMAT = "localgatekeys-full-backup"
FULL_BACKUP_AAD = b"localgatekeys|encrypted-full-profile-backup|v2"
FULL_BACKUP_KDF = dict(BACKUP_KDF)
MAX_FULL_BACKUP_BYTES = 2 * 1024 * 1024 * 1024
MAX_FULL_BACKUP_ENTRIES = 20_005  # catalog attachment bound plus vault/settings metadata
MAX_FULL_BACKUP_MEMBER_BYTES = 32 * 1024 * 1024
MAX_FULL_BACKUP_MANIFEST_BYTES = 32 * 1024 * 1024
MAX_FULL_BACKUP_HEADER_BYTES = 64 * 1024
MAX_FULL_BACKUP_SETTINGS_BYTES = 1 * 1024 * 1024

# Names used by callers that adopted the M3 terminology before the final
# constants were chosen.  Keeping these aliases costs nothing and makes the
# size/entry bounds straightforward to discover.
MAX_BACKUP_V2_BYTES = MAX_FULL_BACKUP_BYTES
MAX_FULL_ARCHIVE_BYTES = MAX_FULL_BACKUP_BYTES
MAX_BACKUP_V2_ENTRIES = MAX_FULL_BACKUP_ENTRIES


class BackupCancelled(BackupError):
    """A full backup operation was cancelled before publication."""


def _full_cancelled(cancel: Callable[[], bool] | Any | None) -> None:
    if cancel is None:
        return
    try:
        value = cancel.is_set() if hasattr(cancel, "is_set") else bool(cancel())
    except Exception as exc:  # noqa: BLE001
        raise BackupCancelled("Backup operation was cancelled") from exc
    if value:
        raise BackupCancelled("Backup operation was cancelled")


def _full_progress(
    callback: Callable[..., Any] | None,
    phase: str,
    completed: int,
    total: int,
) -> None:
    """Call progress hooks with metadata only; never pass names or data."""
    if callback is None:
        return
    event = {"phase": phase, "completed": int(completed), "total": int(total)}
    try:
        callback(phase, int(completed), int(total))
    except TypeError:
        try:
            callback(event)
        except TypeError:
            callback(int(completed), int(total))


def _full_regular_file(path: Path, label: str) -> None:
    if path.is_symlink() or not path.is_file():
        raise BackupError(f"{label} must be a regular non-symlink file")


def _full_bounded_read(
    path: Path,
    limit: int,
    *,
    label: str,
    cancel: Callable[[], bool] | Any | None = None,
    progress: Callable[..., Any] | None = None,
    phase: str = "read",
) -> bytes:
    path = Path(path)
    _full_regular_file(path, label)
    try:
        size = path.stat().st_size
        if size > limit:
            raise BackupError(f"{label} is too large")
        chunks: list[bytes] = []
        total = 0
        with path.open("rb") as handle:
            while True:
                _full_cancelled(cancel)
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > limit:
                    raise BackupError(f"{label} is too large")
                _full_progress(progress, phase, total, max(size, total))
        if path.stat().st_size != size:
            raise BackupError(f"{label} changed while it was being read")
        return b"".join(chunks)
    except BackupError:
        raise
    except OSError as exc:
        raise BackupError(f"Could not read {label}") from exc


def _full_atomic_bytes(path: Path, data: bytes) -> None:
    """Write bounded binary data atomically, with no destination plaintext temp."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".lgk-full-", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _full_temp_dir(parent: Path, prefix: str) -> Path:
    """Create a random working directory usable by the current Windows user."""
    parent = Path(parent)
    try:
        parent.mkdir(parents=True, exist_ok=True)
        for _ in range(16):
            candidate = parent / f"{prefix}{uuid.uuid4().hex}"
            try:
                candidate.mkdir()
                return candidate
            except FileExistsError:
                continue
    except OSError as exc:
        raise BackupError("Could not create full backup staging directory") from exc
    raise BackupError("Could not create a unique full backup staging directory")


def _full_canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _full_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _full_validate_settings(value: Any) -> dict[str, Any]:
    """Normalize settings through the same bounds used by AppSettings.save."""
    from .hotkey import normalize_hotkey
    from .settings import (
        LOADABLE_SETTINGS_VERSIONS,
        SETTINGS_VERSION,
        AppSettings,
        _bounded,
        _validated_backup_count,
        _validated_clipboard_timeout,
        _validated_timeout,
    )

    if not isinstance(value, dict):
        raise BackupError("Backup settings must be an object")
    version = value.get("version", 1)
    if version not in LOADABLE_SETTINGS_VERSIONS:
        raise BackupError("Unsupported backup settings version")
    defaults = AppSettings()
    args: dict[str, Any] = {}
    for field in dataclasses.fields(defaults):
        name = field.name
        default = getattr(defaults, name)
        raw = value.get(name, default)
        if isinstance(default, bool):
            args[name] = raw if type(raw) is bool else default
    # The same migrations as AppSettings.load: neither stored "on" was ever chosen.
    if version < 7:
        args["website_icons"] = defaults.website_icons
    if version < 8:
        args["legacy_gesture_compat"] = defaults.legacy_gesture_compat
    args.update(
        auto_lock_seconds=_validated_timeout(value.get("auto_lock_seconds", defaults.auto_lock_seconds)),
        max_session_seconds=_validated_timeout(value.get("max_session_seconds", defaults.max_session_seconds),
                                                default=defaults.max_session_seconds),
        idle_source=value.get("idle_source") if value.get("idle_source") in ("computer", "vault") else defaults.idle_source,
        clipboard_clear_seconds=_validated_clipboard_timeout(
            value.get("clipboard_clear_seconds", defaults.clipboard_clear_seconds)
        ),
        automatic_backup_count=_validated_backup_count(
            value.get("automatic_backup_count", defaults.automatic_backup_count)
        ),
        trash_retention_days=_bounded(value.get("trash_retention_days", defaults.trash_retention_days), 1, 365, 30),
    )
    try:
        args["quick_access_hotkey"] = normalize_hotkey(
            value.get("quick_access_hotkey", defaults.quick_access_hotkey)
        )
    except ValueError:
        args["quick_access_hotkey"] = defaults.quick_access_hotkey
    result = {"version": SETTINGS_VERSION, **dataclasses.asdict(AppSettings(**args))}
    # Per-device choices (UI language, key-file paths and "Always ask", the developer pack's SSH agent and CLI
    # switches, allow-lists and saved setup values): never exported, never restored.
    for name in DEVICE_ONLY_SETTINGS:
        result.pop(name, None)
    return result


DEVICE_ONLY_SETTINGS = ("language", "developer_ssh_agent", "developer_ssh_keys", "developer_saved_env",
                        "developer_saved_git", "developer_cli", "developer_cli_items", "developer_last_scan",
                        "unlock_keyfile_paths", "unlock_factors_always_ask", "agent_items",
                        "agent_exposure_dismissed", "device_name", "login_fill_count",
                        "developer_prompt_hints", "agent_passkeys_only", "agent_commands")
# Per-device choices a restore turns off instead of keeping: restored items arrive with "AI agents may use this
# item" off (agent_gate), even when this device had allowed items with the same ids.
RESET_ON_RESTORE: dict[str, list[str]] = {"agent_items": [], "agent_exposure_dismissed": []}


def _current_device_settings(settings_file: Path | None) -> dict[str, Any]:
    """This device's stored per-device settings (``DEVICE_ONLY_SETTINGS``); empty without a settings file."""
    if settings_file is None or not Path(settings_file).exists():
        return {}
    try:
        raw = read_json(Path(settings_file))
    except (OSError, ValueError, TypeError, RecursionError):
        return {}
    if not isinstance(raw, dict):
        return {}
    return {name: raw[name] for name in DEVICE_ONLY_SETTINGS if name in raw}


def _keep_device_settings(settings: dict[str, Any], current: dict[str, Any]) -> None:
    for name in DEVICE_ONLY_SETTINGS:
        settings.pop(name, None)
    settings.update(current)
    # Absent means the default (off), so only a value this device kept needs resetting.
    settings.update({name: list(value) for name, value in RESET_ON_RESTORE.items() if name in settings})


def _full_read_settings(path: Path | None) -> dict[str, Any]:
    if path is None or not Path(path).exists():
        return _full_validate_settings({})
    try:
        raw = read_json(Path(path))
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        raise BackupError("Could not read profile settings") from exc
    return _full_validate_settings(raw)


def _full_validate_json_object(data: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(data)
    except (TypeError, ValueError, json.JSONDecodeError, RecursionError) as exc:
        raise BackupError(f"{label} is not valid JSON") from exc
    if not isinstance(value, dict):
        raise BackupError(f"{label} must be a JSON object")
    return value


def _full_filtered_vault(data: bytes, vault_filter: Callable[[dict[str, Any]], dict[str, Any]] | None) -> bytes:
    """The vault member's bytes: checked, then (with ``vault_filter``) what the filter makes of the file."""
    vault = _full_validate_json_object(data, "Vault")
    if vault_filter is None:
        return data
    filtered = _full_canonical(vault_filter(vault))
    if len(filtered) > MAX_FULL_BACKUP_MEMBER_BYTES:
        raise BackupError("Vault is too large")
    return filtered


def _full_validate_generation(data: bytes) -> None:
    value = _full_validate_json_object(data, "Vault generation metadata")
    generation = value.get("generation")
    if value.get("version") != 1 or type(generation) is not int or not 0 <= generation <= 2**63 - 1:
        raise BackupError("Vault generation metadata is malformed")


def _full_validate_sidecar_header(data: bytes, *, expected_id: str | None = None) -> dict[str, Any]:
    """Validate the unauthenticated sidecar framing before any publication."""
    from .attachments import ATTACHMENT_MAGIC, MAX_ATTACHMENT_SIZE, SUPPORTED_ATTACHMENT_VERSIONS

    if len(data) > MAX_ATTACHMENT_SIZE + 64 * 1024:
        raise BackupError("Attachment sidecar is too large")
    if not data.startswith(ATTACHMENT_MAGIC) or len(data) < len(ATTACHMENT_MAGIC) + 4:
        raise BackupError("Attachment sidecar has an invalid header")
    offset = len(ATTACHMENT_MAGIC)
    header_length = int.from_bytes(data[offset:offset + 4], "big")
    if not 1 <= header_length <= 8 * 1024:
        raise BackupError("Attachment sidecar header is malformed")
    start = offset + 4
    end = start + header_length
    if end + 12 > len(data):
        raise BackupError("Attachment sidecar is truncated")
    header = _full_validate_json_object(data[start:end], "Attachment sidecar header")
    if (header.get("format") != "localgatekeys-attachment"
            or header.get("version") not in SUPPORTED_ATTACHMENT_VERSIONS):
        raise BackupError("Unsupported attachment sidecar format")
    attachment_id = str(header.get("id", ""))
    try:
        parsed_id = str(uuid.UUID(attachment_id))
    except (ValueError, TypeError, AttributeError):
        raise BackupError("Attachment sidecar ID is malformed") from None
    if expected_id is not None and parsed_id != expected_id:
        raise BackupError("Attachment sidecar ID does not match its manifest")
    ciphertext_length = len(data) - (end + 12)
    if ciphertext_length < 16 or ciphertext_length - 16 > MAX_ATTACHMENT_SIZE:
        raise BackupError("Attachment sidecar length is out of bounds")
    if header.get("version") == 1:
        size = header.get("size")
        digest = header.get("sha256")
        if type(size) is not int or not 0 <= size <= MAX_ATTACHMENT_SIZE:
            raise BackupError("Attachment sidecar size is malformed")
        if (not isinstance(digest, str) or len(digest) != 64
                or any(char not in "0123456789abcdefABCDEF" for char in digest)):
            raise BackupError("Attachment sidecar digest is malformed")
        if ciphertext_length != size + 16:
            raise BackupError("Attachment sidecar length does not match its header")
        digest = digest.lower()
    else:
        # v2 headers carry identity only; the plaintext size follows from the
        # AES-GCM body and the digest is verified from the encrypted catalog.
        if set(header) != {"format", "version", "id", "store_id"}:
            raise BackupError("Attachment sidecar header is malformed")
        size = ciphertext_length - 16
        digest = None
    return {"id": parsed_id, "store_id": header.get("store_id"), "size": size,
            "sha256": digest, "header": header}


def _full_resolve_paths(
    *,
    profile_dir: Path | None,
    vault_file: Path | None,
    settings_file: Path | None,
    attachment_store_dir: Path | None,
    attachment_store: Path | None,
) -> tuple[Path, Path, Path | None, Path, Path]:
    if attachment_store_dir is not None and attachment_store is not None:
        if Path(attachment_store_dir) != Path(attachment_store):
            raise BackupError("Attachment store paths disagree")
    attachment_store_dir = attachment_store_dir or attachment_store
    if profile_dir is not None:
        root = Path(profile_dir)
        expected_vault = root / "vault.json"
        expected_settings = root / "settings.json"
        expected_attachments = root / "Attachments"
        if vault_file is not None and Path(vault_file) != expected_vault:
            raise BackupError("Explicit vault path does not belong to profile_dir")
        if settings_file is not None and Path(settings_file) != expected_settings:
            raise BackupError("Explicit settings path does not belong to profile_dir")
        if attachment_store_dir is not None and Path(attachment_store_dir) != expected_attachments:
            raise BackupError("Explicit attachment path does not belong to profile_dir")
        vault_file = expected_vault
        settings_file = expected_settings
        attachment_store_dir = expected_attachments
    elif vault_file is None:
        raise BackupError("A profile_dir or vault_file is required")
    else:
        vault_file = Path(vault_file)
        if attachment_store_dir is None:
            attachment_store_dir = vault_file.parent / "Attachments"
    vault_file = Path(vault_file)
    root = Path(profile_dir) if profile_dir is not None else vault_file.parent
    anchor = vault_file.with_name(vault_file.stem + ".generation.json")
    return root, vault_file, Path(settings_file) if settings_file is not None else None, Path(attachment_store_dir), anchor


def _full_source_sidecars(
    attachment_store_dir: Path,
    *,
    cancel: Callable[[], bool] | Any | None,
    progress: Callable[..., Any] | None,
) -> list[dict[str, Any]]:
    if not attachment_store_dir.exists():
        return []
    if attachment_store_dir.is_symlink() or not attachment_store_dir.is_dir():
        raise BackupError("Attachment store must be a regular directory")
    result: list[dict[str, Any]] = []
    try:
        paths = sorted(attachment_store_dir.glob("*.blob"), key=lambda item: item.name)
    except OSError as exc:
        raise BackupError("Could not enumerate attachment store") from exc
    for index, path in enumerate(paths, start=1):
        _full_cancelled(cancel)
        if path.is_symlink() or not path.is_file():
            continue
        try:
            attachment_id = str(uuid.UUID(path.stem))
        except (ValueError, TypeError, AttributeError):
            # Temporary/unrelated files are not part of the attachment store.
            continue
        data = _full_bounded_read(
            path,
            MAX_FULL_BACKUP_MEMBER_BYTES,
            label="Attachment sidecar",
            cancel=cancel,
            progress=progress,
            phase="scan-attachments",
        )
        parsed = _full_validate_sidecar_header(data, expected_id=attachment_id)
        result.append({
            "kind": "attachment",
            "target": f"{attachment_id}.blob",
            "attachment_id": attachment_id,
            "source": path,
            "size": len(data),
            "sha256": _full_sha256(data),
            "sidecar_size": parsed["size"],
        })
        _full_progress(progress, "scan-attachments", index, max(index, len(paths)))
        if len(result) + 3 > MAX_FULL_BACKUP_ENTRIES:
            raise BackupError("Full backup contains too many entries")
    return result


def _full_entry_bytes(entry: dict[str, Any], *, cancel: Callable[[], bool] | Any | None,
                      progress: Callable[..., Any] | None) -> bytes:
    _full_cancelled(cancel)
    if "data" in entry:
        data = entry["data"]
    else:
        data = _full_bounded_read(
            Path(entry["source"]),
            MAX_FULL_BACKUP_MEMBER_BYTES,
            label="Attachment sidecar",
            cancel=cancel,
            progress=progress,
            phase="read-attachment",
        )
    if len(data) != entry["size"] or _full_sha256(data) != entry["sha256"]:
        raise BackupError("A source changed while the full backup was being written")
    return data


def _full_zip_info(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_STORED
    info.create_system = 0
    info.external_attr = 0o600 << 16
    return info


def _full_encrypt(data: bytes, *, key: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)


def export_full_backup(
    destination: Path,
    *,
    profile_dir: Path | None = None,
    vault_file: Path | None = None,
    settings_file: Path | None = None,
    attachment_store_dir: Path | None = None,
    attachment_store: Path | None = None,
    profile_name: str | None = None,
    backup_password: str | SecretText,
    cancel: Callable[[], bool] | Any | None = None,
    progress: Callable[..., Any] | None = None,
    kdf_overrides: dict[str, int] | None = None,
    vault_filter: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Export a complete profile into an authenticated, encrypted v2 container.

    ZIP member names are fixed safe tokens.  The manifest, vault JSON, settings
    and opaque encrypted sidecars are all authenticated with the backup key;
    only the version/KDF header is visible without the password.
    ``vault_filter``: what the vault file becomes in the backup (``without_share_records``).
    """
    root, vault_file, settings_file, attachment_dir, anchor = _full_resolve_paths(
        profile_dir=profile_dir,
        vault_file=vault_file,
        settings_file=settings_file,
        attachment_store_dir=attachment_store_dir,
        attachment_store=attachment_store,
    )
    _full_cancelled(cancel)
    vault_data = _full_bounded_read(vault_file, MAX_FULL_BACKUP_MEMBER_BYTES, label="Vault", cancel=cancel,
                                    progress=progress, phase="read-vault")
    vault_data = _full_filtered_vault(vault_data, vault_filter)
    settings = _full_read_settings(settings_file)
    settings_data = _full_canonical(settings)
    if len(settings_data) > MAX_FULL_BACKUP_SETTINGS_BYTES:
        raise BackupError("Profile settings are too large")
    entries: list[dict[str, Any]] = [
        {"kind": "vault", "target": "vault.json", "data": vault_data,
         "size": len(vault_data), "sha256": _full_sha256(vault_data)},
        {"kind": "settings", "target": "settings.json", "data": settings_data,
         "size": len(settings_data), "sha256": _full_sha256(settings_data)},
    ]
    if anchor.exists():
        anchor_data = _full_bounded_read(anchor, 64 * 1024, label="Vault generation metadata", cancel=cancel,
                                         progress=progress, phase="read-vault")
        _full_validate_generation(anchor_data)
        entries.append({"kind": "generation", "target": "generation.json", "data": anchor_data,
                        "size": len(anchor_data), "sha256": _full_sha256(anchor_data)})
    entries.extend(_full_source_sidecars(attachment_dir, cancel=cancel, progress=progress))
    if len(entries) > MAX_FULL_BACKUP_ENTRIES:
        raise BackupError("Full backup contains too many entries")
    if profile_name is None:
        profile_name = root.name or "Restored profile"
    if not isinstance(profile_name, str) or not 1 <= len(profile_name) <= 256 or "\x00" in profile_name:
        raise BackupError("Profile name is malformed")

    salt = os.urandom(16)
    kdf = _new_kdf(kdf_overrides)
    key = _backup._derive(backup_password, salt, kdf)
    header = {
        "format": FULL_BACKUP_FORMAT,
        "version": FULL_BACKUP_VERSION,
        "kdf": {**kdf, "salt": _b64e(salt)},
        "cipher": {"name": "aes-256-gcm", "nonce_bytes": 12, "tag_bytes": 16},
        "entry_count": len(entries),
    }
    header_data = _full_canonical(header)
    if len(header_data) > MAX_FULL_BACKUP_HEADER_BYTES:
        raise BackupError("Full backup header is too large")
    manifest_entries: list[dict[str, Any]] = []
    for index, entry in enumerate(entries):
        member = f"data/{index:08d}.bin"
        entry["member"] = member
        record = {key: entry[key] for key in ("kind", "target", "size", "sha256")}
        if entry["kind"] == "attachment":
            record["attachment_id"] = entry["attachment_id"]
            record["sidecar_size"] = entry["sidecar_size"]
        record["member"] = member
        manifest_entries.append(record)
    manifest = {
        "version": FULL_BACKUP_VERSION,
        "profile_name": profile_name,
        "entries": manifest_entries,
        "created_at": int(time.time()),
    }
    manifest_data = _full_canonical(manifest)
    if len(manifest_data) > MAX_FULL_BACKUP_MANIFEST_BYTES:
        raise BackupError("Full backup manifest is too large")
    manifest_digest = hashlib.sha256(manifest_data).digest()
    manifest_blob = _full_encrypt(manifest_data, key=key, aad=FULL_BACKUP_AAD + header_data)

    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_dir():
        raise BackupError("Backup destination must be a file")
    fd, name = tempfile.mkstemp(prefix=".lgk-full-backup-", suffix=".tmp", dir=destination.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w+b") as handle:
            with zipfile.ZipFile(handle, mode="w", compression=zipfile.ZIP_STORED, allowZip64=True) as archive:
                archive.writestr(_full_zip_info("header.json"), header_data)
                archive.writestr(_full_zip_info("manifest.bin"), manifest_blob)
                total = len(entries)
                for index, entry in enumerate(entries, start=1):
                    _full_cancelled(cancel)
                    data = _full_entry_bytes(entry, cancel=cancel, progress=progress)
                    aad = FULL_BACKUP_AAD + header_data + manifest_digest + entry["member"].encode("ascii")
                    blob = _full_encrypt(data, key=key, aad=aad)
                    archive.writestr(_full_zip_info(entry["member"]), blob)
                    _full_progress(progress, "export", index, total)
            handle.flush()
            os.fsync(handle.fileno())
        if temporary.stat().st_size > _backup.MAX_FULL_BACKUP_BYTES:
            raise BackupError("Full backup is too large")
        _full_cancelled(cancel)
        os.replace(temporary, destination)
    except BackupError:
        temporary.unlink(missing_ok=True)
        raise
    except (OSError, zipfile.BadZipFile, ValueError) as exc:
        temporary.unlink(missing_ok=True)
        raise BackupError("Could not write full backup") from exc
    return {
        "version": FULL_BACKUP_VERSION,
        "profile_name": profile_name,
        "entries": len(entries),
        "attachments": sum(entry["kind"] == "attachment" for entry in entries),
        "bytes": destination.stat().st_size,
    }
