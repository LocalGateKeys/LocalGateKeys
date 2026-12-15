"""Full backups to a public key (v3): write, read, re-lock and describe (re-exported by backup)."""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json
import os
import shutil
import tempfile
import time
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from localvault.module_lookup import ModuleLookup

from .backup_common import (
    SUPPORTED_BACKUP_VERSIONS,
    BackupError,
    _b64e,
    _kdf_parameters,
    private_temporary_directory,
)
from .backup_full_format import (
    FULL_BACKUP_FORMAT,
    FULL_BACKUP_VERSION,
    MAX_FULL_BACKUP_ENTRIES,
    MAX_FULL_BACKUP_HEADER_BYTES,
    MAX_FULL_BACKUP_MANIFEST_BYTES,
    MAX_FULL_BACKUP_MEMBER_BYTES,
    MAX_FULL_BACKUP_SETTINGS_BYTES,
    _full_bounded_read,
    _full_cancelled,
    _full_canonical,
    _full_encrypt,
    _full_entry_bytes,
    _full_filtered_vault,
    _full_progress,
    _full_read_settings,
    _full_regular_file,
    _full_resolve_paths,
    _full_sha256,
    _full_source_sidecars,
    _full_validate_generation,
    _full_validate_json_object,
    _full_zip_info,
)
from .backup_full_restore import _full_manifest_entries, _full_zip_read, _restore_full_backup
from .backup_single import MAX_BACKUP_BYTES
from .secret_text import SecretText

if TYPE_CHECKING:
    from . import backup as _backup
else:  # looked up on backup when used, so a monkeypatched backup.<name> reaches this code
    _backup = ModuleLookup("localvault.backup")


# --------------------------------------------------------------------------- full backup v3 (to a public key)
# Design: docs/design/backup-public-key-2026-10-31.md sections 3.4, 7.2, 8 and 9.1; vectors tests/vectors/backup/v3.
# Only scheduled backups are written in this format.  The ZIP layout, member names, bounds and manifest are the
# v2 ones; a fresh data key ``dk`` per file is wrapped to the record's X25519 public key.  The manifest and the
# members bind ``core`` (the header without ``recipient``), so a re-lock replaces ``header.json`` only.
# The v1/v2 code above is unchanged (hard rule 1.1): ``_full_read_container`` only gained the ``version == 3``
# branch, and the v3 writer has its own copy of the member collection.
FULL_BACKUP_V3_VERSION = 3
FULL_BACKUP_V3_AAD = b"localgatekeys|encrypted-full-profile-backup|v3"
FULL_BACKUP_CIPHER = {"name": "aes-256-gcm", "nonce_bytes": 12, "tag_bytes": 16}
V3_HEADER_FIELDS = frozenset({"format", "version", "cipher", "entry_count", "recipient"})
V3_RECIPIENT_FIELDS = frozenset({"scheme", "key_id", "key_set_at", "kdf", "ephemeral_public_key", "wrapped_key"})
WRONG_FULL_BACKUP_PASSWORD = "Wrong backup password or modified full backup"  # noqa: S105 - the v2 text (3.4)
MALFORMED_RECIPIENT = "Malformed full backup recipient"
RELOCK_RELOCKED, RELOCK_OLD_FORMAT, RELOCK_OTHER_KEY = "relocked", "old_format", "other_key"


@dataclasses.dataclass(frozen=True)
class _V3Header:
    header: dict[str, Any]
    core: dict[str, Any]
    core_data: bytes
    recipient: dict[str, Any]
    recipient_body: dict[str, Any]
    kdf: dict[str, Any]
    ephemeral_public: bytes
    wrapped: bytes

    def wrap_aad(self) -> bytes:
        from .backup_key import wrap_aad
        return wrap_aad(self.core, self.recipient_body)


def _v3_b64(value: Any, size: int) -> bytes:
    """Canonical padded base64 of exactly ``size`` bytes (as ``backup_key`` reads stored fields)."""
    if not isinstance(value, str) or not value.isascii() or len(value) > 256:
        raise BackupError(MALFORMED_RECIPIENT)
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except ValueError:
        raise BackupError(MALFORMED_RECIPIENT) from None
    if _b64e(decoded) != value or len(decoded) != size:
        raise BackupError(MALFORMED_RECIPIENT)
    return decoded


def _v3_parse_header(header_data: bytes, header: Any) -> _V3Header:
    """Section 3.4 strict header check, in reader order, with the v2 messages where v2 has one."""
    from .backup_key import _KEY_ID, KDF_FIELDS, MAX_TIMESTAMP, RECIPIENT_SCHEME
    if (not isinstance(header, dict) or header.get("format") != FULL_BACKUP_FORMAT
            or type(header.get("version")) is not int or header.get("version") != FULL_BACKUP_V3_VERSION
            or set(header) != V3_HEADER_FIELDS):
        raise BackupError("Unsupported full backup format")
    recipient = header["recipient"]
    if not isinstance(recipient, dict) or set(recipient) != V3_RECIPIENT_FIELDS:
        raise BackupError("Unsupported full backup format")
    cipher = header["cipher"]
    if not isinstance(cipher, dict) or _full_canonical(cipher) != _full_canonical(FULL_BACKUP_CIPHER):
        raise BackupError("Unsupported full backup encryption parameters")
    if recipient["scheme"] != RECIPIENT_SCHEME:
        raise BackupError("Unsupported full backup encryption parameters")
    kdf = recipient["kdf"]
    if not isinstance(kdf, dict) or set(kdf) != KDF_FIELDS:
        raise BackupError("Unsupported backup encryption parameters")
    _kdf_parameters(kdf)
    try:
        _v3_b64(kdf["salt"], 16)
    except BackupError:
        raise BackupError("Malformed full backup KDF salt") from None
    entry_count = header["entry_count"]
    if type(entry_count) is not int or not 2 <= entry_count <= MAX_FULL_BACKUP_ENTRIES:
        raise BackupError("Full backup entry count is invalid")
    key_id_value, key_set_at = recipient["key_id"], recipient["key_set_at"]
    if not isinstance(key_id_value, str) or not _KEY_ID.fullmatch(key_id_value):
        raise BackupError(MALFORMED_RECIPIENT)
    if type(key_set_at) is not int or not 0 <= key_set_at <= MAX_TIMESTAMP:
        raise BackupError(MALFORMED_RECIPIENT)
    ephemeral_public = _v3_b64(recipient["ephemeral_public_key"], 32)
    wrapped = _v3_b64(recipient["wrapped_key"], 48)
    # The AADs are recomputed from canonical bytes, so a header.json that is not canonical is a modified file.
    if header_data != _full_canonical(header):
        raise BackupError(WRONG_FULL_BACKUP_PASSWORD)
    core = {key: value for key, value in header.items() if key != "recipient"}
    body = {key: value for key, value in recipient.items() if key != "wrapped_key"}
    return _V3Header(header=header, core=core, core_data=_full_canonical(core), recipient=recipient,
                     recipient_body=body, kdf=dict(kdf), ephemeral_public=ephemeral_public, wrapped=wrapped)


def _v3_manifest_aad(core_data: bytes) -> bytes:
    return FULL_BACKUP_V3_AAD + core_data


def _v3_member_aad(core_data: bytes, manifest_digest: bytes, member: str) -> bytes:
    return FULL_BACKUP_V3_AAD + core_data + manifest_digest + member.encode("ascii")


def _v3_open_manifest(blob: bytes, data_key: bytes | bytearray, core_data: bytes) -> bytes:
    if len(blob) < 12 + 16:
        raise BackupError("Full backup manifest is truncated")
    try:
        return AESGCM(bytes(data_key)).decrypt(blob[:12], blob[12:], _v3_manifest_aad(core_data))
    except InvalidTag:
        raise BackupError(WRONG_FULL_BACKUP_PASSWORD) from None


def _full_read_v3(
    archive: zipfile.ZipFile,
    info_by_name: dict[str, zipfile.ZipInfo],
    header_data: bytes,
    header: dict[str, Any],
    backup_password: str | SecretText | None,
    *,
    data_key: bytes | bytearray | None,
    on_entry: Callable[[dict[str, Any], bytes], None],
    cancel: Callable[[], bool] | Any | None,
    progress: Callable[..., Any] | None,
) -> dict[str, Any]:
    """The v3 branch of ``_full_read_container`` (the ZIP member checks before it are shared)."""
    from .backup_key import unwrap_with_password
    parsed = _v3_parse_header(header_data, header)
    manifest_info = info_by_name.get("manifest.bin")
    if manifest_info is None:
        raise BackupError("Missing full backup manifest")
    manifest_blob = _full_zip_read(archive, manifest_info, MAX_FULL_BACKUP_MANIFEST_BYTES + 64, cancel=cancel)
    if len(manifest_blob) < 12 + 16:
        raise BackupError("Full backup manifest is truncated")
    if data_key is not None:
        if len(data_key) != 32:
            raise BackupError(WRONG_FULL_BACKUP_PASSWORD)
        dk = bytearray(data_key)
    else:
        # Argon2 → key id check (no GCM attempt on a mismatch) → unwrap; every failure is the v2 message.
        dk = unwrap_with_password(cast("str | SecretText", backup_password), kdf=parsed.kdf, expected_key_id=parsed.recipient["key_id"],
                                  ephemeral_public=parsed.ephemeral_public, wrapped=parsed.wrapped,
                                  aad=parsed.wrap_aad())
    try:
        manifest_data = _v3_open_manifest(manifest_blob, dk, parsed.core_data)
        if len(manifest_data) > MAX_FULL_BACKUP_MANIFEST_BYTES:
            raise BackupError("Full backup manifest is too large")
        manifest = _full_validate_json_object(manifest_data, "Full backup manifest")
        entries = _full_manifest_entries(manifest, header, expected_version=FULL_BACKUP_V3_VERSION)
        expected_names = {"header.json", "manifest.bin"} | {entry["member"] for entry in entries}
        if set(info_by_name) != expected_names:
            raise BackupError("Full backup members do not match its manifest")
        manifest_digest = hashlib.sha256(manifest_data).digest()
        cipher = AESGCM(bytes(dk))
        for index, entry in enumerate(entries, start=1):
            _full_cancelled(cancel)
            info = info_by_name[entry["member"]]
            if info.file_size != entry["size"] + 12 + 16:
                raise BackupError("Full backup member size does not match its manifest")
            blob = _full_zip_read(archive, info, MAX_FULL_BACKUP_MEMBER_BYTES + 64 * 1024, cancel=cancel)
            try:
                data = cipher.decrypt(blob[:12], blob[12:],
                                      _v3_member_aad(parsed.core_data, manifest_digest, entry["member"]))
            except InvalidTag:
                raise BackupError(WRONG_FULL_BACKUP_PASSWORD) from None
            if len(data) != entry["size"] or _full_sha256(data) != entry["sha256"]:
                raise BackupError("Full backup member authentication failed")
            on_entry(entry, data)
            _full_progress(progress, "import", index, len(entries))
        return {"manifest": manifest, "header": header, "entries": entries}
    finally:
        dk[:] = bytes(len(dk))


def _full_collect_entries(
    *,
    profile_dir: Path | None,
    vault_file: Path | None,
    settings_file: Path | None,
    attachment_store_dir: Path | None,
    attachment_store: Path | None,
    profile_name: str | None,
    cancel: Callable[[], bool] | Any | None,
    progress: Callable[..., Any] | None,
    vault_filter: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """The profile members, read and checked exactly as ``export_full_backup`` does.  For the v3 writer only:
    the v2 writer keeps its own copy, so a change here cannot change v2 output (hard rule 1.1)."""
    root, vault_file, settings_file, attachment_dir, anchor = _full_resolve_paths(
        profile_dir=profile_dir, vault_file=vault_file, settings_file=settings_file,
        attachment_store_dir=attachment_store_dir, attachment_store=attachment_store,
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
    return entries, profile_name


def _v3_recipient(core: dict[str, Any], record: dict[str, Any], data_key: bytes | bytearray,
                  ephemeral: Any, public_key: bytes) -> dict[str, Any]:
    """A recipient block for ``core`` that wraps ``data_key`` to ``record`` with ``ephemeral`` (3.4)."""
    from .backup_key import RECIPIENT_SCHEME, wrap_aad, wrap_data_key
    body = {
        "scheme": RECIPIENT_SCHEME,
        "key_id": record["key_id"],
        "key_set_at": record["set_at"],
        "kdf": dict(record["kdf"]),
        "ephemeral_public_key": _b64e(ephemeral.public),
    }
    wrapped = wrap_data_key(data_key, public_key, ephemeral, wrap_aad(core, body))
    return {**body, "wrapped_key": _b64e(wrapped)}


def _v3_read_header_only(path: Path) -> tuple[bytes, Any]:
    """``header.json`` of a ZIP, without reading any other member.  Raises ``BackupError``."""
    path = Path(path)
    _full_regular_file(path, "Full backup")
    try:
        if path.stat().st_size > _backup.MAX_FULL_BACKUP_BYTES:
            raise BackupError("Full backup is too large")
        with zipfile.ZipFile(path, "r") as archive:
            try:
                info = archive.getinfo("header.json")
            except KeyError:
                raise BackupError("Missing full backup header") from None
            if info.flag_bits & 0x1 or info.compress_type != zipfile.ZIP_STORED:
                raise BackupError("Full backup compression or ZIP encryption is unsupported")
            header_data = _full_zip_read(archive, info, MAX_FULL_BACKUP_HEADER_BYTES)
    except BackupError:
        raise
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, EOFError, NotImplementedError) as exc:
        raise BackupError("Could not read full backup") from exc
    return header_data, _full_validate_json_object(header_data, "Full backup header")


def _v3_verify_written(path: Path, *, data_key: bytes | bytearray, ephemeral: Any, public_key: bytes,
                       key_id_value: str) -> _V3Header:
    """9.1 steps 1 and 2: the structure, then the wrap opens for ``public_key``'s private key (shown with ``esk``:
    ``X25519(esk, 9) == epk``, ``key_id`` matches, and GCM-open with ``kek`` from ``X25519(esk, pk)`` gives ``dk``)."""
    from .backup_key import WRAP_NONCE, _shared_secret, _wrap_kek, key_id, x25519_public
    from .backup_schedule import ensure_encrypted_container
    try:
        ensure_encrypted_container(path)
    except Exception as exc:  # noqa: BLE001 - ScheduleError is not a BackupError
        raise BackupError("The written backup is not an encrypted full-backup container") from exc
    header_data, header = _backup._v3_read_header_only(path)
    parsed = _v3_parse_header(header_data, header)
    failed = BackupError("The written backup does not open with the backup key")
    if (not hmac.compare_digest(x25519_public(ephemeral.secret), parsed.ephemeral_public)
            or not hmac.compare_digest(parsed.recipient["key_id"], key_id_value)
            or not hmac.compare_digest(key_id(public_key), key_id_value)):
        raise failed
    shared = kek = opened = bytearray()
    try:
        try:
            shared = _shared_secret(ephemeral.secret, public_key)
        except ValueError:
            raise failed from None
        kek = _wrap_kek(shared, parsed.ephemeral_public, public_key)
        try:
            opened = bytearray(AESGCM(bytes(kek)).decrypt(WRAP_NONCE, parsed.wrapped, parsed.wrap_aad()))
        except InvalidTag:
            raise failed from None
        if not hmac.compare_digest(bytes(opened), bytes(data_key)):
            raise failed
    finally:
        for buffer in (shared, kek, opened):
            buffer[:] = bytes(len(buffer))
    return parsed


def _v3_content_check(path: Path, data_key: bytes | bytearray, *,
                      cancel: Callable[[], bool] | Any | None = None) -> dict[str, Any]:
    """9.1 step 3: the restore preflight dry run (manifest, every member's tag, size and SHA-256, the staged vault
    structure), given the data key instead of a password."""
    # Staged in the owner-only data folder, never beside the file: the file may sit in a mirror (cloud) folder,
    # and the dry run writes the backup's outer layer (settings.json and the sidecars) in clear (review L7).
    with private_temporary_directory("lgk-scheduled-probe-") as probe:
        # backup_password is unused when _data_key is given; _restore_full_backup's annotation says str.
        return _restore_full_backup(Path(path), profile_dir=Path(probe) / "profile",
                                    backup_password=None,  # type: ignore[arg-type]
                                    dry_run=True, cancel=cancel, _data_key=data_key,
                                    _stage_parent=Path(probe) / "stage")


def _v3_file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


class KeyBackupVerifier:
    """Section 9.1: checks a just-written v3 file without any password.

    Holds the file's data key and ephemeral secret until ``wipe()`` (or the end of a ``with`` block).  Internal
    only: never exposed in the UI.  ``verify(path)`` raises ``BackupError`` or returns
    ``{"sha256": <hex of the file>, "preflight": <dry-run info>}``; the scheduler stores the digest as
    ``last_sha256`` (step 4) and compares the mirror copy with it.
    """

    def __init__(self, *, data_key: bytearray, ephemeral: Any, public_key: bytes, key_id: str) -> None:
        self._data_key = data_key
        self._ephemeral = ephemeral
        self._public_key = bytes(public_key)
        self.key_id = key_id

    def __enter__(self) -> KeyBackupVerifier:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.wipe()

    def wipe(self) -> None:
        self._data_key[:] = bytes(len(self._data_key))
        self._ephemeral.wipe()

    def verify(self, path: Path, *, record: dict[str, Any] | None = None,
               cancel: Callable[[], bool] | Any | None = None) -> dict[str, Any]:
        """Steps 1-4.  ``record`` (optional) is the record as stored now; the file must be wrapped to its public
        key (a record swapped between make and verify fails step 2)."""
        from .backup_key import record_public_key
        path = Path(path)
        if not any(self._data_key):
            raise BackupError("The backup verifier has been wiped")
        public_key, key_id_value = self._public_key, self.key_id
        if record is not None:
            public_key, key_id_value = record_public_key(record), record["key_id"]
        _v3_verify_written(path, data_key=self._data_key, ephemeral=self._ephemeral, public_key=public_key,
                           key_id_value=key_id_value)
        preflight = _backup._v3_content_check(path, self._data_key, cancel=cancel)
        return {"sha256": _v3_file_sha256(path), "preflight": preflight}


def export_full_backup_to_key(
    destination: Path,
    *,
    record: dict[str, Any],
    profile_dir: Path | None = None,
    vault_file: Path | None = None,
    settings_file: Path | None = None,
    attachment_store_dir: Path | None = None,
    attachment_store: Path | None = None,
    profile_name: str | None = None,
    cancel: Callable[[], bool] | Any | None = None,
    progress: Callable[..., Any] | None = None,
    vault_filter: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Write a full backup v3 to the public key of a backup key ``record`` (3.3) and return its summary.

    ``vault_filter``: what the vault file becomes in the backup (``without_share_records``).

    The result's ``"verifier"`` is a ``KeyBackupVerifier`` holding ``dk`` and ``esk``: call ``verify(path)`` and
    then ``wipe()`` (or use it in a ``with`` block).  It is wiped already if this raises.  Random bytes are taken
    in this order (the vectors replay them): ``dk`` (32), ``esk`` (32), the manifest nonce (12), then one nonce
    (12) per member.  ``created_at`` in the manifest is ``int(time.time())``, as in v2.
    """
    from .backup_key import new_ephemeral_key, record_public_key, validate_record
    record = validate_record(record)
    public_key = record_public_key(record)
    entries, profile_name = _full_collect_entries(
        profile_dir=profile_dir, vault_file=vault_file, settings_file=settings_file,
        attachment_store_dir=attachment_store_dir, attachment_store=attachment_store, profile_name=profile_name,
        cancel=cancel, progress=progress, vault_filter=vault_filter,
    )
    data_key = bytearray(os.urandom(32))
    ephemeral = new_ephemeral_key()
    verifier = KeyBackupVerifier(data_key=data_key, ephemeral=ephemeral, public_key=public_key,
                                 key_id=record["key_id"])
    try:
        core = {"format": FULL_BACKUP_FORMAT, "version": FULL_BACKUP_V3_VERSION, "cipher": dict(FULL_BACKUP_CIPHER),
                "entry_count": len(entries)}
        header = {**core, "recipient": _v3_recipient(core, record, data_key, ephemeral, public_key)}
        header_data = _full_canonical(header)
        core_data = _full_canonical(core)
        if len(header_data) > MAX_FULL_BACKUP_HEADER_BYTES:
            raise BackupError("Full backup header is too large")
        manifest_entries: list[dict[str, Any]] = []
        for index, entry in enumerate(entries):
            member = f"data/{index:08d}.bin"
            entry["member"] = member
            row = {key: entry[key] for key in ("kind", "target", "size", "sha256")}
            if entry["kind"] == "attachment":
                row["attachment_id"] = entry["attachment_id"]
                row["sidecar_size"] = entry["sidecar_size"]
            row["member"] = member
            manifest_entries.append(row)
        manifest = {"version": FULL_BACKUP_V3_VERSION, "profile_name": profile_name, "entries": manifest_entries,
                    "created_at": int(time.time())}
        manifest_data = _full_canonical(manifest)
        if len(manifest_data) > MAX_FULL_BACKUP_MANIFEST_BYTES:
            raise BackupError("Full backup manifest is too large")
        manifest_digest = hashlib.sha256(manifest_data).digest()
        key = bytes(data_key)
        manifest_blob = _full_encrypt(manifest_data, key=key, aad=_v3_manifest_aad(core_data))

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
                        blob = _full_encrypt(data, key=key,
                                             aad=_v3_member_aad(core_data, manifest_digest, entry["member"]))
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
    except BaseException:
        verifier.wipe()
        raise
    return {
        "version": FULL_BACKUP_V3_VERSION,
        "profile_name": profile_name,
        "entries": len(entries),
        "attachments": sum(entry["kind"] == "attachment" for entry in entries),
        "bytes": destination.stat().st_size,
        "key_id": record["key_id"],
        "verifier": verifier,
    }


def relock_full_backup(path: Path, *, old_key: Any, new_record: dict[str, Any]) -> str:
    """Section 7.2: re-wrap one v3 backup's data key from ``old_key`` (a ``backup_key.BackupKey`` derived from the
    old password) to ``new_record``.  Returns ``RELOCK_RELOCKED``, or, without opening anything but
    ``header.json`` and without touching the file, ``RELOCK_OLD_FORMAT`` (not version 3: v1/v2 or unreadable) or
    ``RELOCK_OTHER_KEY`` (made by another key).

    Only ``header.json`` changes; every other member is copied byte for byte (same names, same order).  The new
    file is verified (9.1 steps 1-3 with ``dk``), replaced onto the same name and given the original mtime.  The
    outer layer only: ``vault.json`` is never decrypted.  On failure the original is kept (``BackupError``).
    """
    from .backup_key import new_ephemeral_key, record_public_key, unwrap_data_key, validate_record
    path = Path(path)
    new_record = validate_record(new_record)
    new_public = record_public_key(new_record)
    try:
        header_data, header = _backup._v3_read_header_only(path)
    except BackupError:
        return RELOCK_OLD_FORMAT
    if (not isinstance(header, dict) or header.get("format") != FULL_BACKUP_FORMAT
            or type(header.get("version")) is not int or header.get("version") != FULL_BACKUP_V3_VERSION):
        return RELOCK_OLD_FORMAT
    parsed = _v3_parse_header(header_data, header)
    if not hmac.compare_digest(parsed.recipient["key_id"], old_key.key_id):
        return RELOCK_OTHER_KEY
    data_key = unwrap_data_key(old_key.private_key, parsed.ephemeral_public, parsed.wrapped, parsed.wrap_aad())
    ephemeral = new_ephemeral_key()
    temporary: Path | None = None
    try:
        original = path.stat()
        with zipfile.ZipFile(path, "r") as archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            if len(set(names)) != len(names) or "manifest.bin" not in names:
                raise BackupError("Full backup contains an unsafe archive member")
            _v3_open_manifest(_full_zip_read(archive, archive.getinfo("manifest.bin"),
                                             MAX_FULL_BACKUP_MANIFEST_BYTES + 64), data_key, parsed.core_data)
            new_header = {**parsed.core,
                          "recipient": _v3_recipient(parsed.core, new_record, data_key, ephemeral, new_public)}
            new_header_data = _full_canonical(new_header)
            fd, name = tempfile.mkstemp(prefix=".lgk-relock-", suffix=".tmp", dir=path.parent)
            temporary = Path(name)
            with os.fdopen(fd, "w+b") as handle:
                with zipfile.ZipFile(handle, mode="w", compression=zipfile.ZIP_STORED, allowZip64=True) as out:
                    out.writestr(_full_zip_info("header.json"), new_header_data)
                    for info in infos:
                        if info.filename == "header.json":
                            continue
                        if info.flag_bits & 0x1 or info.compress_type != zipfile.ZIP_STORED:
                            raise BackupError("Full backup compression or ZIP encryption is unsupported")
                        out.writestr(_full_zip_info(info.filename),
                                     _full_zip_read(archive, info, MAX_FULL_BACKUP_MEMBER_BYTES + 64 * 1024))
                handle.flush()
                os.fsync(handle.fileno())
        _v3_verify_written(temporary, data_key=data_key, ephemeral=ephemeral, public_key=new_public,
                           key_id_value=new_record["key_id"])
        _backup._v3_content_check(temporary, data_key)
        os.replace(temporary, path)
        temporary = None
        try:
            os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
        except OSError as exc:  # re-locked all the same; only the retention date may now differ (L4)
            import logging
            logging.getLogger("localvault.backup").warning("Re-locked backup kept a new modified time: %s", exc)
        return RELOCK_RELOCKED
    except BackupError:
        raise
    except (OSError, KeyError, ValueError, zipfile.BadZipFile, RuntimeError, EOFError) as exc:
        raise BackupError("Could not re-lock the backup") from exc
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
        data_key[:] = bytes(len(data_key))
        ephemeral.wipe()


def relock_full_backups(paths: list[Path], *, old_key: Any, new_record: dict[str, Any]) -> dict[str, Any]:
    """Re-lock each of ``paths`` (the caller lists them: ``owned_backups`` of the scheduled and mirror folders).

    Returns ``{"relocked": [...], "left": [...], "failed": [(path, message), ...]}``.  ``left`` (the "M older
    backups" of 7.2) holds old-format files and files under other keys; only their ``header.json`` was read.
    One failure never stops the others.
    """
    relocked: list[Path] = []
    left: list[Path] = []
    failed: list[tuple[Path, str]] = []
    for path in paths:
        try:
            status = _backup.relock_full_backup(Path(path), old_key=old_key, new_record=new_record)
        except BackupError as exc:
            failed.append((Path(path), str(exc)))
            continue
        except Exception as exc:  # noqa: BLE001 - e.g. the file vanished (pruned, cloud sync): never stop (L4)
            failed.append((Path(path), f"Could not re-lock the backup ({type(exc).__name__})"))
            continue
        (relocked if status == RELOCK_RELOCKED else left).append(Path(path))
    return {"relocked": relocked, "left": left, "failed": failed}


RELOCK_LEFTOVER_AGE_SECONDS = 600


def sweep_relock_leftovers(folder: Path, *, now: float | None = None) -> list[Path]:
    """Remove what an interrupted re-lock or scheduled check left in ``folder`` (review L7).

    Only this app's own scratch names older than ``RELOCK_LEFTOVER_AGE_SECONDS``: ``.lgk-relock-*.tmp`` files
    (encrypted copies) and ``.lgk-scheduled-probe-*`` folders (an earlier release staged its dry run there).
    Backups are never touched.
    """
    import time

    removed: list[Path] = []
    limit = (time.time() if now is None else now) - RELOCK_LEFTOVER_AGE_SECONDS
    try:
        children = list(Path(folder).iterdir())
    except OSError:
        return removed
    for child in children:
        name = child.name
        try:
            if child.is_symlink() or child.stat().st_mtime > limit:
                continue
            if name.startswith(".lgk-relock-") and name.endswith(".tmp") and child.is_file():
                child.unlink()
            elif name.startswith(".lgk-scheduled-probe-") and child.is_dir() and not child.is_junction():
                shutil.rmtree(child)
            else:
                continue
        except OSError:
            continue
        removed.append(child)
    return removed


def is_version3_backup(path: Path) -> bool:
    """True when ``path``'s cleartext ``header.json`` says full backup version 3 (no other member is read).

    Anything unreadable is not version 3, so callers that protect old-format files keep it (fail closed).
    """
    try:
        _header_data, header = _backup._v3_read_header_only(Path(path))
    except BackupError:
        return False
    return (isinstance(header, dict) and header.get("format") == FULL_BACKUP_FORMAT
            and type(header.get("version")) is int and header.get("version") == FULL_BACKUP_V3_VERSION)


_SCHEDULED_NAME_TIME = r"^LocalGateKeys-scheduled-[0-9a-f]{8}-(\d{8}-\d{6})(?:-\d{1,3})?\.lgk$"


def _old_format_date(path: Path) -> tuple[int, str]:
    """The scheduled-filename timestamp (local time) when the name matches, else the file's modified time."""
    import re
    from datetime import datetime
    match = re.match(_SCHEDULED_NAME_TIME, path.name, re.IGNORECASE)
    if match:
        try:
            return int(datetime.strptime(match.group(1), "%Y%m%d-%H%M%S").timestamp()), "filename"
        except (ValueError, OverflowError, OSError):
            pass
    return int(path.stat().st_mtime), "modified"


def describe_backup(source: Path, *, record: dict[str, Any] | None = None) -> dict[str, Any]:
    """The restore screen's key line (section 8), from the cleartext header only (no password, no decryption).

    Returns ``format_kind`` (``"full"`` or ``"catalog"``), ``version`` and ``key_line``:

    * v3: ``key_id``, ``key_set_at`` and ``key_line`` = ``"current"`` (the device ``record``'s key),
      ``"earlier_changed"`` (in its history; ``replaced_at``), ``"earlier_reset"`` (replaced by a reset;
      ``reset_at``) or ``"other_device"`` (unknown here, or no record given).
    * full v2 and vault-only ``.lgk`` v1/v2: ``key_line = "old_format"`` ("uses the backup password that was in
      use when it was made"), with ``date`` and ``date_source`` (``"filename"`` for a scheduled name, else
      ``"modified"``).

    All times are integer Unix seconds; the UI formats them.  Raises ``BackupError`` for anything unreadable.
    """
    from .backup_key import validate_record
    path = Path(source)
    _full_regular_file(path, "Backup")
    try:
        with path.open("rb") as handle:
            prefix = handle.read(4)
    except OSError as exc:
        raise BackupError("Could not read this backup") from exc
    if prefix.startswith(b"PK\x03\x04"):
        header_data, header = _backup._v3_read_header_only(path)
        version = header.get("version")
        if header.get("format") == FULL_BACKUP_FORMAT and type(version) is int and version == FULL_BACKUP_VERSION:
            date, date_source = _old_format_date(path)
            return {"format_kind": "full", "version": FULL_BACKUP_VERSION, "key_line": "old_format", "date": date,
                    "date_source": date_source}
        parsed = _v3_parse_header(header_data, header)
        found = parsed.recipient["key_id"]
        result: dict[str, Any] = {"format_kind": "full", "version": FULL_BACKUP_V3_VERSION, "key_id": found,
                                  "key_set_at": parsed.recipient["key_set_at"], "key_line": "other_device"}
        if record is not None:
            current = validate_record(record)
            if current["key_id"] == found:
                result["key_line"] = "current"
            else:
                newer: dict[str, Any] = current   # the key that replaced each history entry
                for entry in current["history"]:
                    if entry["key_id"] == found:
                        if newer["set_by"] == "reset":
                            result.update(key_line="earlier_reset", reset_at=entry["replaced_at"])
                        else:
                            result.update(key_line="earlier_changed", replaced_at=entry["replaced_at"])
                        break
                    newer = entry
        return result
    try:
        if path.stat().st_size > MAX_BACKUP_BYTES:
            raise BackupError("Backup is too large")
        with path.open("rb") as handle:
            envelope = json.loads(handle.read(MAX_BACKUP_BYTES + 1))
    except BackupError:
        raise
    except (OSError, ValueError, RecursionError):
        raise BackupError("Could not read this backup") from None
    version = envelope.get("version") if isinstance(envelope, dict) else None
    if (not isinstance(envelope, dict) or envelope.get("format") != "localgatekeys-backup"
            or type(version) is not int or version not in SUPPORTED_BACKUP_VERSIONS):
        raise BackupError("Unsupported backup format")
    date, date_source = _old_format_date(path)
    return {"format_kind": "catalog", "version": version, "key_line": "old_format", "date": date,
            "date_source": date_source}
