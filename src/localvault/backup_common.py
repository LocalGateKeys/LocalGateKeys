"""Backup constants, errors, private temp folders and key derivation (re-exported by backup)."""
from __future__ import annotations

import base64
import json
import os
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from argon2.low_level import Type

from localvault.module_lookup import ModuleLookup

from .secret_text import SecretText
from .vault import (
    DEFAULT_KDF,
    MAX_KDF_MEMORY_KIB,
    MIN_KDF_MEMORY_KIB,
)

if TYPE_CHECKING:
    from . import backup as _backup
else:  # looked up on backup when used, so a monkeypatched backup.<name> reaches this code
    _backup = ModuleLookup("localvault.backup")


# Vault-only .lgk envelope.  v2 authenticates the header (format, version, KDF
# parameters, cipher name and nonce) as associated data; v1 used a constant
# AAD and remains readable.
BACKUP_VERSION = 2
BACKUP_AAD = b"localgatekeys|encrypted-profile-backup|v1"
BACKUP_AAD_V2 = b"localgatekeys|encrypted-profile-backup|v2|"
SUPPORTED_BACKUP_VERSIONS = frozenset({1, 2})
# The encrypted inner payload layout did not change between envelope v1 and v2.
BACKUP_PAYLOAD_VERSION = 1

# Argon2id parameters for new backup/transfer writes mirror the vault default.
# Readers accept any header inside the vault's bounded range instead of a
# single hard-coded tuple so older and tuned files stay restorable.
BACKUP_KDF: dict[str, Any] = {
    "name": "argon2id",
    "time_cost": int(cast(int, DEFAULT_KDF["time_cost"])),
    "memory_cost_kib": int(cast(int, DEFAULT_KDF["memory_cost_kib"])),
    "parallelism": int(cast(int, DEFAULT_KDF["parallelism"])),
}
MIN_BACKUP_KDF_TIME_COST, MAX_BACKUP_KDF_TIME_COST = 1, 10
MIN_BACKUP_KDF_PARALLELISM, MAX_BACKUP_KDF_PARALLELISM = 1, 16
_KDF_FIELDS = ("time_cost", "memory_cost_kib", "parallelism")


class BackupError(Exception):
    pass


PRIVATE_TEMP_FOLDER = "tmp"


def private_temp_root() -> Path:
    """An owner-only ``tmp`` folder inside the data folder for scratch directories.

    ``tempfile.TemporaryDirectory`` in the shared system temp folder has a
    cleanup race on Windows (another process can swap the directory for a
    junction before rmtree runs).  Scratch directories are therefore created
    in a folder only the current user and SYSTEM can write to.  A link or
    junction in its place is refused rather than followed.
    """
    from .config import apply_owner_only_acl, data_dir, has_owner_only_acl
    root = data_dir() / PRIVATE_TEMP_FOLDER
    if root.is_symlink() or root.is_junction():
        raise OSError("The private temporary folder is a link")
    created = False
    if not root.is_dir():
        root.mkdir(mode=0o700)
        created = True
    if os.name == "nt":
        try:
            if created or not has_owner_only_acl(root):
                apply_owner_only_acl(root)
        except Exception:  # noqa: BLE001 - best-effort, like the data folder ACL
            import logging
            logging.getLogger("localvault.backup").warning("Could not apply the owner-only ACL to the private temporary folder.")
    else:
        try:
            root.chmod(0o700)
        except OSError:
            # Best-effort file/OS step: failure is harmless here, so it is ignored.
            pass
    return root


def private_temporary_directory(prefix: str) -> tempfile.TemporaryDirectory[str]:
    """``TemporaryDirectory`` created inside ``private_temp_root()`` (still removed on exit)."""
    return tempfile.TemporaryDirectory(prefix=prefix, dir=_backup.private_temp_root())


def _b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64d(value: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise BackupError("Backup contains invalid encoded data") from exc


def _canonical(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _kdf_parameters(kdf: Any) -> dict[str, int | str]:
    """Bound Argon2id parameters before any derivation runs (fail closed)."""
    if not isinstance(kdf, dict) or kdf.get("name") != "argon2id":
        raise BackupError("Unsupported backup encryption parameters")
    values: dict[str, int | str] = {"name": "argon2id"}
    for field in _KDF_FIELDS:
        value = kdf.get(field)
        if type(value) is not int:
            raise BackupError("Unsupported backup encryption parameters")
        values[field] = value
    if not (MIN_BACKUP_KDF_TIME_COST <= int(values["time_cost"]) <= MAX_BACKUP_KDF_TIME_COST
            and MIN_KDF_MEMORY_KIB <= int(values["memory_cost_kib"]) <= MAX_KDF_MEMORY_KIB
            and MIN_BACKUP_KDF_PARALLELISM <= int(values["parallelism"]) <= MAX_BACKUP_KDF_PARALLELISM):
        raise BackupError("Unsupported backup encryption parameters")
    if "hash_len" in kdf and kdf.get("hash_len") != 32:
        raise BackupError("Unsupported backup encryption parameters")
    return values


def _new_kdf(kdf_overrides: dict[str, int] | None) -> dict[str, int | str]:
    kdf: dict[str, Any] = dict(_backup.BACKUP_KDF)
    if kdf_overrides:
        for field in _KDF_FIELDS:
            if field in kdf_overrides:
                kdf[field] = kdf_overrides[field]
    return _kdf_parameters(kdf)


def _derive(password: str | SecretText, salt: bytes, kdf: dict[str, Any]) -> bytes:
    """The backup key. A ``SecretText`` password is hashed straight from its wipeable buffer."""
    if isinstance(password, SecretText):
        try:
            length = password.char_count
        except ValueError:
            raise BackupError("Backup password must contain at least 12 characters") from None
    elif isinstance(password, str):
        length = len(password)
    else:
        length = 0
    if not 12 <= length <= 4096:
        raise BackupError("Backup password must contain at least 12 characters")
    if not isinstance(salt, bytes) or len(salt) != 16:
        raise BackupError("Malformed encryption header")
    parameters = _kdf_parameters(kdf)
    if isinstance(password, SecretText):
        key = _backup.argon2id_raw(password.buffer, salt, time_cost=int(parameters["time_cost"]),
                           memory_cost=int(parameters["memory_cost_kib"]),
                           parallelism=int(parameters["parallelism"]), hash_len=32)
        try:
            return bytes(key)
        finally:
            key[:] = b"\0" * len(key)
    return _backup.hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=int(parameters["time_cost"]),
        memory_cost=int(parameters["memory_cost_kib"]),
        parallelism=int(parameters["parallelism"]),
        hash_len=32,
        type=Type.ID,
    )


def _backup_header_aad(envelope: dict[str, Any]) -> bytes:
    return BACKUP_AAD_V2 + _canonical({
        "format": envelope["format"],
        "version": envelope["version"],
        "kdf": envelope["kdf"],
        "cipher": {"name": envelope["cipher"]["name"], "nonce": envelope["cipher"]["nonce"]},
    })
