"""Encrypted vault-only backups (.lgk): export, verify and restore (re-exported by backup)."""
from __future__ import annotations

import copy
import json
import os
import shutil
import time
import warnings
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from localvault.module_lookup import ModuleLookup

from .backup_common import (
    BACKUP_AAD,
    BACKUP_PAYLOAD_VERSION,
    BACKUP_VERSION,
    SUPPORTED_BACKUP_VERSIONS,
    BackupError,
    _b64d,
    _b64e,
    _backup_header_aad,
    _kdf_parameters,
    _new_kdf,
    private_temporary_directory,
)
from .config import read_json
from .file_lock import exclusive_writer
from .secret_text import SecretText, as_secret
from .vault import (
    FactorMismatch,
    FactorRequired,
    FactorSecrets,
    RecoveryPhraseError,
)
from .vault_errors import VaultError
from .vault_restore import (
    complete_restore_journal,
    create_restore_journal,
    recover_vault_restore,
    restore_component_digest,
    restore_rollback_dir,
    restore_vault_ids,
    validate_restore_targets,
)

if TYPE_CHECKING:
    from . import backup as _backup
else:  # looked up on backup when used, so a monkeypatched backup.<name> reaches this code
    _backup = ModuleLookup("localvault.backup")


def export_encrypted_backup(
    destination: Path,
    *,
    vault_file: Path,
    settings_file: Path | None,
    profile_name: str,
    backup_password: str | SecretText,
    kdf_overrides: dict[str, int] | None = None,
    vault_filter: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> None:
    """``vault_filter``: what the vault file becomes in the backup (``without_share_records``)."""
    if not vault_file.exists():
        raise BackupError("There is no vault to back up yet")
    kdf = _new_kdf(kdf_overrides)
    vault = read_json(vault_file)
    payload: dict[str, Any] = {
        "version": BACKUP_PAYLOAD_VERSION,
        "exported_at": int(time.time()),
        "profile_name": profile_name,
        "vault": vault_filter(vault) if vault_filter is not None else vault,
        "settings": _without_language(read_json(settings_file)) if settings_file and settings_file.exists() else None,
    }
    plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    salt = os.urandom(16)
    key = _backup._derive(backup_password, salt, kdf)
    nonce = os.urandom(12)
    envelope: dict[str, Any] = {
        "format": "localgatekeys-backup",
        "version": BACKUP_VERSION,
        "kdf": {**kdf, "salt": _b64e(salt)},
        "cipher": {"name": "aes-256-gcm", "nonce": _b64e(nonce)},
    }
    envelope["cipher"]["ciphertext"] = _b64e(AESGCM(key).encrypt(nonce, plaintext, _backup_header_aad(envelope)))
    _backup.atomic_write_json(destination, envelope)


def _forget_removal_watch(vault_file: Path) -> None:
    """A restored vault must never be erased by an old removal notice: drop the watch file beside it."""
    from .sync import removal

    removal.forget_watch(removal.watch_path(vault_file))


def _check_restore_targets(vault_file: Path, targets: list[Path]) -> None:
    try:
        validate_restore_targets(vault_file, targets)
    except VaultError as exc:
        raise BackupError("Restore profile paths are unsafe or overlap") from exc


def _restore_vault_ids(*headers: Any) -> list[str]:
    try:
        return restore_vault_ids(*headers)
    except VaultError as exc:
        raise BackupError("Restore vault header is malformed") from exc


def restore_encrypted_backup(
    source: Path,
    *,
    vault_file: Path,
    settings_file: Path | None,
    backup_password: str | SecretText,
) -> str:
    warnings.warn(
        "restore_encrypted_backup is retained for compatibility; use restore_verified_backup for new restores",
        DeprecationWarning,
        stacklevel=2,
    )
    # Keep this compatibility API on the same bounded envelope parser as the
    # verified restore path. It still cannot verify the vault master password
    # because that password is intentionally not part of this API.
    payload = _read_backup_payload(source, backup_password)

    _backup.atomic_write_json(vault_file, payload["vault"])
    _forget_removal_watch(vault_file)
    # The rollback anchor is deliberately left alone: this API cannot open the
    # vault, so it cannot mint an authenticated anchor, and resetting it would
    # silently accept an older vault.  An older restored copy therefore fails
    # the rollback check at the next unlock until the user confirms a rollback
    # through the verified restore path.
    if settings_file is not None and isinstance(payload.get("settings"), dict):
        restored_settings = dict(payload["settings"])
        _backup._keep_device_settings(restored_settings, _backup._current_device_settings(settings_file))
        _backup.atomic_write_json(settings_file, restored_settings)
    return str(payload.get("profile_name") or "Restored profile")


MAX_BACKUP_BYTES = 32 * 1024 * 1024


def _read_backup_payload(source: Path, backup_password: str | SecretText) -> dict[str, Any]:
    """Validate bounds before decryption; never create a plaintext temporary file."""
    try:
        if source.stat().st_size > MAX_BACKUP_BYTES:
            raise BackupError("Backup is too large")
        with source.open("rb") as handle:
            blob = handle.read(MAX_BACKUP_BYTES + 1)
        if len(blob) > MAX_BACKUP_BYTES:
            raise BackupError("Backup is too large")
        envelope = json.loads(blob)
        if not isinstance(envelope, dict):
            raise BackupError("Backup header must be an object")
        version = envelope.get("version")
        if envelope.get("format") != "localgatekeys-backup" or version not in SUPPORTED_BACKUP_VERSIONS:
            raise BackupError("Unsupported backup format")
        kdf, cipher = envelope["kdf"], envelope["cipher"]
        if not isinstance(kdf, dict) or not isinstance(cipher, dict) or cipher.get("name") != "aes-256-gcm":
            raise BackupError("Unsupported backup encryption parameters")
        _kdf_parameters(kdf)
        salt, nonce = _b64d(kdf["salt"]), _b64d(cipher["nonce"])
        if len(salt) != 16 or len(nonce) != 12:
            raise BackupError("Malformed encryption header")
        aad = BACKUP_AAD if version == 1 else _backup_header_aad(envelope)
        raw = AESGCM(_backup._derive(backup_password, salt, kdf)).decrypt(nonce, _b64d(cipher["ciphertext"]), aad)
        payload = json.loads(raw)
        if (not isinstance(payload, dict) or payload.get("version") != BACKUP_PAYLOAD_VERSION or
                not isinstance(payload.get("vault"), dict)):
            raise BackupError("Malformed encrypted backup payload")
        return payload
    except InvalidTag:
        raise BackupError("Wrong backup password or modified backup") from None
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        raise BackupError("Could not read this backup") from None


def _vault_secret(value: Any, message: str) -> tuple[SecretText, bool]:
    """Convert the vault (master) password once at a public entry: ``(secret, owned)``."""
    if not isinstance(value, (str, SecretText)):
        raise BackupError(message)
    try:
        return as_secret(value)
    except ValueError:
        raise BackupError(message) from None


_VERIFY_FAILED = ("Backup opened, but its vault could not be unlocked/validated. "
                  "Use the vault master password from when this backup was made.")

# Raised while opening a backup's vault and passed up unchanged, never folded into "could not be unlocked":
# the UI asks for the key file / YubiKey of a v4 vault (FactorRequired), says which one is wrong
# (FactorMismatch), or says what is wrong with a recovery phrase.
VAULT_PROMPT_ERRORS = (FactorRequired, FactorMismatch, RecoveryPhraseError)


def _open_backup_vault(path: Path, vault_password: SecretText | None, *, factors: FactorSecrets | None = None,
                       recovery_phrase: str | None = None, upgrade_envelope: bool = True) -> Any:
    """Open a private copy of a backup's vault with its master password (+ factors) or its recovery phrase.

    A v4 vault whose factors were not supplied raises ``FactorRequired`` before its Argon2 runs; the error then
    carries ``specs``, the vault's public factor list (kinds and YubiKey slot, no secret), for the prompt.
    """
    from .vault import VaultError, unlock_vault, unlock_with_recovery_phrase, vault_factors

    if recovery_phrase is not None:
        return unlock_with_recovery_phrase(path, recovery_phrase)
    try:
        # A None password reaches unlock_vault, which refuses it with VaultError as before.
        return unlock_vault(path, cast(SecretText, vault_password), factors=factors,
                            upgrade_envelope=upgrade_envelope)
    except FactorRequired as exc:
        try:
            exc.specs = vault_factors(path)  # type: ignore[attr-defined]
        except (VaultError, OSError, ValueError):
            exc.specs = []  # type: ignore[attr-defined]
        raise


def _finish_phrase_restore(session: Any, new_password: SecretText) -> list[str]:
    """A recovery-phrase restore: ``new_password`` becomes the master password; returns the dropped factor kinds.

    As for a phrase reset of the live vault, a key file / YubiKey is removed (format 3 again): the phrase is what
    opens a vault whose factor was lost.
    """
    result = session.set_master_password_after_recovery(new_password)
    return [str(kind) for kind in result.get("factors_removed", [])]


def verify_encrypted_backup(source: Path, *, backup_password: str | SecretText, vault_password: str | SecretText,
                            factors: FactorSecrets | None = None,
                            recovery_phrase: str | None = None) -> dict[str, Any]:
    """Verify BOTH layers of encryption and schema without touching a live vault.

    Existing .lgk exports wrap an already-encrypted vault. Consequently full
    recovery requires the backup password AND that vault's master password at
    the time the backup was made (plus its key file / YubiKey for a v4 vault,
    ``factors``; or its ``recovery_phrase`` instead of both). The temporary
    file below is encrypted only.
    """
    payload = _read_backup_payload(source, backup_password)
    secret, owned = _vault_secret(vault_password, _VERIFY_FAILED)
    try:
        return _verify_payload(payload, secret, factors=factors, recovery_phrase=recovery_phrase)
    finally:
        if owned:
            secret.wipe()


def _verify_payload(payload: dict[str, Any], vault_password: SecretText, *, factors: FactorSecrets | None = None,
                    recovery_phrase: str | None = None) -> dict[str, Any]:
    from .vault import VaultError
    try:
        # A private directory holds the encrypted copy and the anchor the
        # probe unlock writes; nothing is left behind in the system temp.  The
        # probe never upgrades a v1/v2 envelope, which would otherwise write a
        # migration journal and pre-migration snapshot beside the copy.
        with private_temporary_directory("lgk-verify-") as directory:
            encrypted_path = Path(directory) / "vault.json"
            _backup.atomic_write_json(encrypted_path, payload["vault"])
            session = _backup._open_backup_vault(encrypted_path, vault_password, factors=factors,
                                         recovery_phrase=recovery_phrase, upgrade_envelope=False)
            try:
                return {"verified": True, "profile_name": str(payload.get("profile_name", "Restored profile")),
                        "entries": len(session.summaries()), "deleted_entries": len(session.trash_summaries()),
                        "exported_at": int(payload.get("exported_at", 0))}
            finally:
                session.lock()
    except VAULT_PROMPT_ERRORS:
        raise
    except (VaultError, OSError, ValueError, TypeError, OverflowError):
        raise BackupError("Backup opened, but its vault could not be unlocked/validated. Use the vault master password from when this backup was made.") from None


def _check_restore_rollback(session: Any, vault_file: Path, *, allow_rollback: bool) -> None:
    """Raise RollbackRequiresConfirmation when the destination already moved further ahead.

    The anchor is authenticated with the restored vault's data key.  An anchor
    that does not authenticate belongs to a different key lineage, which is
    also treated as a rollback that needs explicit confirmation.
    """
    from .vault import RollbackRequiresConfirmation, VaultError, _read_generation_anchor

    restored_generation = int(session._payload.get("generation", 0))
    try:
        current = session.rollback_anchor_generation(vault_file)
        foreign = False
    except VaultError:
        current, _upgrade = _read_generation_anchor(vault_file)
        foreign = True
    if current is None:
        return
    if (foreign or current > restored_generation) and not allow_rollback:
        raise RollbackRequiresConfirmation(current_generation=int(current), restored_generation=restored_generation)


def _without_language(settings: Any) -> Any:
    """Drop the per-device settings (language, developer pack) from an exported settings object."""
    if isinstance(settings, dict):
        return {k: v for k, v in settings.items() if k not in _backup.DEVICE_ONLY_SETTINGS}
    return settings


def _sanitize_restored_settings(settings: dict[str, Any]) -> None:
    """Autostart, external requests and automatic sign-in are OFF for a restored profile."""
    settings.update(start_with_windows=False, fill_and_sign_in=False, breach_check_enabled=False)


def _sanitize_restored_session(session: Any) -> None:
    """Restored credentials must not silently retain automatic sign-in or desktop-fill approvals, nor the
    Windows Hello, face or security-key unlock of the device the backup was made on (both restores)."""
    from . import waiting_items
    from .access_policy import normalized_policy
    with session.transaction():
        session.set_fill_and_sign_in_enabled(False)
        session.set_hello_binding(None)
        session.set_face_binding(None)
        session.set_fido_binding(None)
        # Logins waiting for Pro are sanitized too: they are usable again once Pro is seen.
        for entry in session.all_entries(**waiting_items.opt_in(session)):
            policy = normalized_policy(entry.get("policy"))
            policy["sign_in"] = "never"
            session.set_entry_extras(entry["id"], policy=policy)
            if entry["kind"] == "desktop":
                session.set_desktop_embedded_fill_approval(entry["id"], False)
            entry.clear()


# Shared collections (sub-plan 07, ruling F3).  A backup never carries a share: no share group (its keys,
# keyring, owner key and folder), no share bookkeeping, no share link and no "shared" mark on a collection.
# A restore keeps the shares the replaced vault has now instead, like the Mac (``MacFullBackup.keepingShared``):
# their records, their collections' rows and the items in them stay exactly as they are now.  Putting an older
# share record back would freeze the share for everyone (an owner record from before the share, or an epoch the
# group has left), and older shared items would be republished over other people's edits.
SHARE_PAYLOAD_KEYS = ("share_groups", "share_sync_meta", "share_sync_bases", "share_sync_siblings", "collection_links")
# Device-only sync records a backup never carries and a restore never brings back. These include sibling
# witnesses and the identity this device kept when it left a sync group. A backup does not load the sync package.
DEVICE_ONLY_PAYLOAD_KEYS = ("sync_rejoin", "sync_siblings")
_DOCUMENT_KIND = "document"


def strip_share_records(payload: dict[str, Any]) -> None:
    """Take every share record (and every device-only sync record) out of a vault catalog (in place)."""
    for key in (*SHARE_PAYLOAD_KEYS, *DEVICE_ONLY_PAYLOAD_KEYS):
        payload.pop(key, None)
    for row in payload.get("collections") or []:
        if isinstance(row, dict):
            row.pop("shared_group_id", None)


def strip_device_local_preferences(payload: dict[str, Any]) -> None:
    """Take the device-local preferences a backup must not carry out of a vault catalog (in place): the recently
    generated passwords (contract 2026-12-01, G4) and the developer switches (a restore brings them back off)."""
    from .app.developer_prefs import PREF_KEY as DEVELOPER_KEY
    from .generated_history import PREF_KEY

    prefs = payload.get("preferences")
    if isinstance(prefs, dict):
        prefs.pop(PREF_KEY, None)
        prefs.pop(DEVELOPER_KEY, None)


def strip_for_backup(payload: dict[str, Any]) -> None:
    """What a backup writer that re-seals the vault takes out: share records and device-local preferences."""
    strip_share_records(payload)
    strip_device_local_preferences(payload)


def without_share_records(session: Any) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """For a backup writer: the vault file (as read from disk) without its share records and its recently generated
    passwords, sealed again with the unlocked ``session``'s key (``VaultSession.resealed``)."""
    from .vault import VaultError

    def strip(vault_json: dict[str, Any]) -> dict[str, Any]:
        try:
            resealed: dict[str, Any] = session.resealed(vault_json, strip_for_backup)
        except VaultError as exc:
            raise BackupError("The vault changed while the backup was written; try again") from exc
        return resealed

    return strip


def _shared_collection_ids(current: dict[str, Any], rows: dict[str, dict[str, Any]]) -> set[str]:
    shared = {cid for cid, row in rows.items() if row.get("shared_group_id")}
    links = current.get("collection_links")
    if isinstance(links, dict):
        shared.update(cid for cid in links if isinstance(cid, str))
    groups = current.get("share_groups")
    if isinstance(groups, dict):
        shared.update(r["collection_id"] for r in groups.values()
                      if isinstance(r, dict) and isinstance(r.get("collection_id"), str))
    return shared & set(rows)


def keep_current_shares(payload: dict[str, Any], current: dict[str, Any] | None) -> None:
    """*payload* (a restored catalog) without the backup's share records and with *current*'s (the catalog
    being replaced; None when there is none or it does not open), in place.

    The collections shared now keep their current rows, and their items stay as they are now: an item in one
    of them now is put back as it is now, and a restored item that is not in it now leaves it (so nothing old
    is republished to the others).  Logins and documents never sync in a share and stay as restored.
    """
    strip_share_records(payload)
    rows = payload.get("collections")
    if not current or not isinstance(rows, list):
        return
    current_rows = {r["id"]: r for r in current.get("collections") or []
                    if isinstance(r, dict) and isinstance(r.get("id"), str)}
    shared = _shared_collection_ids(current, current_rows)
    for key in SHARE_PAYLOAD_KEYS:
        if key in current:
            payload[key] = copy.deepcopy(current[key])
    if not shared:
        return
    by_id = {r.get("id"): i for i, r in enumerate(rows) if isinstance(r, dict)}
    for cid in sorted(shared):
        row = copy.deepcopy(current_rows[cid])
        if cid in by_id:
            rows[by_id[cid]] = row
        else:
            rows.append(row)
    # A restored collection of another id may have the same name: the kept shared row gets a number, as a join does
    # (collection names are unique; re-review wave B, B2).
    from .sync.share_group import _unique_name

    for cid in sorted(shared):
        row = next(r for r in rows if isinstance(r, dict) and r.get("id") == cid)
        others = [r for r in rows if isinstance(r, dict) and r.get("id") != cid and isinstance(r.get("name"), str)]
        if isinstance(row.get("name"), str):
            row["name"] = _unique_name(row["name"], others)
    known = {r.get("id") for r in rows if isinstance(r, dict)}

    def in_shared(item: Any) -> bool:
        ids = item.get("collection_ids") if isinstance(item, dict) else None
        return isinstance(ids, list) and bool(shared.intersection(ids))

    def leave_shared(item: Any) -> None:
        ids = item.get("collection_ids") if isinstance(item, dict) else None
        if isinstance(ids, list) and item.get("kind") != _DOCUMENT_KIND:
            item["collection_ids"] = [c for c in ids if c not in shared]

    keep = {i["id"]: copy.deepcopy(i) for i in current.get("items") or []
            if in_shared(i) and isinstance(i.get("id"), str) and i.get("kind") != _DOCUMENT_KIND}
    for item in keep.values():
        item["collection_ids"] = [c for c in item["collection_ids"] if c in known]
    kept_ids = set(keep)
    items = payload.get("items")
    out: list[Any] = []
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict) and item.get("id") in keep:
            out.append(keep.pop(item["id"]))
            continue
        leave_shared(item)
        out.append(item)
    out.extend(keep.values())
    payload["items"] = out
    trash = payload.get("trash")
    if isinstance(trash, list):
        restored_trash = []
        for record in trash:
            entry = record.get("entry") if isinstance(record, dict) else None
            if isinstance(entry, dict) and entry.get("id") in kept_ids:
                continue  # live again, as it is now
            leave_shared(entry)
            restored_trash.append(record)
        payload["trash"] = restored_trash


CURRENT_SHARES_UNREADABLE = (
    "The vault this restore replaces does not open with this master password, so its shared collections (and the "
    "signing key of a collection it shares) could not be kept. Restore with that vault's master password, or "
    "restore as a new profile.")


def _current_catalog(vault_file: Path | None, vault_password: SecretText | None, *,
                     factors: FactorSecrets | None = None, drop_current_shares: bool = False) -> dict[str, Any] | None:
    """What ``keep_current_shares`` needs of the vault a restore replaces, opened as a private copy (no unlock
    attempt counts against it); None when there is none.

    A replaced vault that does not open with the same master password and factors is refused (``BackupError``,
    re-review wave B, B2): whether it holds a share, an owner's signing key included, cannot be told without opening
    it, and dropping an owner's share freezes it for everyone. ``drop_current_shares`` (API only) accepts losing them.
    """
    from .vault import unlock_vault

    if vault_file is None or not vault_file.exists():
        return None
    if vault_password is None:
        if drop_current_shares:
            return None
        raise BackupError(CURRENT_SHARES_UNREADABLE)
    with private_temporary_directory("lgk-restore-current-") as directory:
        probe = Path(directory) / "vault.json"
        try:
            _backup.atomic_write_json(probe, read_json(vault_file))
            session = unlock_vault(probe, vault_password, factors=factors, upgrade_envelope=False)
        except Exception as exc:  # noqa: BLE001 - another password or a damaged file
            if drop_current_shares:
                return None
            raise BackupError(CURRENT_SHARES_UNREADABLE) from exc
        try:
            payload = session._require_payload()
            return copy.deepcopy({k: payload[k] for k in ("collections", "items", *SHARE_PAYLOAD_KEYS)
                                  if k in payload})
        finally:
            session.lock()


def _keep_current_shares_in(session: Any, current: dict[str, Any] | None) -> None:
    with session.transaction():
        keep_current_shares(session._require_payload(), current)


def restore_verified_backup(source: Path, *, vault_file: Path, settings_file: Path | None,
                            backup_password: str | SecretText, vault_password: str | SecretText,
                            replace: bool = False, allow_rollback: bool = False,
                            factors: FactorSecrets | None = None,
                            recovery_phrase: str | None = None,
                            drop_current_shares: bool = False) -> dict[str, Any]:
    """Restore into a new profile by default; caller must explicitly request replacement.

    Replacing keeps the replaced vault's shared collections (``keep_current_shares``); a replaced vault that does
    not open with ``vault_password`` is refused unless ``drop_current_shares`` accepts losing them.

    Restoring a copy that is older than the rollback anchor beside ``vault_file``
    raises ``RollbackRequiresConfirmation`` before anything is written unless
    ``allow_rollback`` is set.

    A v4 vault needs its ``factors`` (``FactorRequired`` before any Argon2
    otherwise).  With ``recovery_phrase`` the copy is opened with the phrase
    instead and ``vault_password`` becomes its new master password, which
    drops the factors; the result's ``factors_removed`` lists them.
    """
    payload = _read_backup_payload(source, backup_password)
    secret, owned = _vault_secret(vault_password, _VERIFY_FAILED)
    try:
        return _restore_verified(payload, secret, vault_file=vault_file, settings_file=settings_file,
                                 replace=replace, allow_rollback=allow_rollback, factors=factors,
                                 recovery_phrase=recovery_phrase, drop_current_shares=drop_current_shares)
    finally:
        if owned:
            secret.wipe()


def _restore_verified(payload: dict[str, Any], vault_password: SecretText, *, vault_file: Path,
                      settings_file: Path | None, replace: bool, allow_rollback: bool,
                      factors: FactorSecrets | None = None, recovery_phrase: str | None = None,
                      drop_current_shares: bool = False) -> dict[str, Any]:
    from .settings import AppSettings
    vault_file = Path(vault_file)
    settings_file = Path(settings_file) if settings_file is not None else None
    targets = [vault_file, _backup._generation_anchor_path(vault_file)]
    if settings_file is not None:
        targets.append(settings_file)
    _check_restore_targets(vault_file, targets)
    recover_vault_restore(vault_file)
    original_digest = (_backup._read_bounded_bytes(vault_file) if vault_file.exists() else None)
    try:
        old_header = json.loads(original_digest) if original_digest is not None else {}
    except (ValueError, RecursionError) as exc:
        raise BackupError("Restore vault header is malformed") from exc
    vault_ids = _restore_vault_ids(old_header, payload.get("vault"))
    info = _verify_payload(payload, vault_password, factors=factors, recovery_phrase=recovery_phrase)
    if vault_file.exists() and not replace:
        raise BackupError("Destination already has a vault. Restore as a new profile instead.")
    with private_temporary_directory("lgk-restore-check-") as directory:
        probe_path = Path(directory) / "vault.json"
        _backup.atomic_write_json(probe_path, payload["vault"])
        probe = _backup._open_backup_vault(probe_path, vault_password, factors=factors, recovery_phrase=recovery_phrase,
                                   upgrade_envelope=False)
        try:
            _check_restore_rollback(probe, vault_file, allow_rollback=allow_rollback)
        finally:
            probe.lock()
    # Shared collections are never restored from a backup: the replaced vault's shares are kept (refused before
    # anything is written when it does not open).
    current = _current_catalog(vault_file if replace else None, vault_password, factors=factors,
                               drop_current_shares=drop_current_shares)
    if replace and original_digest is not None:
        # Preserve the old encrypted file before replacement, never a plaintext copy.
        previous = vault_file.parent / "Backups" / (f"before-restore-{time.time_ns()}.json")
        _backup.atomic_write_json(previous, json.loads(original_digest))
    # Restored credentials must not silently retain per-entry automatic sign-in approvals.
    # Re-encrypt the sanitized payload in an encrypted-only temporary file.
    with private_temporary_directory("lgk-restore-") as directory:
        # Profile-specific settings are restored through their normal validation.
        # Autostart/external requests/automatic sign-in are OFF for a restored profile.
        # They are staged here and written only after the vault, so a failed vault write never leaves the
        # destination with new settings beside an old or missing vault (scan core 3, L4).
        restored_settings: Any = None
        if settings_file is not None:
            raw = payload.get("settings")
            if isinstance(raw, dict):
                _sanitize_restored_settings(raw)
                _backup._keep_device_settings(raw, _backup._current_device_settings(settings_file))
                staged_settings = Path(directory) / "settings.json"
                _backup.atomic_write_json(staged_settings, raw)
                AppSettings.load(staged_settings).save(staged_settings)
                restored_settings = read_json(staged_settings)
        temporary = Path(directory) / "vault.json"
        _backup.atomic_write_json(temporary, payload["vault"])
        session = _backup._open_backup_vault(temporary, vault_password, factors=factors, recovery_phrase=recovery_phrase)
        journal = None
        try:
            _sanitize_restored_session(session)
            _keep_current_shares_in(session, current)
            if recovery_phrase is not None:
                removed = _finish_phrase_restore(session, vault_password)
                if removed:
                    info = {**info, "factors_removed": removed}
            parent = vault_file.parent
            parent.mkdir(parents=True, exist_ok=True)
            rollback = restore_rollback_dir(vault_file)
            components: list[dict[str, Any]] = []
            for target in targets:
                if target.parent.resolve() != parent.resolve():
                    raise BackupError("Restore profile components must stay beside the vault")
            try:
                with exclusive_writer(vault_file):
                    recover_vault_restore(vault_file, lock_held=True)
                    _check_restore_rollback(session, vault_file, allow_rollback=allow_rollback)
                    current_bytes = _backup._read_bounded_bytes(vault_file) if vault_file.exists() else None
                    if current_bytes != original_digest:
                        raise BackupError("Vault changed while restore was being prepared")
                    # Snapshot every component under the same writer lock as the journal and publish. A failed
                    # copy or a concurrent settings/anchor update cannot leave stale rollback material behind.
                    rollback.mkdir(parents=True, exist_ok=False)
                    for index, target in enumerate(targets):
                        existed = target.exists()
                        backup_name = f"{index}-{target.name}"
                        old_digest = restore_component_digest(target) if existed else None
                        if existed:
                            if target.is_symlink() or getattr(target, "is_junction", lambda: False)() or not target.is_file():
                                raise BackupError("A profile component cannot be safely replaced")
                            shutil.copy2(target, rollback / backup_name)
                        components.append({"target": target.name, "backup": backup_name, "existed": existed,
                                           "old_sha256": old_digest})
                    journal = create_restore_journal(
                        vault_file, kind="single", rollback_dir=rollback, components=components,
                        vault_ids=vault_ids,
                    )
                    # The restore record is durable before the first profile component is replaced.
                    _backup.atomic_write_json(vault_file, read_json(temporary))
                    # Mint the anchor with the restored vault's own data key; the journal keeps the prior anchor
                    # and outside marks recoverable until settings and the new marks are committed too.
                    session.write_rollback_anchor(vault_file)
                    if restored_settings is not None and settings_file is not None:
                        _backup.atomic_write_json(settings_file, restored_settings)
                    _forget_removal_watch(vault_file)
                    complete_restore_journal(vault_file, journal)
            except Exception:
                if journal is not None:
                    recover_vault_restore(vault_file)
                else:
                    shutil.rmtree(rollback, ignore_errors=True)
                raise
        finally:
            session.lock()
    return info
