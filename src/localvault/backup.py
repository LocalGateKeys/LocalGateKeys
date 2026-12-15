from __future__ import annotations

import dataclasses
import os  # noqa: F401 (tests patch backup.os.replace)
import tempfile  # noqa: F401 (tests patch backup.tempfile.mkdtemp)
from pathlib import Path

from argon2.low_level import (
    hash_secret_raw as hash_secret_raw,  # noqa: F401 (moved code and tests use backup.hash_secret_raw)
)

from .backup_common import (
    _KDF_FIELDS as _KDF_FIELDS,
)
from .backup_common import (  # noqa: F401 (re-exported: callers and tests use backup.<name>)
    BACKUP_AAD as BACKUP_AAD,
)
from .backup_common import (
    BACKUP_AAD_V2 as BACKUP_AAD_V2,
)
from .backup_common import (
    BACKUP_KDF as BACKUP_KDF,
)
from .backup_common import (
    BACKUP_PAYLOAD_VERSION as BACKUP_PAYLOAD_VERSION,
)
from .backup_common import (
    BACKUP_VERSION as BACKUP_VERSION,
)
from .backup_common import (
    MAX_BACKUP_KDF_PARALLELISM as MAX_BACKUP_KDF_PARALLELISM,
)
from .backup_common import (
    MAX_BACKUP_KDF_TIME_COST as MAX_BACKUP_KDF_TIME_COST,
)
from .backup_common import (
    MIN_BACKUP_KDF_PARALLELISM as MIN_BACKUP_KDF_PARALLELISM,
)
from .backup_common import (
    MIN_BACKUP_KDF_TIME_COST as MIN_BACKUP_KDF_TIME_COST,
)
from .backup_common import (
    PRIVATE_TEMP_FOLDER as PRIVATE_TEMP_FOLDER,
)
from .backup_common import (
    SUPPORTED_BACKUP_VERSIONS as SUPPORTED_BACKUP_VERSIONS,
)
from .backup_common import (
    BackupError as BackupError,
)
from .backup_common import (
    _b64d as _b64d,
)
from .backup_common import (
    _b64e as _b64e,
)
from .backup_common import (
    _backup_header_aad as _backup_header_aad,
)
from .backup_common import (
    _canonical as _canonical,
)
from .backup_common import (
    _derive as _derive,
)
from .backup_common import (
    _kdf_parameters as _kdf_parameters,
)
from .backup_common import (
    _new_kdf as _new_kdf,
)
from .backup_common import (
    private_temp_root as private_temp_root,
)
from .backup_common import (
    private_temporary_directory as private_temporary_directory,
)
from .backup_full_format import (
    DEVICE_ONLY_SETTINGS as DEVICE_ONLY_SETTINGS,
)
from .backup_full_format import (
    FULL_BACKUP_AAD as FULL_BACKUP_AAD,
)
from .backup_full_format import (
    FULL_BACKUP_FORMAT as FULL_BACKUP_FORMAT,
)
from .backup_full_format import (
    FULL_BACKUP_KDF as FULL_BACKUP_KDF,
)
from .backup_full_format import (
    FULL_BACKUP_VERSION as FULL_BACKUP_VERSION,
)
from .backup_full_format import (
    MAX_BACKUP_V2_BYTES as MAX_BACKUP_V2_BYTES,
)
from .backup_full_format import (
    MAX_BACKUP_V2_ENTRIES as MAX_BACKUP_V2_ENTRIES,
)
from .backup_full_format import (
    MAX_FULL_ARCHIVE_BYTES as MAX_FULL_ARCHIVE_BYTES,
)
from .backup_full_format import (
    MAX_FULL_BACKUP_BYTES as MAX_FULL_BACKUP_BYTES,
)
from .backup_full_format import (
    MAX_FULL_BACKUP_ENTRIES as MAX_FULL_BACKUP_ENTRIES,
)
from .backup_full_format import (
    MAX_FULL_BACKUP_HEADER_BYTES as MAX_FULL_BACKUP_HEADER_BYTES,
)
from .backup_full_format import (
    MAX_FULL_BACKUP_MANIFEST_BYTES as MAX_FULL_BACKUP_MANIFEST_BYTES,
)
from .backup_full_format import (
    MAX_FULL_BACKUP_MEMBER_BYTES as MAX_FULL_BACKUP_MEMBER_BYTES,
)
from .backup_full_format import (
    MAX_FULL_BACKUP_SETTINGS_BYTES as MAX_FULL_BACKUP_SETTINGS_BYTES,
)
from .backup_full_format import (
    RESET_ON_RESTORE as RESET_ON_RESTORE,
)
from .backup_full_format import (  # noqa: F401 (re-exported: callers and tests use backup.<name>)
    BackupCancelled as BackupCancelled,
)
from .backup_full_format import (
    _current_device_settings as _current_device_settings,
)
from .backup_full_format import (
    _full_atomic_bytes as _full_atomic_bytes,
)
from .backup_full_format import (
    _full_bounded_read as _full_bounded_read,
)
from .backup_full_format import (
    _full_cancelled as _full_cancelled,
)
from .backup_full_format import (
    _full_canonical as _full_canonical,
)
from .backup_full_format import (
    _full_encrypt as _full_encrypt,
)
from .backup_full_format import (
    _full_entry_bytes as _full_entry_bytes,
)
from .backup_full_format import (
    _full_filtered_vault as _full_filtered_vault,
)
from .backup_full_format import (
    _full_progress as _full_progress,
)
from .backup_full_format import (
    _full_read_settings as _full_read_settings,
)
from .backup_full_format import (
    _full_regular_file as _full_regular_file,
)
from .backup_full_format import (
    _full_resolve_paths as _full_resolve_paths,
)
from .backup_full_format import (
    _full_sha256 as _full_sha256,
)
from .backup_full_format import (
    _full_source_sidecars as _full_source_sidecars,
)
from .backup_full_format import (
    _full_temp_dir as _full_temp_dir,
)
from .backup_full_format import (
    _full_validate_generation as _full_validate_generation,
)
from .backup_full_format import (
    _full_validate_json_object as _full_validate_json_object,
)
from .backup_full_format import (
    _full_validate_settings as _full_validate_settings,
)
from .backup_full_format import (
    _full_validate_sidecar_header as _full_validate_sidecar_header,
)
from .backup_full_format import (
    _full_zip_info as _full_zip_info,
)
from .backup_full_format import (
    _keep_device_settings as _keep_device_settings,
)
from .backup_full_format import (
    export_full_backup as export_full_backup,
)
from .backup_full_restore import (  # noqa: F401 (re-exported: callers and tests use backup.<name>)
    _full_existing as _full_existing,
)
from .backup_full_restore import (
    _full_make_pre_restore_backup as _full_make_pre_restore_backup,
)
from .backup_full_restore import (
    _full_manifest_entries as _full_manifest_entries,
)
from .backup_full_restore import (
    _full_profile_nonempty as _full_profile_nonempty,
)
from .backup_full_restore import (
    _full_publish as _full_publish,
)
from .backup_full_restore import (
    _full_read_container as _full_read_container,
)
from .backup_full_restore import (
    _full_restore_stage_parent as _full_restore_stage_parent,
)
from .backup_full_restore import (
    _full_sanitize_staged_vault as _full_sanitize_staged_vault,
)
from .backup_full_restore import (
    _full_validate_staged_vault as _full_validate_staged_vault,
)
from .backup_full_restore import (
    _full_zip_read as _full_zip_read,
)
from .backup_full_restore import (
    _restore_full_backup as _restore_full_backup,
)
from .backup_full_restore import (
    export_encrypted_full_backup as export_encrypted_full_backup,
)
from .backup_full_restore import (
    preflight_full_backup as preflight_full_backup,
)
from .backup_full_restore import (
    restore_encrypted_full_backup as restore_encrypted_full_backup,
)
from .backup_full_restore import (
    restore_full_backup as restore_full_backup,
)
from .backup_full_restore import (
    verify_full_backup as verify_full_backup,
)
from .backup_single import (
    _DOCUMENT_KIND as _DOCUMENT_KIND,
)
from .backup_single import (
    _VERIFY_FAILED as _VERIFY_FAILED,
)
from .backup_single import (  # noqa: F401 (re-exported: callers and tests use backup.<name>)
    CURRENT_SHARES_UNREADABLE as CURRENT_SHARES_UNREADABLE,
)
from .backup_single import (
    DEVICE_ONLY_PAYLOAD_KEYS as DEVICE_ONLY_PAYLOAD_KEYS,
)
from .backup_single import (
    MAX_BACKUP_BYTES as MAX_BACKUP_BYTES,
)
from .backup_single import (
    SHARE_PAYLOAD_KEYS as SHARE_PAYLOAD_KEYS,
)
from .backup_single import (
    VAULT_PROMPT_ERRORS as VAULT_PROMPT_ERRORS,
)
from .backup_single import (
    _check_restore_rollback as _check_restore_rollback,
)
from .backup_single import (
    _current_catalog as _current_catalog,
)
from .backup_single import (
    _finish_phrase_restore as _finish_phrase_restore,
)
from .backup_single import (
    _forget_removal_watch as _forget_removal_watch,
)
from .backup_single import (
    _keep_current_shares_in as _keep_current_shares_in,
)
from .backup_single import (
    _open_backup_vault as _open_backup_vault,
)
from .backup_single import (
    _read_backup_payload as _read_backup_payload,
)
from .backup_single import (
    _restore_verified as _restore_verified,
)
from .backup_single import (
    _sanitize_restored_session as _sanitize_restored_session,
)
from .backup_single import (
    _sanitize_restored_settings as _sanitize_restored_settings,
)
from .backup_single import (
    _shared_collection_ids as _shared_collection_ids,
)
from .backup_single import (
    _vault_secret as _vault_secret,
)
from .backup_single import (
    _verify_payload as _verify_payload,
)
from .backup_single import (
    _without_language as _without_language,
)
from .backup_single import (
    export_encrypted_backup as export_encrypted_backup,
)
from .backup_single import (
    keep_current_shares as keep_current_shares,
)
from .backup_single import (
    restore_encrypted_backup as restore_encrypted_backup,
)
from .backup_single import (
    restore_verified_backup as restore_verified_backup,
)
from .backup_single import (
    strip_share_records as strip_share_records,
)
from .backup_single import (
    verify_encrypted_backup as verify_encrypted_backup,
)
from .backup_single import (
    without_share_records as without_share_records,
)
from .backup_v3 import (
    _SCHEDULED_NAME_TIME as _SCHEDULED_NAME_TIME,
)
from .backup_v3 import (  # noqa: F401 (re-exported: callers and tests use backup.<name>)
    FULL_BACKUP_CIPHER as FULL_BACKUP_CIPHER,
)
from .backup_v3 import (
    FULL_BACKUP_V3_AAD as FULL_BACKUP_V3_AAD,
)
from .backup_v3 import (
    FULL_BACKUP_V3_VERSION as FULL_BACKUP_V3_VERSION,
)
from .backup_v3 import (
    MALFORMED_RECIPIENT as MALFORMED_RECIPIENT,
)
from .backup_v3 import (
    RELOCK_LEFTOVER_AGE_SECONDS as RELOCK_LEFTOVER_AGE_SECONDS,
)
from .backup_v3 import (
    RELOCK_OLD_FORMAT as RELOCK_OLD_FORMAT,
)
from .backup_v3 import (
    RELOCK_OTHER_KEY as RELOCK_OTHER_KEY,
)
from .backup_v3 import (
    RELOCK_RELOCKED as RELOCK_RELOCKED,
)
from .backup_v3 import (
    V3_HEADER_FIELDS as V3_HEADER_FIELDS,
)
from .backup_v3 import (
    V3_RECIPIENT_FIELDS as V3_RECIPIENT_FIELDS,
)
from .backup_v3 import (
    WRONG_FULL_BACKUP_PASSWORD as WRONG_FULL_BACKUP_PASSWORD,
)
from .backup_v3 import (
    KeyBackupVerifier as KeyBackupVerifier,
)
from .backup_v3 import (
    _full_collect_entries as _full_collect_entries,
)
from .backup_v3 import (
    _full_read_v3 as _full_read_v3,
)
from .backup_v3 import (
    _old_format_date as _old_format_date,
)
from .backup_v3 import (
    _v3_b64 as _v3_b64,
)
from .backup_v3 import (
    _v3_content_check as _v3_content_check,
)
from .backup_v3 import (
    _v3_file_sha256 as _v3_file_sha256,
)
from .backup_v3 import (
    _v3_manifest_aad as _v3_manifest_aad,
)
from .backup_v3 import (
    _v3_member_aad as _v3_member_aad,
)
from .backup_v3 import (
    _v3_open_manifest as _v3_open_manifest,
)
from .backup_v3 import (
    _v3_parse_header as _v3_parse_header,
)
from .backup_v3 import (
    _v3_read_header_only as _v3_read_header_only,
)
from .backup_v3 import (
    _v3_recipient as _v3_recipient,
)
from .backup_v3 import (
    _v3_verify_written as _v3_verify_written,
)
from .backup_v3 import (
    _V3Header as _V3Header,
)
from .backup_v3 import (
    describe_backup as describe_backup,
)
from .backup_v3 import (
    export_full_backup_to_key as export_full_backup_to_key,
)
from .backup_v3 import (
    is_version3_backup as is_version3_backup,
)
from .backup_v3 import (
    relock_full_backup as relock_full_backup,
)
from .backup_v3 import (
    relock_full_backups as relock_full_backups,
)
from .backup_v3 import (
    sweep_relock_leftovers as sweep_relock_leftovers,
)
from .config import atomic_write_json
from .secret_text import SecretText
from .secret_text import (
    argon2id_raw as argon2id_raw,  # noqa: F401 (moved code and tests use backup.argon2id_raw)
)
from .vault import (
    MIN_KDF_MEMORY_KIB as MIN_KDF_MEMORY_KIB,  # noqa: F401 (tests read backup.MIN_KDF_MEMORY_KIB)
)
from .vault import (
    _generation_anchor_path as _generation_anchor_path,
)
from .vault import (
    _read_bounded_bytes as _read_bounded_bytes,
)

# --------------------------------------------------------------------------- restore test (sub-plan 12)


@dataclasses.dataclass(frozen=True)
class RestoredVault:
    """What a scratch restore proved: the backup opened and its vault unlocked. No secret is kept."""

    profile_name: str
    items: int
    exported_at: int


class RestoreTestFailure(BackupError):
    """``reason`` is ``"unreadable"`` (damaged or not a backup) or ``"old_password"`` (the password did not open it)."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def restore_to_scratch(path: Path, password: str | SecretText, scratch: Path, *,
                       vault_password: str | SecretText | None = None) -> RestoredVault:
    """Restore the ``.lgk`` backup at ``path`` into ``scratch`` (never the live vault) and unlock it once.

    ``password`` is the backup password; ``vault_password`` the vault master password (defaults to ``password``).
    The caller owns ``scratch`` and deletes it.
    """
    from .vault import InvalidMasterPassword, VaultError

    try:
        payload = _read_backup_payload(Path(path), password)  # type: ignore[arg-type]
    except BackupError as exc:
        reason = "old_password" if "password" in str(exc).lower() else "unreadable"
        raise RestoreTestFailure(reason, str(exc)) from None
    scratch = Path(scratch)
    scratch.mkdir(parents=True, exist_ok=True)
    vault_path = scratch / "vault.json"
    atomic_write_json(vault_path, payload["vault"])
    secret, owned = _vault_secret(password if vault_password is None else vault_password, _VERIFY_FAILED)
    try:
        session = _open_backup_vault(vault_path, secret, upgrade_envelope=False)
    except InvalidMasterPassword:
        raise RestoreTestFailure("old_password", _VERIFY_FAILED) from None
    except VAULT_PROMPT_ERRORS as exc:  # a key-file / YubiKey vault: no password can open it here
        raise RestoreTestFailure("unreadable", str(exc)) from None
    except (VaultError, OSError, ValueError, TypeError, OverflowError):  # a damaged vault
        raise RestoreTestFailure("unreadable", _VERIFY_FAILED) from None
    finally:
        if owned:
            secret.wipe()
    try:
        return RestoredVault(profile_name=str(payload.get("profile_name") or "Restored profile"),
                             items=len(session.summaries()), exported_at=int(payload.get("exported_at", 0)))
    finally:
        session.lock()
