from __future__ import annotations

import copy
import gc
import hashlib
import json
import os
import secrets
import shutil
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterable
from contextlib import nullcontext
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCM as AESGCM,  # re-exported: moved code uses vault.AESGCM
)

from .composite_key import FactorSpec
from .config import atomic_write_json as atomic_write_json  # re-exported, as above
from .config import replace_with_retry as replace_with_retry
from .file_lock import exclusive_writer
from .i18n import t
from .item_schema import (
    CATALOG_FORMAT,
    CATALOG_VERSION,
    ItemSchemaError,
)
from .secret_text import SecretText, as_secret  # noqa: F401 (as_secret: tests call vault.as_secret)
from .vault_constants import (
    _CLOCK_FUTURE_SKEW_SECONDS as _CLOCK_FUTURE_SKEW_SECONDS,
)
from .vault_constants import (
    _CLOCK_SLACK_SECONDS as _CLOCK_SLACK_SECONDS,
)
from .vault_constants import (
    _LOG as _LOG,
)
from .vault_constants import (  # noqa: F401 (re-exported: callers and tests use vault.<name>)
    AAD_PREFIX as AAD_PREFIX,
)
from .vault_constants import (
    AAD_PREFIX_V2 as AAD_PREFIX_V2,
)
from .vault_constants import (
    AAD_PREFIX_V3 as AAD_PREFIX_V3,
)
from .vault_constants import (
    ANCHOR_REQUIRED_KEY as ANCHOR_REQUIRED_KEY,
)
from .vault_constants import (
    BIP39_ENGLISH_SHA256 as BIP39_ENGLISH_SHA256,
)
from .vault_constants import (
    CATALOG_ENVELOPE_VERSION as CATALOG_ENVELOPE_VERSION,
)
from .vault_constants import (
    DEFAULT_KDF as DEFAULT_KDF,
)
from .vault_constants import (
    FORMAT_V2_IDENTIFIER as FORMAT_V2_IDENTIFIER,
)
from .vault_constants import (
    FORMAT_V3_IDENTIFIER as FORMAT_V3_IDENTIFIER,
)
from .vault_constants import (
    FORMAT_V4 as FORMAT_V4,
)
from .vault_constants import (
    FORMAT_VERSION as FORMAT_VERSION,
)
from .vault_constants import (
    KDF_LOW_MEMORY_RAM_BYTES as KDF_LOW_MEMORY_RAM_BYTES,
)
from .vault_constants import (
    KDF_UPGRADE_CONTEXT_PREF as KDF_UPGRADE_CONTEXT_PREF,
)
from .vault_constants import (
    LEGACY_CATALOG_IDENTIFIER as LEGACY_CATALOG_IDENTIFIER,
)
from .vault_constants import (
    LEGACY_FORMAT_VERSION as LEGACY_FORMAT_VERSION,
)
from .vault_constants import (
    LOW_MEMORY_KDF_MEMORY_KIB as LOW_MEMORY_KDF_MEMORY_KIB,
)
from .vault_constants import (
    MAX_FACTORS as MAX_FACTORS,
)
from .vault_constants import (
    MAX_KDF_MEMORY_KIB as MAX_KDF_MEMORY_KIB,
)
from .vault_constants import (
    MAX_MASTER_PASSWORD_LENGTH as MAX_MASTER_PASSWORD_LENGTH,
)
from .vault_constants import (
    MAX_PASSWORD_WRAPPER_FIELDS_V4 as MAX_PASSWORD_WRAPPER_FIELDS_V4,
)
from .vault_constants import (
    MAX_VAULT_BYTES as MAX_VAULT_BYTES,
)
from .vault_constants import (
    MAX_WRAPPER_FIELD_CHARS as MAX_WRAPPER_FIELD_CHARS,
)
from .vault_constants import (
    MAX_WRAPPERS as MAX_WRAPPERS,
)
from .vault_constants import (
    MIGRATION_OPERATIONS as MIGRATION_OPERATIONS,
)
from .vault_constants import (
    MIN_KDF_MEMORY_KIB as MIN_KDF_MEMORY_KIB,
)
from .vault_constants import (
    RECOVERY_KEY_INFO as RECOVERY_KEY_INFO,
)
from .vault_constants import (
    RECOVERY_WRAPPER_KIND as RECOVERY_WRAPPER_KIND,
)
from .vault_constants import (
    ROLLBACK_ANCHOR_INFO as ROLLBACK_ANCHOR_INFO,
)
from .vault_constants import (
    ROLLBACK_ANCHOR_SCHEME as ROLLBACK_ANCHOR_SCHEME,
)
from .vault_constants import (
    SITE_PAIR_INFO as SITE_PAIR_INFO,
)
from .vault_constants import (
    SUPPORTED_FORMAT_VERSIONS as SUPPORTED_FORMAT_VERSIONS,
)
from .vault_constants import (
    THROTTLE_BASE_SECONDS as THROTTLE_BASE_SECONDS,
)
from .vault_constants import (
    THROTTLE_BINDING_FIELD as THROTTLE_BINDING_FIELD,
)
from .vault_constants import (
    THROTTLE_FAIL_CLOSED_FAILURES as THROTTLE_FAIL_CLOSED_FAILURES,
)
from .vault_constants import (
    THROTTLE_FREE_ATTEMPTS as THROTTLE_FREE_ATTEMPTS,
)
from .vault_constants import (
    THROTTLE_MAX_SECONDS as THROTTLE_MAX_SECONDS,
)
from .vault_constants import (
    UNLOCK_CONTEXT_PREFIX as UNLOCK_CONTEXT_PREFIX,
)
from .vault_constants import (
    VAULT_MIGRATION_JOURNAL_VERSION as VAULT_MIGRATION_JOURNAL_VERSION,
)
from .vault_constants import (
    VERSION_V4 as VERSION_V4,
)
from .vault_constants import (
    WRAPPED_KEY_VERSIONS as WRAPPED_KEY_VERSIONS,
)
from .vault_constants import (
    WRAPPER_AAD_PREFIX as WRAPPER_AAD_PREFIX,
)
from .vault_constants import (
    _monotonic as _monotonic,
)
from .vault_crypto import (
    _aad as _aad,
)
from .vault_crypto import (
    _aesgcm_decrypt as _aesgcm_decrypt,
)
from .vault_crypto import (
    _b64d as _b64d,
)
from .vault_crypto import (
    _b64e as _b64e,
)
from .vault_crypto import (
    _canonical_json as _canonical_json,
)
from .vault_crypto import (
    _canonical_json_buffer as _canonical_json_buffer,
)
from .vault_crypto import (
    _canonical_json_chunks as _canonical_json_chunks,
)
from .vault_crypto import (
    _default_kdf as _default_kdf,
)
from .vault_crypto import (
    _derive_key as _derive_key,
)
from .vault_crypto import (
    _enrol_factor as _enrol_factor,
)
from .vault_crypto import (
    _enrol_yubikey as _enrol_yubikey,
)
from .vault_crypto import (
    _factor_secret as _factor_secret,
)
from .vault_crypto import (
    _has_wrapped_key as _has_wrapped_key,
)
from .vault_crypto import (
    _header_factor_specs as _header_factor_specs,
)
from .vault_crypto import (
    _header_version as _header_version,
)
from .vault_crypto import (  # noqa: F401 (re-exported: callers and tests use vault.<name>)
    _HeldFactors as _HeldFactors,
)
from .vault_crypto import (
    _hkdf as _hkdf,
)
from .vault_crypto import (
    _json_from_buffer as _json_from_buffer,
)
from .vault_crypto import (
    _low_memory_machine as _low_memory_machine,
)
from .vault_crypto import (
    _master_secret as _master_secret,
)
from .vault_crypto import (
    _password_kek as _password_kek,
)
from .vault_crypto import (
    _password_metadata as _password_metadata,
)
from .vault_crypto import (
    _resolve_factor_secrets as _resolve_factor_secrets,
)
from .vault_crypto import (
    _scrub_str as _scrub_str,
)
from .vault_crypto import (
    _set_factor_format as _set_factor_format,
)
from .vault_crypto import (
    _total_physical_memory_bytes as _total_physical_memory_bytes,
)
from .vault_crypto import (
    _unlock_sidecar_kinds as _unlock_sidecar_kinds,
)
from .vault_crypto import (
    _unwrap_key as _unwrap_key,
)
from .vault_crypto import (
    _v3_identity as _v3_identity,
)
from .vault_crypto import (
    _validated_wrapper_field as _validated_wrapper_field,
)
from .vault_crypto import (
    _wrap_key as _wrap_key,
)
from .vault_crypto import (
    _wrapper_aad as _wrapper_aad,
)
from .vault_crypto import (
    _zero as _zero,
)
from .vault_crypto import (
    _zero_all as _zero_all,
)
from .vault_crypto import (
    unlock_context_for_header as unlock_context_for_header,
)
from .vault_entries import (
    _LOGIN_SUBDOMAINS as _LOGIN_SUBDOMAINS,
)
from .vault_entries import (
    MAX_SITE_ICON_BYTES as MAX_SITE_ICON_BYTES,
)
from .vault_entries import (
    PASSWORD_HISTORY_MAX_AGE as PASSWORD_HISTORY_MAX_AGE,
)
from .vault_entries import (
    PASSWORD_HISTORY_READ_LIMIT as PASSWORD_HISTORY_READ_LIMIT,
)
from .vault_entries import (
    PASSWORD_HISTORY_WRITE_LIMIT as PASSWORD_HISTORY_WRITE_LIMIT,
)
from .vault_entries import (
    PNG_SIGNATURE as PNG_SIGNATURE,
)
from .vault_entries import (  # noqa: F401 (re-exported: callers and tests use vault.<name>)
    EntrySummary as EntrySummary,
)
from .vault_entries import (
    _decode_site_icon as _decode_site_icon,
)
from .vault_entries import (
    _EntriesMixin as _EntriesMixin,
)
from .vault_entries import (
    friendly_origin_label as friendly_origin_label,
)
from .vault_entries import (
    push_password_history as push_password_history,
)
from .vault_errors import (
    _EDIT_TOKEN_IGNORED_KEYS as _EDIT_TOKEN_IGNORED_KEYS,
)
from .vault_errors import (
    _FACTOR_REQUIRED_MESSAGES as _FACTOR_REQUIRED_MESSAGES,
)
from .vault_errors import (
    MAX_STORED_LICENSE_BYTES as MAX_STORED_LICENSE_BYTES,
)
from .vault_errors import (  # noqa: F401 (re-exported: callers and tests use vault.<name>)
    DuplicateLoginError as DuplicateLoginError,
)
from .vault_errors import (
    FactorInput as FactorInput,
)
from .vault_errors import (
    FactorMismatch as FactorMismatch,
)
from .vault_errors import (
    FactorRequired as FactorRequired,
)
from .vault_errors import (
    FactorSecrets as FactorSecrets,
)
from .vault_errors import (
    InvalidMasterPassword as InvalidMasterPassword,
)
from .vault_errors import (
    ItemLimitReached as ItemLimitReached,
)
from .vault_errors import (
    ItemLocked as ItemLocked,
)
from .vault_errors import (
    LoginChangedError as LoginChangedError,
)
from .vault_errors import (
    ProFeatureRequired as ProFeatureRequired,
)
from .vault_errors import (
    RecoveryPhraseError as RecoveryPhraseError,
)
from .vault_errors import (
    RollbackRequiresConfirmation as RollbackRequiresConfirmation,
)
from .vault_errors import (
    UnlockThrottled as UnlockThrottled,
)
from .vault_errors import (
    VaultError as VaultError,
)
from .vault_errors import (
    VaultLockedError as VaultLockedError,
)
from .vault_errors import (
    VaultTooNew as VaultTooNew,
)
from .vault_errors import (
    _same_revision as _same_revision,
)
from .vault_errors import (
    _same_totp as _same_totp,
)
from .vault_errors import (
    _under_session_lock as _under_session_lock,
)
from .vault_errors import (
    free_item_slots as free_item_slots,
)
from .vault_errors import (
    require_pro_feature as require_pro_feature,
)
from .vault_factors import (  # noqa: F401 (re-exported: callers and tests use vault.<name>)
    _FactorsMixin as _FactorsMixin,
)
from .vault_migration import (  # noqa: F401 (re-exported: callers and tests use vault.<name>)
    _keep_before_restore_copy as _keep_before_restore_copy,
)
from .vault_migration import (
    _read_vault_migration_journal as _read_vault_migration_journal,
)
from .vault_migration import (
    _recover_vault_migration as _recover_vault_migration,
)
from .vault_migration import (
    _restore_bytes_atomically as _restore_bytes_atomically,
)
from .vault_migration import (
    vault_migration_journal_path as vault_migration_journal_path,
)
from .vault_prefs import (  # noqa: F401 (re-exported: callers and tests use vault.<name>)
    _PrefsMixin as _PrefsMixin,
)
from .vault_recovery import (  # noqa: F401 (re-exported: callers and tests use vault.<name>)
    _recovery_key as _recovery_key,
)
from .vault_recovery import (
    bip39_words as bip39_words,
)
from .vault_recovery import (
    entropy_from_phrase as entropy_from_phrase,
)
from .vault_recovery import (
    normalize_recovery_phrase as normalize_recovery_phrase,
)
from .vault_recovery import (
    phrase_from_entropy as phrase_from_entropy,
)
from .vault_recovery import (
    recovery_phrase_enrolled as recovery_phrase_enrolled,
)
from .vault_restore import (
    recover_vault_restore as _recover_vault_restore,
)
from .vault_restore import (
    vault_restore_journal_path as vault_restore_journal_path,
)
from .vault_rollback import (
    _ROLLBACK_ID_MARK_PURPOSE as _ROLLBACK_ID_MARK_PURPOSE,
)
from .vault_rollback import (
    _ROLLBACK_MARK_ENTROPY as _ROLLBACK_MARK_ENTROPY,
)
from .vault_rollback import (
    _ROLLBACK_MARK_NONCE_INFO as _ROLLBACK_MARK_NONCE_INFO,
)
from .vault_rollback import (
    _ROLLBACK_MARK_PLACE_INFO as _ROLLBACK_MARK_PLACE_INFO,
)
from .vault_rollback import (
    _ROLLBACK_MARK_PURPOSE as _ROLLBACK_MARK_PURPOSE,
)
from .vault_rollback import (
    _ROLLBACK_MARK_RETIRED_MAX as _ROLLBACK_MARK_RETIRED_MAX,
)
from .vault_rollback import (
    _ROLLBACK_MARK_SCHEME as _ROLLBACK_MARK_SCHEME,
)
from .vault_rollback import (  # noqa: F401 (re-exported: callers and tests use vault.<name>)
    MARKS_COPY as MARKS_COPY,
)
from .vault_rollback import (
    MARKS_LIVE as MARKS_LIVE,
)
from .vault_rollback import (
    MARKS_OFF as MARKS_OFF,
)
from .vault_rollback import (
    _anchor_mac as _anchor_mac,
)
from .vault_rollback import (
    _anchor_protection as _anchor_protection,
)
from .vault_rollback import (
    _anchor_protection_matches as _anchor_protection_matches,
)
from .vault_rollback import (
    _check_generation_anchor as _check_generation_anchor,
)
from .vault_rollback import (
    _check_rollback_marks as _check_rollback_marks,
)
from .vault_rollback import (
    _dpapi as _dpapi,
)
from .vault_rollback import (
    _dpapi_protect as _dpapi_protect,
)
from .vault_rollback import (
    _dpapi_unprotect as _dpapi_unprotect,
)
from .vault_rollback import (
    _generation_anchor_path as _generation_anchor_path,
)
from .vault_rollback import (
    _mark_location as _mark_location,
)
from .vault_rollback import (
    _mark_place as _mark_place,
)
from .vault_rollback import (
    _open_mark_place as _open_mark_place,
)
from .vault_rollback import (
    _raise_rollback_marks as _raise_rollback_marks,
)
from .vault_rollback import (
    _read_generation_anchor as _read_generation_anchor,
)
from .vault_rollback import (
    _read_rollback_mark as _read_rollback_mark,
)
from .vault_rollback import (
    _retired_mark as _retired_mark,
)
from .vault_rollback import (
    _retired_records as _retired_records,
)
from .vault_rollback import (
    _rollback_anchor_key as _rollback_anchor_key,
)
from .vault_rollback import (
    _rollback_mark_mac as _rollback_mark_mac,
)
from .vault_rollback import (
    _rollback_mark_names as _rollback_mark_names,
)
from .vault_rollback import (
    _rollback_mark_refusal as _rollback_mark_refusal,
)
from .vault_rollback import (
    _rollback_mark_value as _rollback_mark_value,
)
from .vault_rollback import (
    _RollbackMark as _RollbackMark,
)
from .vault_rollback import (
    _seal_mark_place as _seal_mark_place,
)
from .vault_rollback import (
    _warn_dpapi_unavailable as _warn_dpapi_unavailable,
)
from .vault_rollback import (
    _write_generation_anchor as _write_generation_anchor,
)
from .vault_rollback import (
    forget_rollback_marks as forget_rollback_marks,
)
from .vault_schema import (  # noqa: F401 (re-exported: callers and tests use vault.<name>)
    _empty_payload as _empty_payload,
)
from .vault_schema import (
    _newest_payload_time as _newest_payload_time,
)
from .vault_schema import (
    _normalize_entry_collections as _normalize_entry_collections,
)
from .vault_schema import (
    _stored_origin as _stored_origin,
)
from .vault_schema import (
    _validate_catalog_payload as _validate_catalog_payload,
)
from .vault_schema import (
    _validate_legacy_payload as _validate_legacy_payload,
)
from .vault_schema import (
    _validate_next_release_state as _validate_next_release_state,
)
from .vault_schema import (
    _validate_payload as _validate_payload,
)
from .vault_schema import (
    stored_license_ok as stored_license_ok,
)
from .vault_throttle import (
    _THROTTLE_BINDINGS as _THROTTLE_BINDINGS,
)
from .vault_throttle import (
    _THROTTLE_ID_MARK_PURPOSE as _THROTTLE_ID_MARK_PURPOSE,
)
from .vault_throttle import (
    _THROTTLE_LOCK as _THROTTLE_LOCK,
)
from .vault_throttle import (
    _THROTTLE_MARK_ENTROPY as _THROTTLE_MARK_ENTROPY,
)
from .vault_throttle import (
    _THROTTLE_MARK_PURPOSE as _THROTTLE_MARK_PURPOSE,
)
from .vault_throttle import (
    _THROTTLE_STATE as _THROTTLE_STATE,
)
from .vault_throttle import (  # noqa: F401 (re-exported: callers and tests use vault.<name>)
    UnlockThrottle as UnlockThrottle,
)
from .vault_throttle import (
    _reset_unlock_throttle_state_for_tests as _reset_unlock_throttle_state_for_tests,
)
from .vault_throttle import (
    _throttle_delay as _throttle_delay,
)
from .vault_throttle import (
    _throttle_key_id as _throttle_key_id,
)
from .vault_throttle import (
    _throttle_location as _throttle_location,
)
from .vault_throttle import (
    _unlock_throttle_key_path as _unlock_throttle_key_path,
)
from .vault_throttle import (
    _unlock_throttle_path as _unlock_throttle_path,
)
from .vault_throttle import (
    _valid_throttle_binding as _valid_throttle_binding,
)
from .vault_throttle import (
    header_vault_id as header_vault_id,
)
from .vault_throttle import (
    remaining_backoff_seconds as remaining_backoff_seconds,
)
from .vault_throttle import (
    unlock_throttle as unlock_throttle,
)
from .vault_totp_lock import _TotpLockMixin

if TYPE_CHECKING:
    from .activity import ActivityService
    from .attachments import AttachmentStore, DocumentService
    from .collections import CollectionService
    from .history import HistoryService
    from .item_service import ItemService
    from .relationships import RelationshipService
    from .reminders import ReminderScheduler, ReminderService
    from .smart_views import SmartViewService
    from .templates import TemplateService


def _drop_sync_bases(payload: dict[str, Any]) -> bool:
    """Remove device-local sync caches from *payload*; whether there were any."""
    found = any(key in payload for key in ("sync_bases", "share_sync_bases", "sync_siblings", "share_sync_siblings"))
    payload.pop("sync_bases", None)
    payload.pop("share_sync_bases", None)
    payload.pop("sync_siblings", None)
    payload.pop("share_sync_siblings", None)
    return found


class VaultSession(_EntriesMixin, _FactorsMixin, _PrefsMixin, _TotpLockMixin):
    """Unlocked in-memory view of the encrypted vault.

    Python cannot guarantee that every immutable string copy is scrubbed from
    process memory. lock() clears owned mutable key bytes and drops the payload;
    production hardening should move key handling into a native, locked-memory
    component.
    """

    def __init__(
        self,
        path: Path,
        header: dict[str, Any],
        key: bytearray,
        payload: dict[str, Any],
        *,
        backup_dir: Path | None = None,
        backup_count: int = 0,
        source_bytes: bytes | None = None,
    ):
        self.path = path
        # Serializes lock() with saves, transactions and other writes that use
        # the data key.  Re-entrant: transaction bodies call save() and other
        # session methods on the same thread.  Session code never takes the
        # controller's vault_lock, so the controller -> session order holds.
        self._state_lock = threading.RLock()
        self._header = copy.deepcopy(header)
        self._catalog_version = _catalog_version_of(header)
        # Data key (DK).  For v1/v2 envelopes this is still the Argon2 output;
        # the first save promotes the envelope to v3 and keeps DK as-is.
        self._key: bytearray | None = key
        # Per-unlock HMAC key for login edit tokens; never persisted and
        # scrubbed by lock(), so tokens never survive a lock/unlock cycle.
        self._edit_token_key: bytearray | None = bytearray(secrets.token_bytes(32))
        self._payload: dict[str, Any] | None = payload
        self._last_envelope_upgrade_result: dict[str, Any] | None = None
        self._last_kdf_upgrade_result: dict[str, Any] | None = None
        self._pending_v3_header: dict[str, Any] | None = None
        self.reenroll_required: tuple[str, ...] = ()
        self.recovery_unlocked = False
        # Entropy of the recovery phrase that opened a ``recovery_unlocked``
        # session, kept only until the new master password is set so the same
        # phrase can be re-wrapped under the rotated data key; lock() zeroes it.
        self._recovery_entropy: bytearray | None = None
        # Key file / YubiKey of a v4 vault this session was opened (or last re-authenticated) with,
        # so password checks for sensitive actions can include them; lock() wipes it.
        self._held_factors: _HeldFactors | None = None
        # Public, non-secret unlock-generation identity for controllers that
        # must reject in-flight work after lock/profile replacement.  It is
        # deliberately independent of catalog contents and survives the
        # locked state long enough for a bound controller to fail closed.
        self._workspace_session_generation = uuid.uuid4().hex
        self._committed_payload = copy.deepcopy(payload)
        # Clock anchor for trash expiry: the newest time the vault itself has
        # seen, plus a monotonic reading, so a forward wall-clock jump cannot
        # make every trash record look expired at once.
        self._clock_anchor = (_newest_payload_time(payload), time.monotonic())
        self._last_catalog_migration_result: dict[str, Any] | None = None
        if source_bytes is None and path.exists():
            source_bytes = _read_bounded_bytes(path)
        self._disk_digest = hashlib.sha256(source_bytes).digest() if source_bytes is not None else None
        self._reminder_service: ReminderService | None = None
        self._reminder_scheduler: ReminderScheduler | None = None
        self.backup_warning = False
        # True when the encrypted payload says a rollback anchor must exist but
        # none was found at unlock (deleted, or the vault was copied without
        # it).  A new anchor has been written; callers should tell the user.
        self.rollback_anchor_missing = False
        # Where this session's commits raise the rollback marks kept outside the folder: its own path, None for
        # a copy (``_decrypt_vault`` decides).  A restore marks its destination once published (``mark_restored``).
        self._rollback_marks_target: Path | None = Path(path)
        self._rollback_marks_off = False  # a copy opened without its anchor check: never reads or writes a mark
        self._rollback_marks_deferred = False  # while a journaled promotion may still be rolled back
        self._suppress_rolling_backup = False
        self.trash_retention_days = 30
        # Non-secret result of the last recovery-phrase create / replace / remove.
        self.last_recovery_phrase_change: dict[str, Any] | None = None
        self.trash_auto_purge = True
        self._batch_depth = 0
        self._batch_failed = False  # a nested ``transaction(snapshot=False)`` block failed; see transaction()
        self.backup_dir = backup_dir
        self.backup_count = max(0, min(int(backup_count), 20))
        # Free plan limit on live items; None means unlimited (Pro).  Set by
        # the app from licensing after unlock.  Sync apply never checks it.
        self.item_limit: int | None = None
        # Live items in this profile's other vaults (free plan counts them together; sub-plan 12).
        self.item_limit_offset: int = 0
        # Pro-only features this session may add or change (licensing.Feature
        # values); None means unrestricted.  Set by the app with item_limit.
        self.pro_features: frozenset[str] | None = None
        # Lowest generation the next save may write (raise_generation_floor).
        self._generation_floor = 0

    @property
    def is_unlocked(self) -> bool:
        return self._key is not None and self._payload is not None

    @property
    def workspace_session_generation(self) -> str:
        """Return the opaque identity of this unlock/session generation."""
        return self._workspace_session_generation

    def _require_payload(self) -> dict[str, Any]:
        if self._payload is None or self._key is None:
            raise VaultLockedError(t("vault.err.locked"))
        return self._payload

    @property
    def catalog_version(self) -> int:
        return self._catalog_version

    @property
    def generation(self) -> int:
        """The committed vault generation (``payload["generation"]``); it grows with every save.

        Sync publishes it so peers can tell when this vault went back to an older copy.
        """
        if self._committed_payload is None:
            raise VaultLockedError(t("vault.err.locked"))
        return int(self._committed_payload.get("generation", 0))

    def raise_generation_floor(self, minimum: int) -> None:
        """Make the next save write a generation of at least *minimum* (never lowers it)."""
        if type(minimum) is not int or not 0 <= minimum <= 2**63 - 1:
            raise VaultError("Generation floor is malformed")
        self._generation_floor = max(self._generation_floor, minimum)

    @property
    def last_catalog_migration_result(self) -> dict[str, Any] | None:
        """Return the committed result of the most recent catalog migration."""
        return copy.deepcopy(self._last_catalog_migration_result)

    # Explicit method alias for callers that avoid property access in UI code.
    def catalog_migration_result(self) -> dict[str, Any] | None:
        return self.last_catalog_migration_result

    def _require_typed_catalog(self) -> dict[str, Any]:
        payload = self._require_payload()
        if self._catalog_version != CATALOG_VERSION or payload.get("version") != CATALOG_VERSION:
            raise VaultError(t("vault.err.legacyCatalog"))
        return payload

    @property
    def item_service(self) -> ItemService:
        """Return the typed-item service bound to this session.

        Imports stay lazy to keep the vault's credential parser independent of
        the domain service modules and to avoid a module import cycle.
        """
        from .item_service import ItemService
        return ItemService(self)

    @property
    def read_only_collection_ids(self) -> frozenset[str]:
        """Collections shared with this vault read-only (sub-plan 07): the item service refuses edits there.

        Also those another of this person's devices holds read-only (a share link received through
        personal collections sync), so a second device never edits a read-only shared item.
        """
        from .sync.share_group import linked_read_only_collection_ids, read_only_collection_ids
        return read_only_collection_ids(self) | linked_read_only_collection_ids(self)

    @property
    def history(self) -> HistoryService:
        """Return typed immutable revision history for this unlock generation."""
        self._require_typed_catalog()
        from .history import HistoryService
        return HistoryService(self)

    @property
    def relationship_service(self) -> RelationshipService:
        """Return the canonical encrypted relationship edge service."""
        self._require_typed_catalog()
        from .relationships import RelationshipService
        return RelationshipService(self)

    @property
    def relationships(self) -> RelationshipService:
        return self.relationship_service

    @property
    def smart_view_service(self) -> SmartViewService:
        """Return profile-local metadata-only saved views."""
        self._require_typed_catalog()
        from .smart_views import SmartViewService
        return SmartViewService(self)

    @property
    def smart_views(self) -> SmartViewService:
        return self.smart_view_service

    # Short aliases make the aggregate boundary explicit for callers while
    # retaining the longer names for code that prefers service terminology.
    @property
    def items(self) -> ItemService:
        return self.item_service

    @property
    def collection_service(self) -> CollectionService:
        from .collections import CollectionService
        return CollectionService(self)

    @property
    def collections(self) -> CollectionService:
        return self.collection_service

    @property
    def template_service(self) -> TemplateService:
        from .templates import TemplateService
        return TemplateService(self)

    @property
    def templates(self) -> TemplateService:
        return self.template_service

    @property
    def activity_service(self) -> ActivityService:
        from .activity import ActivityService
        return ActivityService(self)

    @property
    def activity(self) -> ActivityService:
        return self.activity_service

    @property
    def reminder_service(self) -> ReminderService:
        """Return the reminder service only for an unlocked v2 catalog."""
        self._require_typed_catalog()
        if self._reminder_service is None:
            from .reminders import ReminderService
            self._reminder_service = ReminderService(self)
        return self._reminder_service

    @property
    def reminders(self) -> ReminderService:
        return self.reminder_service

    @property
    def reminder_scheduler(self) -> ReminderScheduler:
        """Return the in-memory scheduler bound to this unlocked session."""
        self._require_typed_catalog()
        if self._reminder_scheduler is None:
            from .reminders import ReminderScheduler
            self._reminder_scheduler = ReminderScheduler(self.reminder_service)
        return self._reminder_scheduler

    @property
    def attachment_store(self) -> AttachmentStore:
        from .attachments import AttachmentStore
        return AttachmentStore(self)

    @property
    def attachments(self) -> AttachmentStore:
        return self.attachment_store

    @property
    def document_service(self) -> DocumentService:
        from .attachments import DocumentService
        return DocumentService(self)

    @property
    def documents(self) -> DocumentService:
        return self.document_service

    def _verified_pre_migration_backup(self) -> Path:
        """Create and authenticate an encrypted v1 snapshot before promotion."""
        if self._key is None or not self.path.exists():
            raise VaultLockedError(t("vault.err.keyUnavailable"))
        source_bytes = _read_bounded_bytes(self.path)
        if self._disk_digest is not None and hashlib.sha256(source_bytes).digest() != self._disk_digest:
            raise VaultError(t("vault.err.changedOnDiskMigrate"))
        directory = self.backup_dir or (self.path.parent / "Backups")
        directory.mkdir(parents=True, exist_ok=True)
        destination = directory / f"migration-v{_header_version(self._header)}-{time.time_ns()}.json"
        # Keep the exact encrypted bytes so restart recovery can restore the
        # pre-migration envelope, including its authenticated header encoding.
        fd, name = tempfile.mkstemp(prefix=".lgk-migration-", suffix=".tmp", dir=directory)
        temporary = Path(name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(source_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            replace_with_retry(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)
        try:
            backup_header, backup_bytes = _read_vault_header(destination)
            probe = _decrypt_vault(
                destination,
                backup_header,
                backup_bytes,
                bytearray(self._key),
                backup_dir=None,
                backup_count=0,
                check_anchor=False,
            )
            probe.lock()
        except BaseException:
            destination.unlink(missing_ok=True)
            raise VaultError("Could not verify the encrypted pre-migration backup") from None
        return destination

    @property
    def last_envelope_upgrade_result(self) -> dict[str, Any] | None:
        """Result of the v2-to-v3 envelope promotion performed by this unlock, if any."""
        return copy.deepcopy(self._last_envelope_upgrade_result)

    def _promoted_header(self, *, catalog_version: int, password: SecretText | None = None) -> dict[str, Any]:
        """Return a v3 header carrying the current data key.

        A v3 header (or one prepared at unlock time) is copied.  Otherwise the
        master password is required to create the password wrapper, because
        the KEK must get a fresh salt so an upgraded vault never wraps its data
        key with itself.
        """
        if self._key is None:
            raise VaultLockedError(t("vault.err.keyUnavailable"))
        catalog = CATALOG_FORMAT if catalog_version == CATALOG_VERSION else LEGACY_CATALOG_IDENTIFIER
        source = self._header if _has_wrapped_key(self._header) else self._pending_v3_header
        if source is not None:
            promoted: dict[str, Any] = copy.deepcopy(source)
            promoted["catalog_version"] = int(catalog_version)
            promoted["catalog"] = catalog
            return promoted
        if password is None:
            raise VaultError(t("vault.err.upgradeNeedsPassword"))
        current_kdf = self._header.get("kdf", {})
        base = {name: current_kdf[name] for name in ("time_cost", "memory_cost_kib", "parallelism", "hash_len")
                if name in current_kdf}
        header: dict[str, Any] = {
            "version": FORMAT_VERSION,
            "format": FORMAT_V3_IDENTIFIER,
            "catalog": catalog,
            "catalog_version": int(catalog_version),
            "vault_id": uuid.uuid4().hex,
            "generation": int((self._payload or {}).get("generation", 0)),
            "key_generation": 1,
            "kdf": {},
            "wrappers": {},
            "cipher": {"name": "aes-256-gcm", "nonce": "", "ciphertext": ""},
        }
        header["wrappers"]["password"] = self._password_wrapper(
            header, password, {**DEFAULT_KDF, **base, "salt": _b64e(os.urandom(16))})
        return header

    def _prepare_promotion(self, password: SecretText) -> None:
        """Remember a v3 header for a v1/v2 session so its first save publishes v3."""
        if _has_wrapped_key(self._header) or self._pending_v3_header is not None:
            return
        self._pending_v3_header = self._promoted_header(catalog_version=self._catalog_version, password=password)

    @_under_session_lock
    def _journaled_promotion(self, operation: str, header: dict[str, Any], payload: dict[str, Any],
                             catalog_version: int, *, before_save: Any = None) -> Path:
        """Publish a new header/payload under a crash-safe journal; returns the backup path."""
        _recover_vault_migration(self.path)
        old_header = copy.deepcopy(self._header)
        old_payload = copy.deepcopy(self._require_payload())
        old_committed = copy.deepcopy(self._committed_payload)
        old_catalog_version = self._catalog_version
        source_bytes = _read_bounded_bytes(self.path)
        anchor_path = _generation_anchor_path(self.path)
        source_anchor = _b64e(anchor_path.read_bytes()) if anchor_path.exists() else None
        pre_migration_backup = self._verified_pre_migration_backup()
        journal_path = vault_migration_journal_path(self.path)
        journal = {
            "version": VAULT_MIGRATION_JOURNAL_VERSION,
            "operation": operation,
            "status": "prepared",
            "vault_path": str(self.path.resolve()),
            "backup_path": str(pre_migration_backup.resolve()),
            "source_sha256": hashlib.sha256(source_bytes).hexdigest(),
            "backup_sha256": hashlib.sha256(_read_bounded_bytes(pre_migration_backup)).hexdigest(),
            "source_generation": int(old_payload.get("generation", 0)),
            "source_anchor": source_anchor,
        }
        atomic_write_json(journal_path, journal)
        self._catalog_version = int(catalog_version)
        self._header = header
        self._payload = payload
        # The rollback marks are raised once the journal is gone: a recovery from it puts the older vault back.
        deferred, self._rollback_marks_deferred = self._rollback_marks_deferred, True
        try:
            atomic_write_json(journal_path, {**journal, "status": "publishing"})
            if before_save is not None:
                before_save()
            self.save()
            journal_path.unlink(missing_ok=True)
            self._rollback_marks_deferred = deferred
            if not deferred:
                # A format 1/2 vault that just got its id: a copy from before the upgrade is an older copy too.
                self._raise_own_rollback_marks(retired_vault_id=str(old_header.get("vault_id", "")))
        except BaseException:
            self._rollback_marks_deferred = deferred
            if journal_path.exists():
                _recover_vault_migration(self.path, in_process=True)
            self._catalog_version = old_catalog_version
            self._header = old_header
            self._payload = old_payload
            self._committed_payload = old_committed
            self._disk_digest = (hashlib.sha256(_read_bounded_bytes(self.path)).digest()
                                 if self.path.exists() else None)
            raise
        return pre_migration_backup

    def migrate_to_v2(self) -> bool:
        """Promote a v1 credential vault to catalog v2 without losing records.

        The old encrypted file remains untouched until a verified encrypted
        snapshot exists and the normal exclusive, authenticated save succeeds.
        The published envelope is format v3.  Calling this on a v2 catalog is
        an idempotent no-op.
        """
        self._last_catalog_migration_result = None
        _recover_vault_migration(self.path)
        payload = self._require_payload()
        if self._catalog_version == CATALOG_VERSION and payload.get("version") == CATALOG_VERSION:
            return False
        if self._catalog_version != LEGACY_FORMAT_VERSION or payload.get("version") != LEGACY_FORMAT_VERSION:
            raise VaultError("Unsupported vault version for migration")

        migrated = copy.deepcopy(payload)
        migrated.update(
            {
                "version": CATALOG_VERSION,
                "catalog": CATALOG_FORMAT,
                "items": [],
                "collections": [],
                "templates": [],
                "events": [],
            }
        )
        header = self._promoted_header(catalog_version=CATALOG_VERSION)
        pre_migration_backup = self._journaled_promotion("catalog-v1-to-v2", header, migrated, CATALOG_VERSION)
        self._last_catalog_migration_result = {
            "success": True,
            "outcome": "migrated",
            "backup_path": str(pre_migration_backup.resolve()),
        }
        return True

    def _upgrade_envelope_on_unlock(self) -> None:
        """Promote a v2 envelope to v3 right after a master-password unlock.

        The data key is inherited, so the Windows Hello / camera sidecars only
        need their vault context rewritten.  Sidecars that cannot be converted
        are revoked inside the authenticated payload and reported through
        ``reenroll_required``.  A failed publication is recovered from the
        journal and reported; the session stays usable as a v2 session.
        """
        payload = self._require_payload()
        if _header_version(self._header) != CATALOG_ENVELOPE_VERSION:
            return
        from_version = _header_version(self._header)
        old_context = unlock_context_for_header(self._header)
        header = self._promoted_header(catalog_version=self._catalog_version)
        new_context = unlock_context_for_header(header)
        converted: list[str] = []
        reenroll: list[str] = []
        prefs = payload.get("preferences", {})
        prefs = prefs if isinstance(prefs, dict) else {}
        upgraded_payload = copy.deepcopy(payload)
        upgraded_prefs = upgraded_payload.setdefault("preferences", {})
        for name, binding_key, convert in _unlock_sidecar_kinds():
            if not prefs.get(binding_key):
                continue
            if convert(self.path, old_context, new_context):
                converted.append(name)
            else:
                reenroll.append(name)
                if isinstance(upgraded_prefs, dict):
                    upgraded_prefs.pop(binding_key, None)
        try:
            backup = self._journaled_promotion("envelope-v2-to-v3", header, upgraded_payload, self._catalog_version)
        except VaultError as exc:
            self.reenroll_required = ()
            self._last_envelope_upgrade_result = {
                "outcome": "failed", "from_version": from_version, "to_version": FORMAT_VERSION,
                "error": str(exc),
            }
            _LOG.warning("Vault envelope upgrade deferred: %s", exc)
            return
        self.reenroll_required = tuple(sorted(reenroll))
        self._last_envelope_upgrade_result = {
            "outcome": "upgraded", "from_version": from_version, "to_version": FORMAT_VERSION,
            "backup_path": str(backup.resolve()), "data_key": "inherited",
            "converted": sorted(converted), "reenroll_required": sorted(reenroll),
        }

    @property
    def last_kdf_upgrade_result(self) -> dict[str, Any] | None:
        """Result of the Argon2id parameter upgrade attempted by this unlock, if any."""
        return copy.deepcopy(self._last_kdf_upgrade_result)

    def _bound_unlock_sidecars(self) -> list[tuple[str, Any]]:
        """``(name, upgrade_envelope_context)`` for each Hello/camera/security-key grant recorded in the payload."""
        prefs = self._require_payload().get("preferences", {})
        if not isinstance(prefs, dict):
            return []
        return [(name, convert) for name, binding_key, convert in _unlock_sidecar_kinds() if prefs.get(binding_key)]

    def _upgrade_kdf_on_unlock(self, password: SecretText, factor_secrets: list[bytearray] | None = None) -> None:
        """Re-wrap the data key under the current Argon2id default after a master-password unlock.

        Only the password wrapper changes: same data key, fresh salt, stronger
        memory cost (time cost is never lowered).  The recovery wrapper and the
        catalog stay valid because neither authenticates the KDF.  The new
        wrapper is checked with a fresh derivation before anything is written,
        then published through the crash-safe migration journal.  Hello/camera
        sidecars are moved to the new unlock context after the publish; the old
        context is kept in the payload (``KDF_UPGRADE_CONTEXT_PREF``) so a crash
        in between is repaired by the next password unlock.  Any failure leaves
        the vault as it was and the session usable; the next password unlock
        tries again.  Machines with < 4 GiB RAM are skipped.
        """
        self._last_kdf_upgrade_result = None
        header = self._header
        if self._key is None or not _has_wrapped_key(header):
            return
        target: dict[str, Any] = dict(DEFAULT_KDF)
        current = header.get("kdf")
        try:
            current_memory = int(current["memory_cost_kib"])  # type: ignore[index]
            current_time = int(current["time_cost"])  # type: ignore[index]
        except (KeyError, TypeError, ValueError, OverflowError):
            return
        target_memory = int(target["memory_cost_kib"])
        if current_memory >= target_memory:
            return
        result: dict[str, Any] = {"from_memory_cost_kib": current_memory, "to_memory_cost_kib": target_memory}
        if _low_memory_machine():
            self._last_kdf_upgrade_result = {**result, "outcome": "skipped", "reason": "low-memory"}
            return
        new_kdf = {**target, "time_cost": max(current_time, int(target["time_cost"])),
                   "salt": _b64e(os.urandom(16))}
        old_context = unlock_context_for_header(header)
        try:
            upgraded = copy.deepcopy(header)
            specs = _header_factor_specs(header)
            factor_secrets = factor_secrets or []
            upgraded["wrappers"]["password"] = self._password_wrapper(upgraded, password, new_kdf, specs,
                                                                      factor_secrets)
            if not self._password_wrapper_matches(password, upgraded, factor_secrets):
                raise VaultError("The re-wrapped password key did not verify")
            new_context = unlock_context_for_header(upgraded)
            sidecars = self._bound_unlock_sidecars()
            payload = copy.deepcopy(self._require_payload())
            prefs = payload.get("preferences")
            if sidecars and isinstance(prefs, dict):
                # Keep the context this upgrade produced too: the repair below applies only
                # while the header still carries it, never against a later context.
                prefs[KDF_UPGRADE_CONTEXT_PREF] = {"previous": old_context, "target": new_context}
            snapshot = self._journaled_promotion("kdf-upgrade", upgraded, payload, self._catalog_version)
        except Exception as exc:  # noqa: BLE001 - an upgrade failure must never block the unlock
            self._last_kdf_upgrade_result = {**result, "outcome": "failed", "error": str(exc)}
            _LOG.warning("Vault KDF upgrade deferred: %s", exc)
            return
        converted: list[str] = []
        pending: list[str] = []
        for name, convert in sidecars:
            (converted if convert(self.path, old_context, new_context) else pending).append(name)
        # The pre-upgrade snapshot holds the same data key behind the weaker wrapper:
        # drop it once the published file is confirmed (rolling backups age out as usual).
        snapshot_removed = False
        if self._published_header_matches(upgraded):
            try:
                snapshot.unlink()
                snapshot_removed = True
            except OSError:
                _LOG.warning("Could not remove the pre-upgrade vault snapshot %s.", snapshot.name)
        self._last_kdf_upgrade_result = {
            **result, "outcome": "upgraded", "data_key": "inherited", "converted": sorted(converted),
            "sidecars_pending": sorted(pending), "snapshot_removed": snapshot_removed,
        }

    def _published_header_matches(self, header: dict[str, Any]) -> bool:
        """The vault on disk carries ``header``'s password wrapper and decrypts with the data key."""
        try:
            disk_header, _source = _read_vault_header(self.path)
            if (disk_header.get("kdf") != header.get("kdf")
                    or disk_header.get("wrappers", {}).get("password") != header["wrappers"]["password"]):
                return False
            cipher = disk_header["cipher"]
            nonce = _b64d(str(cipher["nonce"]))
            if len(nonce) != 12 or self._key is None:
                return False
            plaintext = _aesgcm_decrypt(self._key, nonce, _b64d(str(cipher["ciphertext"])), _aad(disk_header))
            _zero(plaintext)
            return True
        except (InvalidTag, OSError, ValueError, TypeError, KeyError, VaultError):
            return False

    def _repair_unlock_sidecars_after_kdf_upgrade(self) -> list[str]:
        """Finish moving Hello/camera sidecars when a KDF upgrade was interrupted after its publish."""
        if not _has_wrapped_key(self._header):
            return []
        prefs = self._require_payload().get("preferences", {})
        stored = prefs.get(KDF_UPGRADE_CONTEXT_PREF) if isinstance(prefs, dict) else None
        target = None
        if isinstance(stored, dict):
            previous, target = stored.get("previous"), stored.get("target")
            if not isinstance(target, str) or len(target) != 64:
                return []
        else:
            previous = stored  # the single-string form written by earlier builds
        if not isinstance(previous, str) or len(previous) != 64:
            return []
        current = unlock_context_for_header(self._header)
        if secrets.compare_digest(previous, current):
            return []
        if target is not None and not secrets.compare_digest(target, current):
            return []  # the header moved on since that upgrade: the stored context is stale
        return [name for name, convert in self._bound_unlock_sidecars() if convert(self.path, previous, current)]

    # Compatibility spelling for migration callers from the implementation
    # plan and for profile lifecycle code that treats it as a command.
    migrate = migrate_to_v2

    # -- data-key rotation ----------------------------------------------------
    def rotate_data_key(self, current_password: str | SecretText, *,
                        recovery_phrase: str | None = None) -> dict[str, Any]:
        """Replace the data key, re-encrypt the catalog and re-wrap every wrapper that can be.

        Wrappers whose secret is unavailable (recovery phrase not supplied,
        Windows Hello / camera keys held by the OS) are invalidated and
        reported.  Rolling backups written under the previous key are purged.
        Attachment sidecars keep their per-file keys, which live inside the
        re-encrypted catalog, so they stay readable without being rewritten.
        """
        secret, owned = _master_secret(current_password, t("vault.err.wrongPassword"))
        factor_secrets: list[bytearray] = []
        try:
            factor_secrets = self._verify_password(secret, None)
            result: dict[str, Any] = self._rotate_data_key(secret, secret, recovery_phrase=recovery_phrase,
                                                           factor_secrets=factor_secrets)
            return result
        finally:
            _zero_all(factor_secrets)
            if owned:
                secret.wipe()

    @_under_session_lock
    def _rotate_data_key(self, current_password: SecretText | None, new_password: SecretText, *, recovery_phrase: str | None,
                         remove_unlock_envelopes: bool = True,
                         recovery_entropy: bytes | bytearray | None = None,
                         new_recovery_entropy: bytes | bytearray | None = None,
                         factor_secrets: list[bytearray] | None = None, factors: FactorSecrets | None = None,
                         drop_factors: bool = False) -> dict[str, Any]:
        """Rotate the data key and wrap it under ``new_password``; the caller verified the password.

        ``current_password`` is ``None`` only for a recovery-phrase session,
        whose header is already format 3 (no promotion needs the password).
        The recovery phrase is identified by ``recovery_phrase`` or, from a
        recovery unlock, by its ``recovery_entropy``.  ``new_recovery_entropy``
        instead wraps the new key under a newly created phrase, replacing any
        existing one.

        ``retained_old_copies`` counts local pre-restore / pre-migration
        copies that are kept (they are the user's safety copies) but still
        open with the retired key's password or phrase; they cannot open the
        re-encrypted vault.

        The Hello / camera bindings inside the payload are always revoked.  With
        ``remove_unlock_envelopes=False`` the stale sidecar files are left for
        the caller's ``cleanup_after_password_change``, which also deletes the
        OS-held key; they only wrap the retired data key.

        A v4 vault's factors are kept (``factor_secrets``: the verified secrets of the current
        list) with a new YubiKey challenge, which ``factors`` or the held responder answers before
        anything changes; ``drop_factors`` writes the new wrapper without them (``factors_removed``).
        """
        payload = self._require_payload()
        old_key = self._key
        if old_key is None:
            raise VaultLockedError(t("vault.err.keyUnavailable"))
        current_specs = _header_factor_specs(self._header)
        new_specs: list[FactorSpec] = []
        new_factor_secrets: list[bytearray] = []
        if current_specs and not drop_factors:
            if factor_secrets is None:
                raise FactorRequired([spec.kind for spec in current_specs])
            new_specs, new_factor_secrets = self._renewed_factors(factor_secrets, factors)
        try:
            return self._rotate_data_key_with(
                payload, old_key, current_password, new_password, recovery_phrase=recovery_phrase,
                remove_unlock_envelopes=remove_unlock_envelopes, recovery_entropy=recovery_entropy,
                new_recovery_entropy=new_recovery_entropy, new_specs=new_specs,
                new_factor_secrets=new_factor_secrets,
                factors_removed=[spec.kind for spec in current_specs] if drop_factors else [])
        finally:
            _zero_all(new_factor_secrets)

    def _rotate_data_key_with(self, payload: dict[str, Any], old_key: bytearray, current_password: SecretText | None,
                              new_password: SecretText, *, recovery_phrase: str | None, remove_unlock_envelopes: bool,
                              recovery_entropy: bytes | bytearray | None,
                              new_recovery_entropy: bytes | bytearray | None, new_specs: list[FactorSpec],
                              new_factor_secrets: list[bytearray], factors_removed: list[str]) -> dict[str, Any]:
        """``_rotate_data_key`` once the new factor list and its secrets are known."""
        if recovery_phrase is not None:
            recovery_entropy = entropy_from_phrase(recovery_phrase)
        if new_recovery_entropy is not None:
            if len(new_recovery_entropy) != 32:
                raise VaultError("Invalid recovery phrase entropy")
            recovery_entropy = None
        if recovery_entropy is not None:
            # Raises if it is not this vault's phrase.
            _zero(self._unwrap_recovery(cast(bytes, recovery_entropy)))
        header = self._promoted_header(catalog_version=self._catalog_version, password=current_password)
        header["key_generation"] = int(header.get("key_generation", 1)) + 1
        header["wrappers"] = {}
        new_key = bytearray(os.urandom(32))
        self._key = new_key
        result: dict[str, Any] = {"key_generation": header["key_generation"], "recovery_phrase_invalidated": False,
                                  "reenroll_required": [], "purged_backups": 0, "retained_old_copies": 0}
        if factors_removed:
            result["factors_removed"] = factors_removed
        try:
            header["wrappers"]["password"] = self._password_wrapper(
                header, new_password, {**_default_kdf(), "salt": _b64e(os.urandom(16))}, new_specs,
                new_factor_secrets)
            if new_specs:  # self._key is already the new data key here
                self._require_new_wrapper_opens(new_password, header, new_factor_secrets)
            had_recovery = isinstance(self._header.get("wrappers", {}).get("recovery"), dict)
            wrap_entropy = new_recovery_entropy if new_recovery_entropy is not None else (
                recovery_entropy if had_recovery else None)
            if wrap_entropy is not None:
                salt = os.urandom(16)
                metadata = {"kind": RECOVERY_WRAPPER_KIND, "salt": _b64e(salt)}
                recovery_key = _recovery_key(cast(bytes, wrap_entropy), salt)
                try:
                    nonce, ciphertext = _wrap_key(recovery_key, new_key, _wrapper_aad(header, "recovery", metadata))
                finally:
                    _zero(recovery_key)
                header["wrappers"]["recovery"] = {**metadata, "nonce": _b64e(nonce), "ciphertext": _b64e(ciphertext)}
            if had_recovery and recovery_entropy is None:
                # Not re-wrapped (removed, or replaced by a new phrase).
                result["recovery_phrase_invalidated"] = True
            prefs = payload.get("preferences", {})
            snapshot = copy.deepcopy(prefs) if isinstance(prefs, dict) else None

            def drop_bindings() -> None:
                if isinstance(prefs, dict):
                    for name, binding in (("hello", "hello_binding"), ("face", "face_binding"),
                                          ("fido", "fido_binding")):
                        if prefs.pop(binding, None):
                            result["reenroll_required"].append(name)
                    # Emergency access (sub-plan 08): shards split the old phrase, which no longer opens the vault.
                    # Only the device that made the plan (home) holds its phrase; a plan received by sync from
                    # another of the owner's devices (home False) is not about this vault's phrase.
                    plan = prefs.get(self._HEIR_PLAN)
                    if result["recovery_phrase_invalidated"] and isinstance(plan, dict) \
                            and plan.get("home", True) is not False:
                        plan["stale"] = True
                        result["heir_plan_stale"] = True

            # The rollback anchor is keyed from the data key: before the commit
            # it is re-minted so it authenticates under BOTH keys (a crash
            # leaves an anchor that opens whichever vault is on disk); the
            # commit then rewrites it under the new key alone.  It is restored
            # under the old key if the commit fails.  The rolling backup the
            # commit would take is skipped: it would be wrapped under the old
            # password and open the old data key.
            generation = int(payload.get("generation", 0))
            vault_id = str(header.get("vault_id", ""))
            old_vault_id = str(self._header.get("vault_id", ""))
            new_anchor_key, old_anchor_key = _rollback_anchor_key(new_key), _rollback_anchor_key(old_key)
            try:
                if _generation_anchor_path(self.path).exists():
                    try:
                        _write_generation_anchor(self.path, generation, new_anchor_key, vault_id,
                                                 previous_key=old_anchor_key, previous_vault_id=old_vault_id)
                    except OSError as exc:
                        raise VaultError("Could not update vault rollback-protection metadata") from exc
                # The marks outside the folder follow the anchor: both keys until the commit (which raises them
                # under the new key alone), the old key again if it fails.  A mark that ends up under the other
                # key never refuses an unlock; it is replaced.
                marks_target = self._rollback_marks_target
                if marks_target is not None and vault_id == old_vault_id:
                    _raise_rollback_marks(marks_target, generation, new_anchor_key, vault_id,
                                          exact=True, previous_key=old_anchor_key)
                self._suppress_rolling_backup = True
                try:
                    self._commit_header_change(header, before_save=drop_bindings)
                except BaseException:
                    if snapshot is not None and isinstance(prefs, dict):
                        prefs.clear()
                        prefs.update(snapshot)
                    try:
                        _write_generation_anchor(self.path, generation, old_anchor_key, old_vault_id)
                    except OSError:
                        # Best-effort file/OS step: failure is harmless here, so it is ignored.
                        pass
                    if marks_target is not None and vault_id == old_vault_id:
                        _raise_rollback_marks(marks_target, generation, old_anchor_key, old_vault_id, exact=True)
                    raise
                if marks_target is not None:
                    # Committed: the old key is retired, so a copy still under it (taken before this change, or
                    # before up to ``_ROLLBACK_MARK_RETIRED_MAX`` changes) is refused like any older copy.  A
                    # restore's staged copy has no marks target: its destination is marked once published.  A
                    # format 1/2 vault whose upgrade did not run gets its id here: the retired record carries the
                    # old id ("" ), as the v3 upgrade's does, so its copy from before (no id) is refused too.
                    committed = int((self._committed_payload or {}).get("generation", 0))
                    _raise_rollback_marks(marks_target, committed, new_anchor_key, vault_id, exact=True,
                                          retired_key=old_anchor_key,
                                          retired_vault_id=None if vault_id == old_vault_id else old_vault_id)
            finally:
                self._suppress_rolling_backup = False
                _zero(new_anchor_key)
                _zero(old_anchor_key)
        except BaseException:
            self._key = old_key
            _zero(new_key)
            raise
        _zero(old_key)
        for name in result["reenroll_required"] if remove_unlock_envelopes else ():
            try:
                if name == "hello":
                    from .hello_unlock import envelope_path as hello_envelope
                    hello_envelope(self.path).unlink(missing_ok=True)
                elif name == "fido":
                    from .fido_unlock import envelope_path as fido_envelope
                    fido_envelope(self.path).unlink(missing_ok=True)
                else:
                    from .face_unlock import envelope_path as face_envelope
                    face_envelope(self.path).unlink(missing_ok=True)
            except OSError:
                self.backup_warning = True
        result["purged_backups"] = self.purge_rolling_backups_older_than(int(payload.get("generation", 0)))
        result["retained_old_copies"] = len(self.old_key_copies())
        # Keep one rolling backup available, written under the new key.
        self._rolling_backup()
        return result

    def old_key_copies(self) -> list[Path]:
        """Local pre-restore / pre-migration copies not encrypted under the current data key.

        They are deliberately kept (restore safety copies), but each still
        opens with the password or recovery phrase that was valid when it
        was written.  The UI reports them after a key rotation.
        """
        found: list[Path] = []
        generation = self._header.get("key_generation")
        directories = {directory for directory in (self.backup_dir, self.path.parent / "Backups") if directory}
        for directory in directories:
            try:
                candidates = [*directory.glob("before-restore-*"), *directory.glob("migration-v*-*.json")]
            except OSError:
                continue
            for candidate in candidates:
                try:
                    if candidate.is_symlink() or not candidate.is_file():
                        continue
                    if candidate.suffix == ".json":
                        header = json.loads(_read_bounded_bytes(candidate))
                        if (isinstance(header, dict) and _has_wrapped_key(header)
                                and header.get("vault_id") == self._header.get("vault_id")
                                and header.get("key_generation") == generation):
                            continue
                except (OSError, ValueError, RecursionError, VaultError):
                    # Expected failure for this optional step: fall back to the default behaviour.
                    pass
                found.append(candidate)
        return sorted(found)

    def purge_rolling_backups_older_than(self, generation: int) -> int:
        """Delete rolling backups whose header generation is below ``generation``.

        Legacy (v1/v2) rolling backups carry no public generation and were
        written under a different key hierarchy, so they are always purged.
        """
        if self.backup_dir is None or not self.backup_dir.exists():
            return 0
        removed = 0
        for backup in self.backup_dir.glob("vault-*.json"):
            try:
                if backup.is_symlink() or not backup.is_file():
                    continue
                keep = False
                try:
                    header = json.loads(_read_bounded_bytes(backup))
                except VaultError:
                    header = None
                if isinstance(header, dict):
                    if _has_wrapped_key(header) \
                            and type(header.get("generation")) is int \
                            and header["generation"] >= int(generation) \
                            and header.get("key_generation") == self._header.get("key_generation"):
                        keep = True
                if not keep:
                    backup.unlink()
                    removed += 1
            except (OSError, ValueError, RecursionError, VaultError):
                continue
        return removed

    @_under_session_lock
    def write_rollback_anchor(self, path: Path | None = None) -> None:
        """Write an authenticated rollback anchor for this session's committed generation.

        A restore (``backup._restore_verified``) calls this for the file it just published: the rollback marks
        outside the folder are set to exactly this generation first (a confirmed restore lowers them), so a crash
        between the two leaves marks that are not above the anchor.
        """
        payload = self._require_payload()
        target = Path(path or self.path)
        generation = int(payload.get("generation", 0))
        vault_id = str(self._header.get("vault_id", ""))
        anchor_key = _rollback_anchor_key(self._key or b"")
        try:
            if not self._rollback_marks_off:
                _raise_rollback_marks(target, generation, anchor_key, vault_id, exact=True, strict=True)
            _write_generation_anchor(target, generation, anchor_key, vault_id)
        finally:
            _zero(anchor_key)

    @_under_session_lock
    def mark_restored(self, path: Path) -> None:
        """A restore just put this session's committed vault (and its anchor) in place at ``path``: set both
        rollback marks there to exactly its generation (a confirmed restore may lower them).  Only once the
        restored file is there, never for a staged copy that may still be dropped.  Best effort."""
        payload = self._committed_payload if isinstance(self._committed_payload, dict) else self._require_payload()
        if self._rollback_marks_off or self._key is None or len(self._key) != 32:
            return
        anchor_key = _rollback_anchor_key(self._key)
        try:
            _raise_rollback_marks(Path(path), int(payload.get("generation", 0)), anchor_key,
                                  str(self._header.get("vault_id", "")), exact=True, strict=True)
        finally:
            _zero(anchor_key)

    def _raise_own_rollback_marks(self, *, retired_vault_id: str | None = None) -> None:
        """Best effort: this session's committed generation to its marks (``_rollback_marks_target``).

        ``retired_vault_id``: the vault just got its id (the v3 upgrade, which keeps the data key), so a copy
        from before, which has no id, is recorded as retired (``_retired_mark``) and refused like an older one.
        """
        target = self._rollback_marks_target
        if target is None or self._rollback_marks_deferred or self._key is None or len(self._key) != 32:
            return
        committed = self._committed_payload if isinstance(self._committed_payload, dict) else {}
        anchor_key = _rollback_anchor_key(self._key)
        try:
            vault_id = str(self._header.get("vault_id", ""))
            _raise_rollback_marks(target, int(committed.get("generation", 0)), anchor_key, vault_id)
            if retired_vault_id is not None and retired_vault_id != vault_id:
                _raise_rollback_marks(target, int(committed.get("generation", 0)), anchor_key, vault_id,
                                      exact=True, retired_key=anchor_key, retired_vault_id=retired_vault_id)
        finally:
            _zero(anchor_key)

    @_under_session_lock
    def rollback_anchor_generation(self, path: Path | None = None) -> int | None:
        """Return the anchor generation stored next to ``path`` if it authenticates under this data key.

        ``None`` means there is no anchor; a VaultError means the anchor exists
        but was minted for a different data key or has been tampered with.

        Asked about another path (``backup._check_restore_rollback``), this session is a restore copy headed
        there.  Nothing is marked for that path until the copy is in place (``mark_restored``): a restore that
        stops before (cancelled, failed) leaves the vault there and its marks as they were.
        """
        self._require_payload()
        target = Path(path or self.path)
        if not _generation_anchor_path(target).exists():
            return None
        anchor_key = _rollback_anchor_key(self._key or b"")
        try:
            generation, _upgrade = _read_generation_anchor(target, anchor_key, "")
        finally:
            _zero(anchor_key)
        return generation

    @_under_session_lock
    def resealed(self, vault_json: dict[str, Any], change: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
        """``vault_json`` (this vault's encrypted file, e.g. as read from disk for a backup) with ``change``
        applied to its catalog, encrypted again under this session's data key with a fresh nonce.

        The header is otherwise unchanged (the same generation, so the rollback anchor beside the file still
        matches it) and the live vault is not touched.  A file that does not open with this key raises
        ``VaultError``; the plaintext lives only in buffers that are zeroed.
        """
        self._require_payload()
        if self._key is None or len(self._key) != 32:
            raise VaultLockedError(t("vault.err.keyUnavailable"))
        header = copy.deepcopy(vault_json)
        try:
            cipher = header["cipher"]
            nonce = _b64d(str(cipher["nonce"]))
            ciphertext = _b64d(str(cipher["ciphertext"]))
            if len(nonce) != 12:
                raise VaultError("Vault nonce has an invalid length")
            version = _catalog_version_of(header)
            plaintext = _aesgcm_decrypt(self._key, nonce, ciphertext, _aad(header))
            try:
                parsed = _json_from_buffer(plaintext)
            finally:
                _zero(plaintext)
                del plaintext
        except VaultError:
            raise
        except (InvalidTag, UnicodeDecodeError, ValueError, KeyError, TypeError) as exc:
            raise VaultError("This vault file does not open with the unlocked vault's key") from exc
        change(parsed)
        try:
            payload = _validate_payload(parsed, version)
        except ItemSchemaError as exc:
            raise VaultError(str(exc)) from exc
        if _has_wrapped_key(header) and int(payload.get("generation", 0)) != int(header["generation"]):
            raise VaultError("Vault header generation does not match its encrypted catalog")
        new_nonce = os.urandom(12)
        header["cipher"]["nonce"] = _b64e(new_nonce)
        buffer = _canonical_json_buffer(payload)
        try:
            sealed = AESGCM(self._key).encrypt(new_nonce, buffer, _aad(header))
        finally:
            _zero(buffer)
            del buffer
        header["cipher"]["ciphertext"] = _b64e(sealed)
        return header

    def bind_sign_in(self, entry_id: str, selector: dict[str, Any]) -> None:
        entry = next((e for e in self._require_payload()["entries"] if e["id"] == entry_id), None)
        if entry is None or entry.get("kind") != "desktop":
            raise VaultError("Select a desktop credential")

        from .access_policy import is_sign_in_label

        explicit = bool(selector.get("explicit_user_mapping"))
        name = str(selector.get("name", "")).strip()
        if not explicit and not is_sign_in_label(name):
            raise VaultError("Only an explicitly mapped login action can be bound")
        if not name:
            raise VaultError("The selected login action has no accessible name")

        identity_mode = str(selector.get("identity_mode", "exact_metadata")).casefold()

        if identity_mode == "exact_metadata":
            if not (selector.get("automation_id") or selector.get("class_name")):
                raise VaultError("The selected login button does not expose a stable identity")
        elif identity_mode == "unique_name":
            if not explicit:
                raise VaultError("Name-only login actions must be explicitly mapped by the user")
        else:
            raise VaultError("Unsupported login-button identity mode")

        saved = copy.deepcopy(selector)
        saved["name"] = name
        saved["identity_mode"] = identity_mode
        entry["scope"]["sign_in_selector"] = saved
        self.save()

    def check_rolling_backup(self) -> tuple[Path, int] | None:
        """Sub-plan 12 restore test at unlock: decrypt the newest rolling backup with a copy of this session's
        data key (nothing is written; no password is used or kept) and count its entries.

        ``None`` when there is no rolling backup under the current key generation; ``VaultError`` when the
        newest one does not open.
        """
        if self.backup_dir is None or not self.backup_dir.exists():
            return None
        rows = [p for p in self.backup_dir.glob("vault-*.json") if p.is_file() and not p.is_symlink()]
        if not rows:
            return None
        newest = max(rows, key=lambda p: p.stat().st_mtime_ns)
        try:
            source = _read_bounded_bytes(newest)
            header = json.loads(source)
            if not isinstance(header, dict):
                raise VaultError("Rolling backup is malformed")
        except (OSError, ValueError, RecursionError) as exc:
            raise VaultError("Rolling backup could not be read") from exc
        if _has_wrapped_key(header) and header.get("key_generation") != self._header.get("key_generation"):
            return None  # written under an older key: not this session's to test
        with self._state_lock:
            if self._key is None:
                raise VaultError("Vault is locked")
            key = bytearray(self._key)
        copy = _decrypt_vault(newest, header, source, key, check_anchor=False)
        try:
            return newest, len(copy.summaries())
        finally:
            copy.lock()

    def _rolling_backup(self) -> None:
        if (self.backup_count <= 0 or self.backup_dir is None or not self.path.exists()
                or self._suppress_rolling_backup):
            return
        try:
            self.backup_dir.mkdir(parents=True, exist_ok=True)
            stamp = f"{int(time.time() * 1000)}-{secrets.token_hex(3)}"
            destination = self.backup_dir / f"vault-{stamp}.json"
            shutil.copy2(self.path, destination)
            backups = sorted(
                self.backup_dir.glob("vault-*.json"),
                key=lambda path: path.stat().st_mtime_ns,
                reverse=True,
            )
            for old in backups[self.backup_count :]:
                try:
                    old.unlink()
                except OSError:
                    # Best-effort file/OS step: failure is harmless here, so it is ignored.
                    pass
        except OSError:
            self.backup_warning = True

    @_under_session_lock
    def save(self) -> None:
        if self._batch_depth:
            return
        from .file_lock import exclusive_writer
        try:
            with exclusive_writer(self.path):
                self._save_locked()
        except OSError:
            self._payload = copy.deepcopy(self._committed_payload)
            self._history_marks = {}
            raise VaultError(t("vault.err.writeFailed")) from None

    def _trusted_now(self) -> float:
        """Wall-clock time, capped at the vault's newest stored time plus 2 days plus the
        monotonic time since unlock: a clock that jumped forward cannot expire the trash."""
        newest, mono = getattr(self, "_clock_anchor", (0, time.monotonic()))
        now = time.time()
        if newest <= 0:
            return now
        return min(now, newest + _CLOCK_SLACK_SECONDS + max(0.0, time.monotonic() - mono))

    def _capture_sync_bases(self, payload: dict[str, Any]) -> None:
        """Field merge: remember the synced versions this commit replaces (``sync.vault_bridge_bases``).

        Only an optimisation, so it never fails a save: on any error every base store is dropped (each
        lost base only means the next concurrent edit of that item makes a conflict copy, as before).
        """
        if ("sync_meta" not in payload and "share_sync_meta" not in payload and "sync_bases" not in payload
                and "share_sync_bases" not in payload and "sync_siblings" not in payload
                and "share_sync_siblings" not in payload):
            return
        try:
            from .sync.vault_bridge_bases import capture
            from .sync.vault_bridge_siblings import capture as capture_siblings

            capture(self._committed_payload, payload, int(time.time()))
            capture_siblings(payload, int(time.time()))
        except Exception:  # noqa: BLE001 - see the docstring
            import logging

            logging.getLogger("localvault.sync.vault_bridge").warning(
                "Sync base capture failed; base stores dropped", exc_info=True)
            _drop_sync_bases(payload)

    def _save_locked(self) -> None:
        payload = self._require_payload()
        if self._key is None or len(self._key) != 32:
            raise VaultLockedError(t("vault.err.keyUnavailable"))
        old_header = copy.deepcopy(self._header)
        if not _has_wrapped_key(self._header) and self._pending_v3_header is not None:
            # The first write after a master-password unlock publishes format v3
            # around the unchanged data key.
            promoted = copy.deepcopy(self._pending_v3_header)
            promoted["catalog_version"] = self._catalog_version
            promoted["catalog"] = CATALOG_FORMAT if self._catalog_version == CATALOG_VERSION else LEGACY_CATALOG_IDENTIFIER
            self._header = promoted
        try:
            if self.trash_auto_purge:
                # Expire before validating so state tied to purged items is
                # cleaned up instead of being written to disk unchecked.
                cutoff = int(self._trusted_now()) - self.trash_retention_days * 86400
                payload["trash"] = [r for r in payload.get("trash", []) if r["deleted_at"] >= cutoff]
            if not self._totp_rewrite_save:
                # A 2FA lock switch (vault_totp_lock) must not copy the secrets it seals or opens into
                # login history or the field-merge bases.
                self._capture_entry_history(payload)
                self._capture_sync_bases(payload)
            try:
                _validate_payload(payload, self._catalog_version)
            except ItemSchemaError as exc:
                raise VaultError(str(exc)) from exc
            # Detect another process/recovery operation replacing this vault.
            actual = (hashlib.sha256(_read_bounded_bytes(self.path)).digest()
                      if self.path.exists() else None)
            if actual != self._disk_digest:
                raise VaultError(t("vault.err.changedOnDiskChanges"))
            anchor_key = _rollback_anchor_key(self._key)
            vault_id = str(self._header.get("vault_id", ""))
            try:
                anchor_generation, _anchor_upgrade = _read_generation_anchor(
                    self.path, anchor_key, vault_id, require_mac=_has_wrapped_key(old_header))
            finally:
                _zero(anchor_key)
            current_generation = int(payload.get("generation", 0))
            if current_generation < anchor_generation:
                raise VaultError(t("vault.err.rollbackNewest"))
            payload["generation"] = max(1, current_generation, self._generation_floor,
                                        anchor_generation + (1 if self._disk_digest is not None else 0))
            if _has_wrapped_key(self._header):
                # Authenticated record that this vault always has a MAC anchor,
                # so a deleted anchor is detected at the next unlock.
                payload[ANCHOR_REQUIRED_KEY] = True
            nonce = os.urandom(12)
            header = copy.deepcopy(self._header)
            header["cipher"]["nonce"] = _b64e(nonce)
            if _has_wrapped_key(header):
                header["generation"] = int(payload["generation"])
                # R-8: bind the unlock-throttle key in use here (authenticated by the AAD below).
                binding = UnlockThrottle(self.path).binding()
                if binding is not None:
                    header[THROTTLE_BINDING_FIELD] = binding
            # The plaintext catalog lives only in a buffer that is zeroed once
            # it is encrypted, and the data key is used without a copy.
            plaintext = _canonical_json_buffer(payload)
            if len(plaintext) > MAX_VAULT_BYTES // 2 and _drop_sync_bases(payload):
                # The sync base stores only help field merge: they never make a save too large.
                _zero(plaintext)
                plaintext = _canonical_json_buffer(payload)
            try:
                if len(plaintext) > MAX_VAULT_BYTES // 2:
                    raise VaultError(t("vault.err.tooLarge"))
                ciphertext = AESGCM(self._key).encrypt(nonce, plaintext, _aad(header))
            finally:
                _zero(plaintext)
                del plaintext
            header["cipher"]["ciphertext"] = _b64e(ciphertext)
            committed = copy.deepcopy(payload)
            disk_digest = hashlib.sha256(json.dumps(header, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")).digest()
            self._rolling_backup()
            atomic_write_json(self.path, header)
            anchor_key = _rollback_anchor_key(self._key)
            try:
                _write_generation_anchor(self.path, int(payload["generation"]), anchor_key, vault_id)
            except OSError:
                self.backup_warning = True
            finally:
                _zero(anchor_key)
            self._header = header
            self._pending_v3_header = None
            self._disk_digest = disk_digest
            self._committed_payload = committed
            self._history_marks = {}
            # After the vault and its anchor: a mark is never above the vault on disk.  A format 1/2 vault that
            # got its id in this save (its upgrade at unlock failed): its copy from before, with no id, is
            # recorded as retired like after the upgrade (``_raise_own_rollback_marks``).
            self._raise_own_rollback_marks(retired_vault_id=str(old_header.get("vault_id") or ""))
        except BaseException:
            self._payload = copy.deepcopy(self._committed_payload)
            self._header = old_header
            # The failed write's change is rolled back, so are its history labels: a later save must not reuse
            # them for another change ("Arrived by sync" on a local edit, or the reverse).
            self._history_marks = {}
            raise

    def lock(self) -> None:
        scheduler = self._reminder_scheduler
        self._reminder_scheduler = None
        self._reminder_service = None
        if scheduler is not None:
            # Outside the session lock: its thread may be waiting for it.
            scheduler.stop()
        # Waits for a save or transaction running on another thread, so the
        # key is never zeroed while it is encrypting or writing.
        with self._state_lock:
            self._totp_wipe()
            _zero(self._key)
            self._key = None
            _zero(self._edit_token_key)
            self._edit_token_key = None
            self._payload = None
            self._committed_payload = None
            self._last_catalog_migration_result = None
            self._last_envelope_upgrade_result = None
            self._last_kdf_upgrade_result = None
            self.recovery_unlocked = False
            _zero(self._recovery_entropy)
            self._recovery_entropy = None
            if self._held_factors is not None:
                self._held_factors.wipe()
                self._held_factors = None
            self._workspace_session_generation = uuid.uuid4().hex
        try:
            from .attachments import AttachmentStore
            AttachmentStore.cleanup_profile_temporary(self.path.parent)
        except Exception as exc:
            # Best-effort optional step: it must never break the caller, so any error is ignored.
            from .error_log import log_exception
            log_exception("attachment temporary cleanup", exc)
        gc.collect()


def _validated_sha256(value: str) -> str:
    if not isinstance(value, str):
        raise VaultError("exe_sha256 must be text")
    normalized = value.upper()
    if len(normalized) != 64 or any(ch not in "0123456789ABCDEF" for ch in normalized):
        raise VaultError("exe_sha256 must be a 64-character hexadecimal SHA-256")
    return normalized



def _validated_text(value: object, field: str, max_len: int, *, allow_empty: bool) -> str:
    if not isinstance(value, str):
        raise VaultError(f"{field} must be text")
    if not allow_empty and not value:
        raise VaultError(f"{field} cannot be empty")
    if len(value) > max_len:
        raise VaultError(f"{field} is too long")
    if "\x00" in value:
        raise VaultError(f"{field} contains a null character")
    return value


def _catalog_version_of(header: dict[str, Any]) -> int:
    version = _header_version(header)
    if version in WRAPPED_KEY_VERSIONS:
        try:
            catalog_version = int(header.get("catalog_version", CATALOG_VERSION))
        except (TypeError, ValueError) as exc:
            raise VaultError("Vault catalog version is malformed") from exc
        if catalog_version not in (LEGACY_FORMAT_VERSION, CATALOG_VERSION):
            raise VaultError("Unsupported vault catalog version")
        return catalog_version
    return version


def create_vault(
    path: Path,
    master_password: str | SecretText,
    *,
    kdf_overrides: dict[str, int] | None = None,
    backup_dir: Path | None = None,
    backup_count: int = 0,
) -> VaultSession:
    path = Path(path)
    if path.parent.exists():
        with exclusive_writer(path):
            _recover_vault_migration(path)
            _recover_vault_restore(path, lock_held=True)
            if path.exists():
                raise VaultError(t("vault.err.exists", path=path))
    else:
        _recover_vault_migration(path)
        _recover_vault_restore(path)
        if path.exists():
            raise VaultError(t("vault.err.exists", path=path))
    secret, owned = _master_secret(master_password, t("vault.err.passwordTooShortPrototype"))
    try:
        return _create_vault_with(path, secret, kdf_overrides, backup_dir, backup_count)
    finally:
        if owned:
            secret.wipe()


def _create_vault_with(path: Path, secret: SecretText, kdf_overrides: dict[str, int] | None,
                       backup_dir: Path | None, backup_count: int) -> VaultSession:
    if secret.char_count < 12:
        raise VaultError(t("vault.err.passwordTooShortPrototype"))

    kdf = _default_kdf()
    if kdf_overrides:
        for key in ("time_cost", "memory_cost_kib", "parallelism", "hash_len"):
            if key in kdf_overrides:
                kdf[key] = int(kdf_overrides[key])
    kdf["salt"] = _b64e(os.urandom(16))
    header: dict[str, Any] = {
        "version": FORMAT_VERSION,
        "format": FORMAT_V3_IDENTIFIER,
        "catalog": CATALOG_FORMAT,
        "catalog_version": CATALOG_VERSION,
        "vault_id": uuid.uuid4().hex,
        "generation": 1,
        "key_generation": 1,
        "kdf": kdf,
        "wrappers": {},
        "cipher": {"name": "aes-256-gcm", "nonce": "", "ciphertext": ""},
    }
    data_key = bytearray(os.urandom(32))
    kek = _derive_key(secret, kdf)
    try:
        nonce, ciphertext = _wrap_key(kek, data_key, _wrapper_aad(header, "password", {"kdf": kdf}))
    finally:
        _zero(kek)
    header["wrappers"]["password"] = {"nonce": _b64e(nonce), "ciphertext": _b64e(ciphertext)}
    session = VaultSession(path, header, data_key, _empty_payload(), backup_dir=backup_dir, backup_count=backup_count,
                           source_bytes=b"")
    session._disk_digest = None  # Creation must not overwrite a concurrently created vault.
    session.save()
    return session


def _validate_v3_header(header: dict[str, Any]) -> None:
    """Structural, bounded validation of the public v3 header before any crypto."""
    if header.get("format") != FORMAT_V3_IDENTIFIER:
        raise VaultError("Unsupported vault format identifier")
    _catalog_version_of(header)
    expected_catalog = CATALOG_FORMAT if header.get("catalog_version", CATALOG_VERSION) == CATALOG_VERSION \
        else LEGACY_CATALOG_IDENTIFIER
    if header.get("catalog") != expected_catalog:
        raise VaultError("Unsupported vault catalog identifier")
    vault_id = header.get("vault_id")
    if not isinstance(vault_id, str) or len(vault_id) != 32 or any(c not in "0123456789abcdef" for c in vault_id):
        raise VaultError("Vault identity is malformed")
    for name in ("generation", "key_generation"):
        value = header.get(name)
        if type(value) is not int or not 0 <= value <= 2**63 - 1:
            raise VaultError(f"Vault {name} is malformed")
    wrappers = header.get("wrappers")
    if not isinstance(wrappers, dict) or not wrappers or len(wrappers) > MAX_WRAPPERS:
        raise VaultError("Vault key wrappers are malformed")
    for name, wrapper in wrappers.items():
        if name not in ("password", "recovery") or not isinstance(wrapper, dict) or len(wrapper) > 8:
            raise VaultError("Vault key wrapper is malformed")
        for field, value in wrapper.items():
            if not isinstance(field, str) or len(field) > 32:
                raise VaultError("Vault key wrapper is malformed")
            if isinstance(value, str):
                if len(value) > MAX_WRAPPER_FIELD_CHARS:
                    raise VaultError("Vault key wrapper is malformed")
            elif type(value) is not int:
                raise VaultError("Vault key wrapper is malformed")
        _validated_wrapper_field(wrapper, "nonce", 12)
        _validated_wrapper_field(wrapper, "ciphertext", 48)
    if "password" not in wrappers:
        raise VaultError("Vault has no master-password key wrapper")
    recovery = wrappers.get("recovery")
    if recovery is not None:
        if recovery.get("kind") != RECOVERY_WRAPPER_KIND:
            raise VaultError("Unsupported recovery wrapper")
        _validated_wrapper_field(recovery, "salt", 16)
    if THROTTLE_BINDING_FIELD in header and not _valid_throttle_binding(header[THROTTLE_BINDING_FIELD]):
        raise VaultError("Vault unlock-throttle binding is malformed")


def _validate_v4_header(header: dict[str, Any]) -> None:
    """``_validate_v3_header`` for a v4 header: its own format identifier and a factor list.

    ``wrappers.password`` must hold ``factors`` (1-2 objects valid under COMPOSITE_KEY_V1.md §2, in
    §2 order) and at most three fields; the rest is checked by the v3 rules on a copy without it.
    """
    if header.get("format") != FORMAT_V4:
        raise VaultError("Unsupported vault format identifier")
    wrappers = header.get("wrappers")
    if not isinstance(wrappers, dict):
        raise VaultError("Vault key wrappers are malformed")
    password = wrappers.get("password")
    if not isinstance(password, dict) or "factors" not in password \
            or len(password) > MAX_PASSWORD_WRAPPER_FIELDS_V4:
        raise VaultError("Vault key wrapper is malformed")
    _header_factor_specs(header)
    without_factors = {name: value for name, value in password.items() if name != "factors"}
    _validate_v3_header({**header, "format": FORMAT_V3_IDENTIFIER,
                         "wrappers": {**wrappers, "password": without_factors}})


def _reject_json_constant(name: str) -> Any:
    raise ValueError(f"non-finite number {name}")


def _read_bounded_bytes(path: Path) -> bytes:
    """Read a vault-sized file with a hard cap, including files that grow after stat()."""
    if path.stat().st_size > MAX_VAULT_BYTES:
        raise VaultError(t("vault.err.tooLargeAccepted"))
    with path.open("rb") as handle:
        source_bytes = handle.read(MAX_VAULT_BYTES + 1)
    if len(source_bytes) > MAX_VAULT_BYTES:
        raise VaultError(t("vault.err.tooLargeAccepted"))
    return source_bytes


def _read_vault_header(path: Path) -> tuple[dict[str, Any], bytes]:
    try:
        source_bytes = _read_bounded_bytes(path)
        # NaN/Infinity are not JSON and the writer never emits them; refusing them here keeps
        # int() on KDF fields from raising OverflowError.
        header = json.loads(source_bytes, parse_constant=_reject_json_constant)
        if not isinstance(header, dict):
            raise VaultError("Vault header must be an object")
    except (OSError, ValueError, RecursionError) as exc:
        # RecursionError: Python 3.14's C decoder raises it for deeply nested input.
        raise VaultError(t("vault.err.unableToRead", detail=exc)) from exc
    version = header.get("version")
    if version not in SUPPORTED_FORMAT_VERSIONS:
        if type(version) is int and version > max(WRAPPED_KEY_VERSIONS):
            raise VaultTooNew(version)
        raise VaultError("Unsupported vault format version")
    if header.get("version") == CATALOG_ENVELOPE_VERSION:
        if header.get("format") != FORMAT_V2_IDENTIFIER or header.get("catalog") != CATALOG_FORMAT:
            raise VaultError("Unsupported vault format identifier")
    cipher = header.get("cipher")
    if not isinstance(cipher, dict) or cipher.get("name") != "aes-256-gcm":
        raise VaultError("Unsupported vault cipher")
    if not isinstance(header.get("kdf"), dict):
        raise VaultError("Vault KDF metadata is missing")
    if header.get("version") == FORMAT_VERSION:
        _validate_v3_header(header)
    elif header.get("version") == VERSION_V4:
        _validate_v4_header(header)
    return header, source_bytes


def _decrypt_vault(path: Path, header: dict[str, Any], source_bytes: bytes,
                   key: bytearray, *, backup_dir: Path | None = None,
                   backup_count: int = 0, check_anchor: bool = True,
                   rollback_marks: str = MARKS_LIVE) -> VaultSession:
    """Consume ownership of the catalog key on success, zero it on every failure.

    ``rollback_marks`` (with ``check_anchor``): ``MARKS_LIVE`` for the app's own unlock of the vault at ``path``
    (password through ``unlock_vault(upgrade_kdf=True)``, Hello, camera, security key, the duress vault),
    ``MARKS_COPY`` for other unlocks (the path mark only; a copy without its anchor or path mark is not
    marked), ``MARKS_OFF`` for read-only probes.  ``check_anchor=False`` is ``MARKS_OFF``.
    """
    try:
        if len(key) != 32:
            raise VaultError("Invalid vault key length")
        cipher = header["cipher"]
        nonce = _b64d(str(cipher["nonce"]))
        ciphertext = _b64d(str(cipher["ciphertext"]))
        if len(nonce) != 12:
            raise VaultError("Vault nonce has an invalid length")
        version = _catalog_version_of(header)
        # Decrypted into a buffer that is zeroed as soon as it is parsed.
        plaintext = _aesgcm_decrypt(key, nonce, ciphertext, _aad(header))
        try:
            parsed = _json_from_buffer(plaintext)
        finally:
            _zero(plaintext)
            del plaintext
        payload = _validate_payload(parsed, version)
        if _has_wrapped_key(header) and int(payload.get("generation", 0)) != int(header["generation"]):
            raise VaultError("Vault header generation does not match its encrypted catalog")
        anchor_missing = False
        marks_mode = rollback_marks if check_anchor else MARKS_OFF
        marked = False
        if check_anchor:
            anchor_key = _rollback_anchor_key(key)
            vault_id = str(header.get("vault_id", ""))
            generation = int(payload.get("generation", 0))
            try:
                if marks_mode != MARKS_OFF:
                    # Before the anchor is touched: a refusal writes nothing.
                    marked, second_copy = _check_rollback_marks(path, generation, anchor_key, vault_id,
                                                                 live=marks_mode == MARKS_LIVE)
                    anchor_missing = second_copy
                anchor_missing = _check_generation_anchor(
                    path, payload, anchor_key, vault_id,
                    require_mac=_has_wrapped_key(header)) or anchor_missing
                # Only the live vault, or a path already marked, is marked: a restore's or a check's
                # private copy leaves nothing in the store.
                marked = marked or marks_mode == MARKS_LIVE
                if marked:
                    _raise_rollback_marks(path, generation, anchor_key, vault_id)
            finally:
                _zero(anchor_key)
        session = VaultSession(path, header, key, payload, backup_dir=backup_dir,
                               backup_count=backup_count, source_bytes=source_bytes)
        session._disk_digest = hashlib.sha256(source_bytes).digest()
        session.rollback_anchor_missing = anchor_missing
        session._rollback_marks_off = marks_mode == MARKS_OFF
        session._rollback_marks_target = Path(path) if marked else None
        return session
    except BaseException as exc:
        key[:] = b"\0" * len(key)
        if isinstance(exc, (InvalidTag, UnicodeDecodeError, json.JSONDecodeError, KeyError)):
            raise InvalidMasterPassword(t("vault.err.wrongPasswordOrModified")) from exc
        raise


def _unwrap_password_wrapper(header: dict[str, Any], master_password: SecretText,
                             factor_secrets: list[bytearray] | None = None) -> bytearray:
    """Argon2id(master password) [+ factor secrets] -> KEK -> data key.  The KEK never outlives this call.

    ``factor_secrets`` are the v4 factors' secrets in list order (``_resolve_factor_secrets``).
    """
    wrapper = header["wrappers"]["password"]
    nonce = _validated_wrapper_field(wrapper, "nonce", 12)
    ciphertext = _validated_wrapper_field(wrapper, "ciphertext", 48)
    specs = _header_factor_specs(header)
    kek = _password_kek(master_password, header["kdf"], specs, factor_secrets or [])
    try:
        try:
            return _unwrap_key(kek, nonce, ciphertext,
                               _wrapper_aad(header, "password", _password_metadata(header, specs)))
        except InvalidTag as exc:
            raise InvalidMasterPassword(t("vault.err.wrongPasswordOrModified")) from exc
    finally:
        _zero(kek)


def _unwrap_recovery_wrapper(header: dict[str, Any], wrapper: dict[str, Any], entropy: bytes) -> bytearray:
    salt = _validated_wrapper_field(wrapper, "salt", 16)
    nonce = _validated_wrapper_field(wrapper, "nonce", 12)
    ciphertext = _validated_wrapper_field(wrapper, "ciphertext", 48)
    metadata = {"kind": RECOVERY_WRAPPER_KIND, "salt": wrapper["salt"]}
    recovery_key = _recovery_key(entropy, salt)
    try:
        try:
            return _unwrap_key(recovery_key, nonce, ciphertext, _wrapper_aad(header, "recovery", metadata))
        except InvalidTag as exc:
            raise RecoveryPhraseError(t("vault.err.recoveryWrongVault")) from exc
    finally:
        _zero(recovery_key)


def _open_with_password(path: Path, header: dict[str, Any], source_bytes: bytes, master_password: SecretText, *,
                        backup_dir: Path | None, backup_count: int,
                        factor_secrets: list[bytearray] | None = None,
                        rollback_marks: str = MARKS_LIVE, verify_source: bool = False,
                        reject_pending_recovery: bool = False) -> VaultSession:
    if _has_wrapped_key(header):
        data_key = _unwrap_password_wrapper(header, master_password, factor_secrets)
    else:
        data_key = _derive_key(master_password, header["kdf"])
    try:
        if verify_source:
            # KDF work has finished. Reacquire the restore/save lock, recover any interrupted transaction, and
            # refuse to use a key derived from bytes that changed while Argon2 was running.
            with exclusive_writer(path):
                _recover_vault_migration(path)
                _recover_vault_restore(path, lock_held=True)
                current_header, current_bytes = _read_vault_header(path)
                if current_bytes != source_bytes:
                    raise VaultError("Vault changed while unlock was being prepared; retry")
                data_key_for_decrypt = data_key
                data_key = None  # type: ignore[assignment]
                return _decrypt_vault(path, current_header, current_bytes, data_key_for_decrypt,
                                      backup_dir=backup_dir, backup_count=backup_count,
                                      rollback_marks=rollback_marks)
        if reject_pending_recovery:
            if (vault_restore_journal_path(path).exists()
                    or vault_migration_journal_path(path).exists()):
                raise VaultError("Vault recovery is pending")
            if _read_bounded_bytes(path) != source_bytes:
                raise VaultError("Vault changed while unlock was being prepared; retry")
        data_key_for_decrypt = data_key
        data_key = None  # type: ignore[assignment]
        return _decrypt_vault(path, header, source_bytes, data_key_for_decrypt,
                              backup_dir=backup_dir, backup_count=backup_count,
                              rollback_marks=rollback_marks)
    finally:
        if data_key is not None:
            _zero(data_key)


def _rebind_throttle(session: VaultSession, throttle: UnlockThrottle) -> None:
    """After a verified unlock, re-record a throttle key that had to be replaced (R-8).

    An unreadable key (a profile copied to another Windows account) is
    replaced at the reset; without a save the header would keep naming the
    old key and every later start would fail closed.  Best effort.
    """
    try:
        if _has_wrapped_key(session._header) and throttle._binding_broken():
            session.save()
    except (VaultError, OSError):
        _LOG.warning("Could not re-record the unlock-throttle key for %s.", session.path.name)


def unlock_vault(path: Path, master_password: str | SecretText, *, factors: FactorSecrets | None = None,
                 backup_dir: Path | None = None, backup_count: int = 0, upgrade_envelope: bool = True,
                 upgrade_kdf: bool = False) -> VaultSession:
    """Open the vault with its master password (and, for a v4 vault, its key file / YubiKey).

    A v4 vault raises ``FactorRequired`` when ``factors`` lacks one of its factors and
    ``FactorMismatch`` when one is not this vault's; both come before Argon2 runs and neither
    counts as a failed password.  Factors given for a vault without any are ignored.  The session
    keeps what it was opened with (``_HeldFactors``) for later password checks until ``lock()``.

    ``upgrade_envelope=False`` is for read-only probes of a copy (backup
    verification): a v1/v2 envelope is opened as-is, so no migration journal
    or encrypted pre-migration snapshot is written next to the copy.

    ``upgrade_kdf=True`` (the app's own password unlock of the live vault only;
    restores, probes and checks leave it off) re-wraps the data key under the
    current Argon2id default when the vault uses weaker parameters, see
    ``VaultSession._upgrade_kdf_on_unlock``.  Hello, camera and recovery-phrase
    unlocks have no password and never upgrade.

    The rollback marks kept outside the folder follow the same split: ``upgrade_kdf=True`` is the live vault
    (both marks), ``upgrade_envelope=False`` a probe (no mark is read or written), anything else a copy that
    may be headed elsewhere (the path mark only), see ``_decrypt_vault``.
    """
    path = Path(path)
    marks_mode = MARKS_LIVE if upgrade_kdf else MARKS_COPY if upgrade_envelope else MARKS_OFF
    if not isinstance(master_password, (str, SecretText)):
        raise InvalidMasterPassword(t("vault.err.passwordEmpty"))
    secret, owned = _master_secret(master_password, t("vault.err.passwordTextInvalid"))
    factor_secrets: list[bytearray] | None = None
    try:
        throttle = UnlockThrottle(path)
        # A restore holds the writer lock from journal creation through publication or recovery. Snapshot the
        # header under that lock, do the expensive password KDF without it, then reacquire and verify the bytes
        # still match before decrypting/checking anchors. This keeps opens away from partial restores without
        # serializing concurrent password attempts behind Argon2.
        lock_path = path.with_name(path.name + ".lock")
        journal_path = vault_restore_journal_path(path)
        if (upgrade_envelope and not lock_path.exists() and not journal_path.exists()
                and not vault_migration_journal_path(path).exists()):
            # Preserve the no-write behavior for malformed/unsupported files. If a restore starts during this
            # bounded preflight, its lock sidecar appears and we retry under that lock below.
            try:
                _read_vault_header(path)
            except (VaultError, OSError, ValueError, TypeError):
                if (not lock_path.exists() and not journal_path.exists()
                        and not vault_migration_journal_path(path).exists()):
                    raise
        with (exclusive_writer(path) if upgrade_envelope else nullcontext()):
            throttle.check()
            if upgrade_envelope:
                _recover_vault_migration(path)
                _recover_vault_restore(path, lock_held=True)
            elif journal_path.exists() or vault_migration_journal_path(path).exists():
                # A read-only probe has no writer lock and must never replay a journal that may belong to a live
                # restore. The caller can retry from a stable copy after the transaction completes.
                raise VaultError("Vault recovery is pending")
            header, source_bytes = _read_vault_header(path)
            specs = _header_factor_specs(header)
            factor_secrets = _resolve_factor_secrets(specs, factors)  # not a password attempt
            # Reserve while holding the short snapshot lock; expensive key derivation happens below.
            throttle.reserve()
        try:
            session = _open_with_password(path, header, source_bytes, secret, backup_dir=backup_dir,
                                          backup_count=backup_count, factor_secrets=factor_secrets,
                                          rollback_marks=marks_mode, verify_source=upgrade_envelope,
                                          reject_pending_recovery=not upgrade_envelope)
        except InvalidMasterPassword:
            throttle.confirm_failure()
            raise
        except BaseException:
            throttle.undo_failure()  # damaged file/I/O or a concurrent restore is not a password failure
            raise
        throttle.reset()
        session._hold_factors(specs, factor_secrets, factors)
        if upgrade_envelope:
            _rebind_throttle(session, throttle)
        if not _has_wrapped_key(header) and upgrade_envelope:
            try:
                session._prepare_promotion(secret)
                session._upgrade_envelope_on_unlock()
            except BaseException:
                session.lock()
                raise
        if upgrade_kdf and upgrade_envelope:
            try:
                try:
                    session._repair_unlock_sidecars_after_kdf_upgrade()
                except Exception as exc:  # noqa: BLE001 - a sidecar repair never blocks the unlock
                    _LOG.warning("Could not finish moving the unlock sidecars: %s", exc)
                session._upgrade_kdf_on_unlock(secret, factor_secrets)
            except BaseException:
                session.lock()
                raise
        return session
    finally:
        if factor_secrets is not None:
            _zero_all(factor_secrets)
        if owned:
            secret.wipe()


def vault_identifier(path: Path) -> str:
    """The vault's ``vault_id`` from its public header (empty when the header has none)."""
    header, _source = _read_vault_header(Path(path))
    return str(header.get("vault_id") or "")


def vault_factors(path: Path) -> list[FactorSpec]:
    """The vault's key-file / YubiKey factors from its public header (no secret is read); ``[]`` for none."""
    header, _source = _read_vault_header(Path(path))
    return _header_factor_specs(header)


def add_factor(path: Path, password: str | SecretText, factors: FactorSecrets | None, new: FactorInput, *,
               backup_dir: Path | None = None, backup_count: int = 0) -> list[FactorSpec]:
    """Open the vault with ``password`` and its current ``factors``, add ``new`` and lock it again.

    Returns the new factor list.  See ``VaultSession.add_factor`` (the data key is not rotated).
    """
    session = unlock_vault(path, password, factors=factors, backup_dir=backup_dir, backup_count=backup_count)
    try:
        added: list[FactorSpec] = session.add_factor(password, new)
        return added
    finally:
        session.lock()


def remove_factor(path: Path, password: str | SecretText, factors: FactorSecrets | None, kind: str, *,
                  backup_dir: Path | None = None, backup_count: int = 0) -> list[FactorSpec]:
    """Open the vault, remove the factor of ``kind`` (the last one writes v3 again) and lock it."""
    session = unlock_vault(path, password, factors=factors, backup_dir=backup_dir, backup_count=backup_count)
    try:
        remaining: list[FactorSpec] = session.remove_factor(password, kind)
        return remaining
    finally:
        session.lock()


def unlock_with_recovery_phrase(path: Path, phrase: str, *, backup_dir: Path | None = None,
                                backup_count: int = 0) -> VaultSession:
    """Open the vault with its 24-word recovery phrase.

    The returned session is marked ``recovery_unlocked`` so the caller can set a
    new master password with ``set_master_password_after_recovery``.  Recovery
    attempts share the master-password throttle.
    """
    path = Path(path)
    throttle = UnlockThrottle(path)
    entropy = entropy_from_phrase(phrase)
    with exclusive_writer(path):
        throttle.check()
        _recover_vault_migration(path)
        _recover_vault_restore(path, lock_held=True)
        header, source_bytes = _read_vault_header(path)
        wrapper = header.get("wrappers", {}).get("recovery") if _has_wrapped_key(header) else None
        if not isinstance(wrapper, dict):
            raise RecoveryPhraseError(t("vault.err.noRecoveryPhrase"))
        try:
            data_key = _unwrap_recovery_wrapper(header, wrapper, entropy)
        except RecoveryPhraseError:
            throttle.record_failure()
            raise
        # Also how a backup's copy is opened with its phrase: the path mark only (``_decrypt_vault``).
        session = _decrypt_vault(path, header, source_bytes, data_key, backup_dir=backup_dir, backup_count=backup_count,
                                 rollback_marks=MARKS_COPY)
        throttle.reset()
    _rebind_throttle(session, throttle)
    session.recovery_unlocked = True
    session._recovery_entropy = bytearray(entropy)
    return session


def _unlock_vault_with_key(path: Path, key: bytearray, *, expected_context: str,
                           expected_binding: str, backup_dir: Path | None = None,
                           backup_count: int = 0) -> VaultSession:
    """Internal Hello route; consume a key released by the OS cryptographic operation.

    Not exposed in the browser/native-message protocol. A plaintext setting or
    a 'verified' boolean is never accepted as authority to release credentials.
    """
    session = None
    try:
        if not expected_binding:
            raise VaultError(t("vault.err.helloNotAuthorized"))
        with exclusive_writer(path):
            _recover_vault_migration(path)
            _recover_vault_restore(path, lock_held=True)
            header, source_bytes = _read_vault_header(path)
            context = unlock_context_for_header(header)
            if not secrets.compare_digest(context, expected_context):
                raise VaultError(t("vault.err.passwordOrHeaderChanged"))
            session = _decrypt_vault(path, header, source_bytes, key, backup_dir=backup_dir,
                                      backup_count=backup_count)
            if not secrets.compare_digest(session.hello_binding(), expected_binding):
                raise VaultError(t("vault.err.helloRevoked"))
        return session
    except BaseException:
        if session is not None:
            session.lock()
        key[:] = b"\0" * len(key)
        raise


def _unlock_vault_with_security_key(path: Path, key: bytearray, *, expected_context: str,
                                   expected_binding: str, backup_dir: Path | None = None,
                                   backup_count: int = 0) -> VaultSession:
    """Internal security-key route; consume a key unwrapped with the key's hmac-secret.

    Same checks as the Windows Hello route, against the separate ``fido_binding``
    so revoking one method never leaves the other authorized by mistake.
    """
    session = None
    try:
        if not expected_binding:
            raise VaultError(t("vault.err.securityKeyNotAuthorized"))
        with exclusive_writer(path):
            _recover_vault_migration(path)
            _recover_vault_restore(path, lock_held=True)
            header, source_bytes = _read_vault_header(path)
            context = unlock_context_for_header(header)
            if not secrets.compare_digest(context, expected_context):
                raise VaultError(t("vault.err.passwordOrHeaderChanged"))
            session = _decrypt_vault(path, header, source_bytes, key, backup_dir=backup_dir,
                                      backup_count=backup_count)
            if not secrets.compare_digest(session.fido_binding(), expected_binding):
                raise VaultError(t("vault.err.securityKeyRevoked"))
        return session
    except BaseException:
        if session is not None:
            session.lock()
        key[:] = b"\0" * len(key)
        raise


def _unlock_vault_with_face_key(path: Path, key: bytearray, *, expected_context: str,
                                expected_binding: str, backup_dir: Path | None = None,
                                backup_count: int = 0) -> VaultSession:
    """Internal ordinary-webcam route after local liveness and face matching.

    The encrypted vault binding, not a plaintext setting or UI boolean, remains
    the final authority.  This path is intentionally separate from Windows Hello
    so its lower assurance is explicit in code and UI.
    """
    session = None
    try:
        if not expected_binding:
            raise VaultError(t("vault.err.cameraNotAuthorized"))
        with exclusive_writer(path):
            _recover_vault_migration(path)
            _recover_vault_restore(path, lock_held=True)
            header, source_bytes = _read_vault_header(path)
            context = unlock_context_for_header(header)
            if not secrets.compare_digest(context, expected_context):
                raise VaultError(t("vault.err.passwordOrHeaderChanged"))
            session = _decrypt_vault(path, header, source_bytes, key, backup_dir=backup_dir,
                                      backup_count=backup_count)
            if not secrets.compare_digest(session.face_binding(), expected_binding):
                raise VaultError(t("vault.err.cameraRevoked"))
        return session
    except BaseException:
        if session is not None:
            session.lock()
        key[:] = b"\0" * len(key)
        raise


def choose_newest(entries: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    values = list(entries)
    if not values:
        return None
    return max(values, key=lambda item: int(item.get("updated_at", 0)))
