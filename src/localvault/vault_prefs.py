"""Unlock binding and preference mixin of VaultSession."""
from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

from .vault_crypto import _wrap_key, unlock_context_for_header
from .vault_errors import VaultError, _under_session_lock
from .vault_session_typing import SessionMembers


class _PrefsMixin(SessionMembers):
    """Unlock bindings, encrypted preferences and the scheduled-backup key of an unlocked VaultSession."""

    def hello_binding(self) -> str:
        """Authorization is stored inside the authenticated, encrypted payload."""
        prefs = self._require_payload().get("preferences", {})
        value = prefs.get("hello_binding", "") if isinstance(prefs, dict) else ""
        if (isinstance(value, str) and len(value) == 32
                and all(c in "0123456789abcdef" for c in value)):
            return value
        return ""

    def set_hello_binding(self, record_id: str | None) -> None:
        if record_id is not None and (not isinstance(record_id, str) or len(record_id) != 32
                                     or any(c not in "0123456789abcdef" for c in record_id)):
            raise VaultError("Invalid Windows Hello binding")
        payload = self._require_payload()
        prefs = payload.setdefault("preferences", {})
        if not isinstance(prefs, dict):
            raise VaultError("Vault preferences are malformed")
        if record_id is None:
            prefs.pop("hello_binding", None)
        else:
            prefs["hello_binding"] = record_id
        self.save()

    def fido_binding(self) -> str:
        """Security-key unlock authorization, stored inside the authenticated, encrypted payload."""
        prefs = self._require_payload().get("preferences", {})
        value = prefs.get("fido_binding", "") if isinstance(prefs, dict) else ""
        if (isinstance(value, str) and len(value) == 32
                and all(c in "0123456789abcdef" for c in value)):
            return value
        return ""

    def set_fido_binding(self, record_id: str | None) -> None:
        if record_id is not None and (not isinstance(record_id, str) or len(record_id) != 32
                                     or any(c not in "0123456789abcdef" for c in record_id)):
            raise VaultError("Invalid security key binding")
        payload = self._require_payload()
        prefs = payload.setdefault("preferences", {})
        if not isinstance(prefs, dict):
            raise VaultError("Vault preferences are malformed")
        if record_id is None:
            prefs.pop("fido_binding", None)
        else:
            prefs["fido_binding"] = record_id
        self.save()

    def face_binding(self) -> str:
        """Authorization for ordinary-webcam verification lives inside the vault."""
        prefs = self._require_payload().get("preferences", {})
        value = prefs.get("face_binding", "") if isinstance(prefs, dict) else ""
        if (isinstance(value, str) and len(value) == 32
                and all(c in "0123456789abcdef" for c in value)):
            return value
        return ""

    def set_face_binding(self, record_id: str | None) -> None:
        if record_id is not None and (not isinstance(record_id, str) or len(record_id) != 32
                                     or any(c not in "0123456789abcdef" for c in record_id)):
            raise VaultError("Invalid camera-verification binding")
        payload = self._require_payload()
        prefs = payload.setdefault("preferences", {})
        if not isinstance(prefs, dict):
            raise VaultError("Vault preferences are malformed")
        if record_id is None:
            prefs.pop("face_binding", None)
        else:
            prefs["face_binding"] = record_id
        self.save()

    # -- scheduled-backup public key (docs/design/backup-public-key-2026-10-31.md) -------------
    # The vault keeps only the public backup key *record* (section 3.3).  Releases before it stored
    # the backup password itself; ``migrate_scheduled_backup_password`` is the only reader of that
    # old field and removes it in the same save that adds the record (section 5).
    _LEGACY_BACKUP_PASSWORD = "scheduled_backup_password"  # noqa: S105 - a preference name

    _BACKUP_KEY = "scheduled_backup_key"

    _BACKUP_KEY_REBIND = "scheduled_backup_key_rebind"

    def _prefs(self) -> dict[str, Any]:
        payload = self._require_payload()
        prefs = payload.setdefault("preferences", {})
        if not isinstance(prefs, dict):
            raise VaultError("Vault preferences are malformed")
        return prefs

    def _read_prefs(self) -> dict[str, Any]:
        """The preferences for reading: never adds an empty object to the payload."""
        prefs = self._require_payload().get("preferences", {})
        return prefs if isinstance(prefs, dict) else {}

    def scheduled_backup_key(self) -> dict[str, Any] | None:
        """The validated public backup key record, or ``None`` when none is set.

        A stored value that does not validate raises ``backup_key.DamagedRecordError``:
        scheduled backups then skip with a warning (design section 3.3).
        """
        from .backup_key import validate_record

        value = self._read_prefs().get(self._BACKUP_KEY)
        return None if value is None else validate_record(value)

    def has_scheduled_backup_key(self) -> bool:
        return self._read_prefs().get(self._BACKUP_KEY) is not None

    def scheduled_backup_key_rebind_needed(self) -> bool:
        """Set when a recovery phrase was created or replaced while a backup key record existed (owner Q2)."""
        return self._read_prefs().get(self._BACKUP_KEY_REBIND) is True

    def recovery_wrapper_snapshot(self) -> dict[str, str] | None:
        """The reset authority of the current recovery phrase (``recovery-wrapper-v1``); ``None`` without one."""
        from .backup_key import capture_wrapper_authority

        self._require_payload()
        return capture_wrapper_authority(self._header)

    def _commit_prefs(self, changes: dict[str, Any]) -> None:
        """Apply ``{name: value | None}`` (``None`` removes) in one save; put every value back if it fails."""
        prefs = self._prefs()
        missing = object()
        previous = {name: copy.deepcopy(prefs[name]) if name in prefs else missing for name in changes}
        for name, value in changes.items():
            if value is None:
                prefs.pop(name, None)
            else:
                prefs[name] = copy.deepcopy(value)
        try:
            self.save()
        except BaseException:
            prefs = self._prefs()
            for name, value in previous.items():
                if value is missing:
                    prefs.pop(name, None)
                else:
                    prefs[name] = value
            raise

    @_under_session_lock
    def set_scheduled_backup_key(self, record: dict[str, Any] | None | Callable[[dict[str, str] | None], Any], *,
                                 predecessor: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """Store (or with ``None`` remove) the record and return it.  The caller has checked the proof (section 4).

        ``record`` may be a callable that gets the current recovery-phrase snapshot
        (``recovery_wrapper_snapshot``), taken under the session lock, and returns the record to store, so the
        authority it binds is the phrase that is current when it is saved (review L8).

        A record replaces an existing valid one only as its successor: the same key (a re-bind) or one
        whose newest history entry is the existing key (a change or reset).  ``predecessor`` names the record
        the caller proved instead (design 16c: the record last seen on this device, after a rollback); the
        successor rule is then checked against it.  A damaged record may be replaced by any valid one.  An old
        stored backup password is removed in the same save.  The re-bind flag is cleared only when the
        stored record's authority is the current phrase's; otherwise it is set.
        """
        from .backup_key import DamagedRecordError, validate_record

        rebind: bool | None = None
        if record is not None:
            snapshot = self.recovery_wrapper_snapshot()
            if callable(record):
                record = record(snapshot)
            record = validate_record(record)
            base: dict[str, Any] | None
            if predecessor is not None:
                base = validate_record(predecessor)
            else:
                try:
                    base = self.scheduled_backup_key()
                except DamagedRecordError:
                    base = None
            if base is not None and record["key_id"] != base["key_id"] and (
                    not record["history"] or record["history"][0]["key_id"] != base["key_id"]):
                raise VaultError("A backup key can only be replaced by its change, reset or re-bind")
            if snapshot is not None and record["reset_authority"] != snapshot:
                rebind = True
        self._commit_prefs({self._BACKUP_KEY: record, self._LEGACY_BACKUP_PASSWORD: None,
                            self._BACKUP_KEY_REBIND: rebind})
        return record

    def _flag_backup_key_rebind(self) -> bool:
        """Before a phrase is created or replaced: mark that the record's reset authority must be re-bound."""
        prefs = self._require_payload().get("preferences")  # never adds an empty preferences object
        if not isinstance(prefs, dict) or prefs.get(self._BACKUP_KEY) is None or prefs.get(self._BACKUP_KEY_REBIND) is True:
            return False
        prefs[self._BACKUP_KEY_REBIND] = True
        return True

    def _legacy_scheduled_backup_password(self) -> str:
        """Migration only (design section 5): where releases before the public key kept the backup password."""
        value = self._read_prefs().get(self._LEGACY_BACKUP_PASSWORD, "")
        return value if isinstance(value, str) and 12 <= len(value) <= 4096 and "\x00" not in value else ""

    def scheduled_backup_migration_pending(self) -> bool:
        """An old stored backup password is still in the vault and ``migrate_scheduled_backup_password`` would act."""
        prefs = self._read_prefs()
        return self._LEGACY_BACKUP_PASSWORD in prefs and (
            prefs.get(self._BACKUP_KEY) is not None or bool(self._legacy_scheduled_backup_password()))

    def migrate_scheduled_backup_password(self, now: int) -> dict[str, Any] | None:
        """Section 5: turn a stored backup password into the public key record and return it (``None``: nothing done).

        Argon2 runs before the session lock is taken (call this on a worker thread).  The record is added
        and the password removed in one save; if that save fails both are put back and the error is raised,
        so the caller retries on the next unlock.  No backup file is read or touched.
        """
        from . import backup
        from .backup_key import build_record, derive_backup_key, new_kdf

        prefs = self._read_prefs()
        if prefs.get(self._BACKUP_KEY) is not None:
            if self._LEGACY_BACKUP_PASSWORD in prefs:
                # Both exist (one save makes this impossible; checked anyway): keep the record.
                with self._state_lock:
                    self._commit_prefs({self._LEGACY_BACKUP_PASSWORD: None})
            return None
        password = self._legacy_scheduled_backup_password()
        if not password:
            return None
        key = derive_backup_key(password, new_kdf(parameters=backup.BACKUP_KDF))
        try:
            with self._state_lock:
                prefs = self._prefs()
                if prefs.get(self._BACKUP_KEY) is not None or self._legacy_scheduled_backup_password() != password:
                    return None  # changed while Argon2 ran
                record = build_record(key, now=int(now), set_by="migrated",
                                      reset_authority=self.recovery_wrapper_snapshot())
                self._commit_prefs({self._BACKUP_KEY: record, self._LEGACY_BACKUP_PASSWORD: None})
                return record
        finally:
            key.wipe()
            password = ""

    def unlock_context(self) -> str:
        self._require_payload()
        return unlock_context_for_header(self._header)

    @_under_session_lock
    def wrap_unlock_key(self, wrapping_key: bytearray, context: bytes) -> tuple[bytes, bytes]:
        """Return ciphertext only; never export the master password or bare key."""
        self._require_payload()
        if len(wrapping_key) != 32 or not isinstance(context, bytes):
            raise VaultError("Invalid local key protection parameters")
        return _wrap_key(wrapping_key, self._key or b"", context)
